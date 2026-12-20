// Package banadmin implements the binary protocol, unix-socket client,
// snapshot file codec, and control-plane sync service for the NGINX ban
// shared-memory module.
package banadmin

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/0waf/0waf/pkg/ban"
)

const (
	ProtocolVersion = 1
	MaxFrameBytes   = 32 << 20
	HeaderBytes     = 20
	StatsBytes      = 72
	PolicyWireBytes = 56
	StateWireBytes  = 72
	ManualMinBytes  = 40

	OpHello               = 1
	OpReplaceManualRules  = 2
	OpReplaceAutoPolicy   = 3
	OpRestoreRuntimeState = 4
	OpListActive          = 5
	OpSnapshotState       = 6
	OpRemoveAutoBan       = 7
	OpClearSiteBans       = 8

	StatusOK          = 0
	StatusInvalid     = 1
	StatusFull        = 2
	StatusNotFound    = 3
	StatusUnavailable = 4
	StatusInternal    = 5

	MaxManualRules = 4096
	MaxTiers       = 8
)

const (
	snapshotMagic      = "WAFBAN01"
	snapshotHeaderSize = 48
	dayOffsetSeconds   = ban.DayOffsetSeconds
	fnvOffsetBasis     = 1469598103934665603
	fnvPrime           = 1099511628211
)

// StatusError is returned when the NGINX module answers with a non-OK
// protocol status.
type StatusError struct {
	Status uint16
	Op     byte
}

func (e *StatusError) Error() string {
	switch e.Status {
	case StatusInvalid:
		return "ban admin request was rejected as invalid"
	case StatusFull:
		return "ban shared-memory table is full"
	case StatusNotFound:
		return "ban entry was not found"
	case StatusUnavailable:
		return "ban data plane is unavailable"
	default:
		return fmt.Sprintf("ban admin request failed with status %d", e.Status)
	}
}

func SiteHash(siteID string) uint64 {
	if siteID == "" {
		return 0
	}
	hash := uint64(fnvOffsetBasis)
	for i := 0; i < len(siteID); i++ {
		hash ^= uint64(siteID[i])
		hash *= fnvPrime
	}
	if hash == 0 {
		return 1
	}
	return hash
}

func scopeWire(scope ban.Scope) (byte, error) {
	switch scope {
	case ban.ScopeSite:
		return 0, nil
	case ban.ScopeGlobal:
		return 1, nil
	default:
		return 0, fmt.Errorf("invalid scope %q", scope)
	}
}

func scopeFromWire(value byte) (ban.Scope, error) {
	switch value {
	case 0:
		return ban.ScopeSite, nil
	case 1:
		return ban.ScopeGlobal, nil
	default:
		return "", fmt.Errorf("invalid scope wire value %d", value)
	}
}

func encodeIP(ip string) (uint8, [16]byte, error) {
	var addrBytes [16]byte
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return 0, addrBytes, fmt.Errorf("invalid IP %q: %w", ip, err)
	}
	addr = addr.Unmap()
	if addr.Is4() {
		copy(addrBytes[:], addr.AsSlice())
		return 4, addrBytes, nil
	}
	copy(addrBytes[:], addr.AsSlice())
	return 6, addrBytes, nil
}

func decodeIP(family uint8, raw [16]byte) (string, error) {
	switch family {
	case 4:
		for _, b := range raw[4:] {
			if b != 0 {
				return "", errors.New("IPv4 address has non-zero padding")
			}
		}
		addr, ok := netip.AddrFromSlice(raw[:4])
		if !ok {
			return "", errors.New("invalid IPv4 address")
		}
		return addr.String(), nil
	case 6:
		addr, ok := netip.AddrFromSlice(raw[:])
		if !ok {
			return "", errors.New("invalid IPv6 address")
		}
		return addr.Unmap().String(), nil
	default:
		return "", fmt.Errorf("invalid IP family %d", family)
	}
}

// EncodeManualSection encodes the manual rule snapshot payload expected by the
// module (u32 count followed by wire rules).
func EncodeManualSection(rules []ban.Rule) ([]byte, error) {
	if len(rules) > MaxManualRules {
		return nil, fmt.Errorf("manual rule count %d exceeds %d", len(rules), MaxManualRules)
	}
	sorted := append([]ban.Rule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	var out []byte
	out = binary.LittleEndian.AppendUint32(out, uint32(len(sorted)))
	for _, rule := range sorted {
		scope, err := scopeWire(rule.Scope)
		if err != nil {
			return nil, err
		}
		prefix, err := netip.ParsePrefix(rule.CIDR)
		if err != nil {
			// A bare IP was normalized without /32 or /128 by NormalizeCIDR.
			addr, addrErr := netip.ParseAddr(rule.CIDR)
			if addrErr != nil {
				return nil, fmt.Errorf("rule %q invalid cidr %q: %w", rule.ID, rule.CIDR, err)
			}
			if addr.Zone() != "" {
				return nil, fmt.Errorf("rule %q cidr zones are not supported", rule.ID)
			}
			addr = addr.Unmap()
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			prefix = netip.PrefixFrom(addr, bits)
		}
		if prefix.Addr().Zone() != "" {
			return nil, fmt.Errorf("rule %q cidr zones are not supported", rule.ID)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, fmt.Errorf("rule %q IPv4-mapped prefix must be at least /96", rule.ID)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		if prefix != prefix.Masked() {
			return nil, fmt.Errorf("rule %q cidr %q has host bits set", rule.ID, rule.CIDR)
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("rule %q cidr /0 is not allowed", rule.ID)
		}
		addr := prefix.Addr().Unmap()
		var addrBytes [16]byte
		var family uint8 = 6
		if addr.Is4() {
			family = 4
			copy(addrBytes[:], addr.AsSlice())
		} else {
			copy(addrBytes[:], addr.AsSlice())
		}
		if len(rule.ID) == 0 || len(rule.ID) >= 64 {
			return nil, fmt.Errorf("rule id %q length must be 1..63", rule.ID)
		}
		if len(rule.ID) > 63 {
			return nil, fmt.Errorf("rule id too long")
		}
		var expires uint64
		if rule.ExpiresAt != nil {
			parsed, err := time.Parse(time.RFC3339, *rule.ExpiresAt)
			if err != nil {
				return nil, fmt.Errorf("rule %q expires_at: %w", rule.ID, err)
			}
			expires = uint64(parsed.Unix())
		}
		var siteHash uint64
		if rule.Scope == ban.ScopeSite {
			siteHash = SiteHash(rule.SiteID)
		}
		entry := make([]byte, ManualMinBytes)
		entry[0] = scope
		if rule.Enabled {
			entry[1] = 1
		}
		entry[2] = family
		entry[3] = uint8(prefix.Bits())
		copy(entry[4:20], addrBytes[:])
		binary.LittleEndian.PutUint64(entry[20:28], siteHash)
		binary.LittleEndian.PutUint64(entry[28:36], expires)
		binary.LittleEndian.PutUint16(entry[36:38], uint16(len(rule.ID)))
		binary.LittleEndian.PutUint16(entry[38:40], 0)
		out = append(out, entry...)
		out = append(out, rule.ID...)
	}
	return out, nil
}

// EncodePolicy encodes the single global policy wire structure.
func EncodePolicy(policy ban.Policy) ([]byte, error) {
	if err := ban.ValidatePolicy(policy); err != nil {
		return nil, err
	}
	scope, err := scopeWire(policy.BanScope)
	if err != nil {
		return nil, err
	}
	if len(policy.TiersSeconds) < 1 || len(policy.TiersSeconds) > MaxTiers {
		return nil, errors.New("tiers_seconds must contain 1..8 entries")
	}
	out := make([]byte, PolicyWireBytes)
	if policy.Enabled {
		out[0] = 1
	}
	out[1] = scope
	binary.LittleEndian.PutUint32(out[4:8], uint32(policy.Threshold))
	binary.LittleEndian.PutUint32(out[8:12], uint32(policy.WindowSeconds))
	binary.LittleEndian.PutUint32(out[12:16], uint32(len(policy.TiersSeconds)))
	for i, seconds := range policy.TiersSeconds {
		binary.LittleEndian.PutUint32(out[20+i*4:24+i*4], uint32(seconds))
	}
	binary.LittleEndian.PutUint32(out[52:56], uint32(dayOffsetSeconds))
	return out, nil
}

// DayKeyToUnixDays converts YYYY-MM-DD to the data-plane day index.
func DayKeyToUnixDays(dayKey string) (uint32, error) {
	parsed, err := time.Parse("2006-01-02", dayKey)
	if err != nil {
		return 0, fmt.Errorf("invalid day_key %q: %w", dayKey, err)
	}
	return uint32(parsed.UTC().Unix() / 86400), nil
}

// RuntimeEntry is one decoded automatic-ban runtime entry from the module.
type RuntimeEntry struct {
	Scope                 ban.Scope
	SiteHash              uint64
	Family                uint8
	IP                    string
	DayKeyDays            uint32
	DailyBanCount         uint32
	TierIndex             uint32
	OffenseCount          uint32
	BanUntilSec           uint64
	OffenseWindowStartSec uint64
	LastTriggerSec        uint64
}

func encodeRuntimeEntry(state ban.RuntimeState) ([]byte, error) {
	scope, err := scopeWire(state.Scope)
	if err != nil {
		return nil, err
	}
	family, addr, err := encodeIP(state.IP)
	if err != nil {
		return nil, err
	}
	if state.Family != 0 && state.Family != int(family) {
		if !(state.Family == 4 && family == 4) && !(state.Family == 6 && family == 6) {
			return nil, fmt.Errorf("state family %d does not match IP %s", state.Family, state.IP)
		}
	}
	dayDays, err := DayKeyToUnixDays(state.DayKey)
	if err != nil {
		return nil, err
	}
	var siteHash uint64
	if state.Scope == ban.ScopeSite {
		siteHash = SiteHash(state.SiteID)
	}
	out := make([]byte, StateWireBytes)
	out[0] = scope
	out[1] = family
	binary.LittleEndian.PutUint64(out[4:12], siteHash)
	copy(out[12:28], addr[:])
	binary.LittleEndian.PutUint32(out[28:32], dayDays)
	binary.LittleEndian.PutUint32(out[32:36], uint32(state.DailyBanCount))
	binary.LittleEndian.PutUint32(out[36:40], uint32(state.TierIndex))
	binary.LittleEndian.PutUint32(out[40:44], uint32(state.OffenseCount))
	binary.LittleEndian.PutUint64(out[48:56], uint64(state.BanUntilSec))
	binary.LittleEndian.PutUint64(out[56:64], uint64(state.OffenseWindowStartSec))
	binary.LittleEndian.PutUint64(out[64:72], uint64(state.LastTriggerSec))
	return out, nil
}

// EncodeStateSection encodes the runtime state section (u32 count + entries).
func EncodeStateSection(states []ban.RuntimeState) ([]byte, error) {
	out := make([]byte, 0, 4+len(states)*StateWireBytes)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(states)))
	for _, state := range states {
		entry, err := encodeRuntimeEntry(state)
		if err != nil {
			return nil, err
		}
		out = append(out, entry...)
	}
	return out, nil
}

func decodeRuntimeEntry(raw []byte) (RuntimeEntry, error) {
	var entry RuntimeEntry
	if len(raw) < StateWireBytes {
		return entry, errors.New("runtime entry is truncated")
	}
	if raw[2] != 0 || raw[3] != 0 || binary.LittleEndian.Uint32(raw[44:48]) != 0 {
		return entry, errors.New("runtime entry reserved fields are not zero")
	}
	scope, err := scopeFromWire(raw[0])
	if err != nil {
		return entry, err
	}
	family := raw[1]
	var addr [16]byte
	copy(addr[:], raw[12:28])
	ip, err := decodeIP(family, addr)
	if err != nil {
		return entry, err
	}
	siteHash := binary.LittleEndian.Uint64(raw[4:12])
	if (scope == ban.ScopeGlobal && siteHash != 0) ||
		(scope == ban.ScopeSite && siteHash == 0) {
		return entry, errors.New("runtime entry scope/site_hash mismatch")
	}
	entry = RuntimeEntry{
		Scope:                 scope,
		SiteHash:              siteHash,
		Family:                family,
		IP:                    ip,
		DayKeyDays:            binary.LittleEndian.Uint32(raw[28:32]),
		DailyBanCount:         binary.LittleEndian.Uint32(raw[32:36]),
		TierIndex:             binary.LittleEndian.Uint32(raw[36:40]),
		OffenseCount:          binary.LittleEndian.Uint32(raw[40:44]),
		BanUntilSec:           binary.LittleEndian.Uint64(raw[48:56]),
		OffenseWindowStartSec: binary.LittleEndian.Uint64(raw[56:64]),
		LastTriggerSec:        binary.LittleEndian.Uint64(raw[64:72]),
	}
	if entry.TierIndex > MaxTiers-1 {
		return entry, errors.New("runtime entry tier is out of range")
	}
	return entry, nil
}

// DecodeSnapshotResponse decodes the list/snapshot response body:
// u32 next_cursor, u32 total, u32 count, then count * 72-byte entries.
func DecodeSnapshotResponse(body []byte) (next, total uint32, entries []RuntimeEntry, err error) {
	if len(body) < 12 {
		return 0, 0, nil, errors.New("ban snapshot response is truncated")
	}
	next = binary.LittleEndian.Uint32(body[0:4])
	total = binary.LittleEndian.Uint32(body[4:8])
	count := binary.LittleEndian.Uint32(body[8:12])
	if uint64(len(body)) != 12+uint64(count)*StateWireBytes {
		return 0, 0, nil, fmt.Errorf("ban snapshot response length mismatch: count=%d len=%d", count, len(body))
	}
	entries = make([]RuntimeEntry, 0, count)
	pos := 12
	for i := uint32(0); i < count; i++ {
		entry, err := decodeRuntimeEntry(body[pos : pos+StateWireBytes])
		if err != nil {
			return 0, 0, nil, fmt.Errorf("ban snapshot entry %d: %w", i, err)
		}
		entries = append(entries, entry)
		pos += StateWireBytes
	}
	return next, total, entries, nil
}

// EncodeSnapshotFile serializes manual rules, policy, and runtime states into
// the durable ban-state file format consumed by the NGINX module.
func EncodeSnapshotFile(rules []ban.Rule, policy ban.Policy, states []ban.RuntimeState) ([]byte, error) {
	manual, err := EncodeManualSection(rules)
	if err != nil {
		return nil, err
	}
	policyWire, err := EncodePolicy(policy)
	if err != nil {
		return nil, err
	}
	stateWire, err := EncodeStateSection(states)
	if err != nil {
		return nil, err
	}
	payload := bytes.Join([][]byte{manual, policyWire, stateWire}, nil)
	digest := sha256.Sum256(payload)
	out := make([]byte, 0, snapshotHeaderSize+len(payload))
	out = append(out, snapshotMagic...)
	out = binary.LittleEndian.AppendUint32(out, 1)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(payload)))
	out = append(out, digest[:]...)
	out = append(out, payload...)
	return out, nil
}
