package pack

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// Magic is the fixed Pack v2 magic.
	Magic = "WAF_PACK"
	// FormatVersionV2 is the only supported pack format version.
	FormatVersionV2 uint16 = 2
	// HeaderSize is the fixed Pack v2 header size.
	HeaderSize = 64
	// FlagsNone is the only supported header flags value.
	FlagsNone uint32 = 0
	// BuildIDSize is the fixed build ID size in the header.
	BuildIDSize = 8

	// Pack header field byte offsets, shared by the pack writer and readers
	// that validate a pack header without decoding it.
	MagicOffset       = 0
	VersionOffset     = 8
	HeaderSizeOffset  = 10
	FlagsOffset       = 12
	PayloadLenOffset  = 16
	PayloadHashOffset = 24
	BuildIDOffset     = 56

	modeObserve uint8 = 0
	modeEnforce uint8 = 1

	failOpen   uint8 = 0
	failClosed uint8 = 1

	blockHigh   uint8 = 0
	blockMedium uint8 = 1
	blockLow    uint8 = 2

	// StageWAFCommon is the common WAF detection stage.
	StageWAFCommon Stage = 6
	// StageWAFVuln is the vulnerability-rule detection stage.
	StageWAFVuln Stage = 7
)

// Artifact is a compiled pack and its content hashes.
type Artifact struct {
	FormatVersion uint16
	Bytes         []byte
	Payload       []byte
	PayloadHash   [32]byte
	PackHash      [32]byte
	BuildID       [BuildIDSize]byte
}

// PayloadID returns the content-addressed pack ID based on the payload hash.
func (a Artifact) PayloadID() string {
	return "sha256:" + hex.EncodeToString(a.PayloadHash[:])
}

// PackID returns the SHA-256 of the complete pack bytes.
func (a Artifact) PackID() string {
	return "sha256:" + hex.EncodeToString(a.PackHash[:])
}

// BuildIDHex returns the eight-byte build ID in lowercase hex.
func (a Artifact) BuildIDHex() string {
	return hex.EncodeToString(a.BuildID[:])
}

func assembleArtifact(version uint16, payload []byte) (Artifact, error) {
	payloadHash := sha256.Sum256(payload)
	buildID := [BuildIDSize]byte{}
	copy(buildID[:], payloadHash[:BuildIDSize])

	header := make([]byte, HeaderSize)
	copy(header[MagicOffset:], Magic)
	binary.LittleEndian.PutUint16(header[VersionOffset:], version)
	binary.LittleEndian.PutUint16(header[HeaderSizeOffset:], HeaderSize)
	binary.LittleEndian.PutUint32(header[FlagsOffset:], FlagsNone)
	binary.LittleEndian.PutUint64(header[PayloadLenOffset:], uint64(len(payload)))
	copy(header[PayloadHashOffset:], payloadHash[:])
	copy(header[BuildIDOffset:], buildID[:])
	if len(header) != HeaderSize {
		return Artifact{}, fmt.Errorf("internal error: header size %d", len(header))
	}

	packBytes := make([]byte, 0, len(header)+len(payload))
	packBytes = append(packBytes, header...)
	packBytes = append(packBytes, payload...)
	packHash := sha256.Sum256(packBytes)

	return Artifact{
		FormatVersion: version,
		Bytes:         packBytes,
		Payload:       payload,
		PayloadHash:   payloadHash,
		PackHash:      packHash,
		BuildID:       buildID,
	}, nil
}

// WriteFile atomically writes a compiled pack with mode 0644.
func WriteFile(path string, artifact Artifact) error {
	if path == "" {
		return errors.New("output path is required")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary pack: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporary pack: %w", err)
	}
	if _, err := tmp.Write(artifact.Bytes); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write pack: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync pack: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close pack: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install pack: %w", err)
	}
	return nil
}

func validateSite(site Site, index int) error {
	if err := validateString("sites["+fmt.Sprint(index)+"].id", site.ID); err != nil {
		return err
	}
	if _, ok := parseMode(site.Mode); !ok {
		return fmt.Errorf("sites[%d].mode %q must be observe or enforce", index, site.Mode)
	}
	if _, ok := parseFailMode(site.FailMode); !ok {
		return fmt.Errorf("sites[%d].fail_mode %q must be open or closed", index, site.FailMode)
	}
	if _, ok := parseBlockLevel(site.BlockLevel); !ok {
		return fmt.Errorf("sites[%d].block_level %q must be high, medium, or low", index, site.BlockLevel)
	}
	if uint64(len(site.Rules)) > math.MaxUint32 {
		return fmt.Errorf("sites[%d] rule count %d exceeds uint32", index, len(site.Rules))
	}

	for ruleIndex, rule := range site.Rules {
		prefix := fmt.Sprintf("sites[%d].rules[%d]", index, ruleIndex)
		if err := validateString(prefix+".rule_id", rule.RuleID); err != nil {
			return err
		}
		if err := validateString(prefix+".literal", rule.Literal); err != nil {
			return err
		}
		if rule.Status < 100 || rule.Status > 599 {
			return fmt.Errorf("%s.status %d must be between 100 and 599", prefix, rule.Status)
		}
		if rule.Stage != StageWAFCommon && rule.Stage != StageWAFVuln {
			return fmt.Errorf("%s.stage %d must be 6 (waf_common) or 7 (waf_vuln)", prefix, rule.Stage)
		}
	}
	return nil
}

func validateString(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s must be valid UTF-8", field)
	}
	if strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("%s must not contain NUL", field)
	}
	if len(value) > math.MaxUint16 {
		return fmt.Errorf("%s length %d exceeds uint16", field, len(value))
	}
	return nil
}

func encodeMode(mode string) uint8 {
	value, _ := parseMode(mode)
	return value
}

func encodeFailMode(mode string) uint8 {
	value, _ := parseFailMode(mode)
	return value
}

func encodeBlockLevel(level string) uint8 {
	value, _ := parseBlockLevel(level)
	return value
}

func parseMode(mode string) (uint8, bool) {
	switch mode {
	case "observe":
		return modeObserve, true
	case "enforce":
		return modeEnforce, true
	default:
		return 0, false
	}
}

func parseFailMode(mode string) (uint8, bool) {
	switch mode {
	case "open":
		return failOpen, true
	case "closed":
		return failClosed, true
	default:
		return 0, false
	}
}

func parseBlockLevel(level string) (uint8, bool) {
	switch level {
	case "high":
		return blockHigh, true
	case "medium":
		return blockMedium, true
	case "low":
		return blockLow, true
	default:
		return 0, false
	}
}

func sortSitesByID[T any](sites []T, idOf func(*T) string) error {
	slices.SortFunc(sites, func(a, b T) int {
		return strings.Compare(idOf(&a), idOf(&b))
	})
	for i := 1; i < len(sites); i++ {
		if idOf(&sites[i-1]) == idOf(&sites[i]) {
			return fmt.Errorf("duplicate site id %q", idOf(&sites[i]))
		}
	}
	return nil
}

func appendSiteHeader(
	payload []byte,
	id string,
	mode uint8,
	failMode uint8,
	blockLevel uint8,
	siteFlags uint8,
) []byte {
	payload = binary.LittleEndian.AppendUint16(payload, uint16(len(id)))
	payload = append(payload, id...)
	payload = append(payload, mode, failMode, blockLevel, siteFlags)
	return payload
}

func appendRuleTable(payload []byte, rules []Rule) []byte {
	payload = binary.LittleEndian.AppendUint32(payload, uint32(len(rules)))
	return appendRuleEntries(payload, rules)
}

func sortAndCheckRules(siteID string, rules []Rule) error {
	slices.SortFunc(rules, func(a, b Rule) int {
		return strings.Compare(a.RuleID, b.RuleID)
	})
	for i := 1; i < len(rules); i++ {
		if rules[i-1].RuleID == rules[i].RuleID {
			return fmt.Errorf(
				"site %q has duplicate rule id %q",
				siteID,
				rules[i].RuleID,
			)
		}
	}
	return nil
}

func appendRuleEntries(payload []byte, rules []Rule) []byte {
	for _, rule := range rules {
		payload = binary.LittleEndian.AppendUint16(payload, uint16(len(rule.Literal)))
		payload = append(payload, rule.Literal...)
		payload = binary.LittleEndian.AppendUint16(payload, rule.Status)
		payload = append(payload, byte(rule.Stage))
		payload = append(payload, 0) // reserved
		payload = binary.LittleEndian.AppendUint16(payload, uint16(len(rule.RuleID)))
		payload = append(payload, rule.RuleID...)
	}
	return payload
}

const (
	// Pack framing widths shared by the encoders and size estimators below.
	uint16FieldBytes   = 2
	uint32FieldBytes   = 4
	uint64FieldBytes   = 8
	siteHeaderFixBytes = 4 // mode, fail_mode, block_level, flags/reserved
	siteRuleCountBytes = uint32FieldBytes
	ruleEntryFixBytes  = 2 + 2 + 1 + 1 + 2
	v2SiteHeaderExtra  = 4 + 4 + 4 + 4 + 8 // mask, body flags, window, overlap, stream limit
)

func estimateSiteHeaderSize(id string) int {
	return uint16FieldBytes + len(id) + siteHeaderFixBytes
}

func estimateRuleTableSize(rules []Rule) int {
	return siteRuleCountBytes + estimateRuleEntriesSize(rules)
}

func estimateRuleEntriesSize(rules []Rule) int {
	size := 0
	for _, rule := range rules {
		size += ruleEntryFixBytes + len(rule.Literal) + len(rule.RuleID)
	}
	return size
}
