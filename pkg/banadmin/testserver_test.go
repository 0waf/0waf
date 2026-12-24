package banadmin

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/pkg/ban"
)

type fakeCall struct {
	opcode byte
	body   []byte
}

// fakeModule is a small in-memory implementation of the NGINX ban admin
// protocol used by client and sync-service tests. It stores wire entries using
// the same entry layout as the module so client responses are exercised.
type fakeModule struct {
	path   string
	ln     net.Listener
	closed chan struct{}
	wg     sync.WaitGroup

	mu            sync.Mutex
	epoch         uint64
	revision      uint64
	now           uint64
	manualBody    []byte
	policyBody    []byte
	policyEnabled bool
	policyScope   byte
	entries       map[string]RuntimeEntry
	calls         []fakeCall
	failStatus    map[byte]uint16
}

func startFakeModule(t *testing.T) *fakeModule {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "waf-ban-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	socketPath := filepath.Join(dir, "ban.sock")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("listen unix: %v", err)
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod unix socket: %v", err)
	}
	m := &fakeModule{
		path:       socketPath,
		ln:         ln,
		closed:     make(chan struct{}),
		epoch:      42,
		revision:   1,
		now:        1000,
		entries:    make(map[string]RuntimeEntry),
		failStatus: make(map[byte]uint16),
	}
	m.wg.Add(1)
	go m.acceptLoop()
	t.Cleanup(func() {
		close(m.closed)
		_ = ln.Close()
		m.wg.Wait()
		_ = os.RemoveAll(dir)
	})
	return m
}

func (m *fakeModule) acceptLoop() {
	defer m.wg.Done()
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
				continue
			}
		}
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.serveConn(conn)
		}()
	}
}

func (m *fakeModule) serveConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	frameLen := binary.LittleEndian.Uint32(lenBuf[:])
	if frameLen < HeaderBytes || frameLen > MaxFrameBytes {
		return
	}
	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(conn, frame); err != nil {
		return
	}
	if frame[0] != ProtocolVersion || binary.LittleEndian.Uint16(frame[2:4]) != 0 {
		return
	}
	opcode := frame[1]
	requestID := binary.LittleEndian.Uint32(frame[4:8])
	bodyLen := binary.LittleEndian.Uint32(frame[16:20])
	if bodyLen != frameLen-HeaderBytes {
		return
	}
	body := append([]byte(nil), frame[HeaderBytes:]...)

	m.mu.Lock()
	m.calls = append(m.calls, fakeCall{opcode: opcode, body: body})
	status, responseBody, revision := m.dispatchLocked(opcode, body)
	if forced, ok := m.failStatus[opcode]; ok {
		delete(m.failStatus, opcode)
		status = forced
		responseBody = nil
	}
	m.mu.Unlock()

	header := make([]byte, 4+HeaderBytes)
	binary.LittleEndian.PutUint32(header[0:4], uint32(HeaderBytes+len(responseBody)))
	header[4] = ProtocolVersion
	header[5] = opcode
	binary.LittleEndian.PutUint16(header[6:8], status)
	binary.LittleEndian.PutUint32(header[8:12], requestID)
	binary.LittleEndian.PutUint64(header[12:20], revision)
	binary.LittleEndian.PutUint32(header[20:24], uint32(len(responseBody)))
	_, _ = conn.Write(header)
	if len(responseBody) != 0 {
		_, _ = conn.Write(responseBody)
	}
}

func (m *fakeModule) dispatchLocked(opcode byte, body []byte) (uint16, []byte, uint64) {
	switch opcode {
	case OpHello:
		if len(body) != 0 {
			return StatusInvalid, nil, m.revision
		}
		out := make([]byte, StatsBytes)
		binary.LittleEndian.PutUint32(out[0:4], ProtocolVersion)
		binary.LittleEndian.PutUint64(out[8:16], m.epoch)
		binary.LittleEndian.PutUint64(out[16:24], m.revision)
		binary.LittleEndian.PutUint64(out[32:40], 0)
		binary.LittleEndian.PutUint64(out[40:48], 4096)
		binary.LittleEndian.PutUint64(out[48:56], uint64(len(m.entries)))
		binary.LittleEndian.PutUint64(out[56:64], 131072)
		if m.policyEnabled {
			out[64] = 1
		}
		out[65] = m.policyScope
		return StatusOK, out, m.revision
	case OpReplaceManualRules:
		if len(body) < 4 {
			return StatusInvalid, nil, m.revision
		}
		m.manualBody = append([]byte(nil), body...)
		m.revision++
		return StatusOK, nil, m.revision
	case OpReplaceAutoPolicy:
		if len(body) != PolicyWireBytes || body[0] > 1 || body[1] > 1 {
			return StatusInvalid, nil, m.revision
		}
		m.policyBody = append([]byte(nil), body...)
		m.policyEnabled = body[0] != 0
		m.policyScope = body[1]
		if !m.policyEnabled {
			m.entries = make(map[string]RuntimeEntry)
		}
		m.revision++
		return StatusOK, nil, m.revision
	case OpRestoreRuntimeState:
		if len(body) < 4 {
			return StatusInvalid, nil, m.revision
		}
		count := binary.LittleEndian.Uint32(body[0:4])
		if uint64(len(body)) != 4+uint64(count)*StateWireBytes {
			return StatusInvalid, nil, m.revision
		}
		for i := uint32(0); i < count; i++ {
			pos := 4 + int(i)*StateWireBytes
			entry, err := decodeRuntimeEntry(body[pos : pos+StateWireBytes])
			if err != nil {
				return StatusInvalid, nil, m.revision
			}
			m.entries[entryKey(entry.Scope, entry.SiteHash, entry.Family, entry.IP)] = entry
		}
		m.revision++
		return StatusOK, nil, m.revision
	case OpListActive, OpSnapshotState:
		if len(body) != 24 {
			return StatusInvalid, nil, m.revision
		}
		cursor := binary.LittleEndian.Uint32(body[0:4])
		limit := binary.LittleEndian.Uint32(body[4:8])
		if limit == 0 || limit > 500 {
			limit = 200
		}
		activeOnly := body[8] != 0
		scopeFilter := body[9]
		siteHashFilter := binary.LittleEndian.Uint64(body[16:24])
		entries := m.filteredEntriesLocked(
			opcode == OpListActive && activeOnly,
			scopeFilter, siteHashFilter,
		)
		total := uint32(len(entries))
		var page []RuntimeEntry
		var next uint32
		if int(cursor) < len(entries) {
			end := int(cursor) + int(limit)
			if end > len(entries) {
				end = len(entries)
			}
			page = entries[cursor:end]
			if end < len(entries) {
				next = uint32(end)
			}
		}
		return StatusOK, encodeSnapshotPage(next, total, page), m.revision
	case OpRemoveAutoBan:
		if len(body) != 32 || body[0] > 1 || binary.LittleEndian.Uint16(body[2:4]) != 0 ||
			binary.LittleEndian.Uint32(body[28:32]) != 0 {
			return StatusInvalid, nil, m.revision
		}
		scope, err := scopeFromWire(body[0])
		if err != nil {
			return StatusInvalid, nil, m.revision
		}
		raw := [16]byte{}
		copy(raw[:], body[12:28])
		ip, err := decodeIP(body[1], raw)
		if err != nil {
			return StatusInvalid, nil, m.revision
		}
		key := entryKey(scope, binary.LittleEndian.Uint64(body[4:12]), body[1], ip)
		if _, ok := m.entries[key]; !ok {
			return StatusNotFound, nil, m.revision
		}
		delete(m.entries, key)
		m.revision++
		return StatusOK, nil, m.revision
	case OpClearSiteBans:
		if len(body) != 8 {
			return StatusInvalid, nil, m.revision
		}
		siteHash := binary.LittleEndian.Uint64(body)
		for key, entry := range m.entries {
			if entry.Scope == ban.ScopeSite && entry.SiteHash == siteHash {
				delete(m.entries, key)
			}
		}
		m.revision++
		return StatusOK, nil, m.revision
	default:
		return StatusInvalid, nil, m.revision
	}
}

func (m *fakeModule) filteredEntriesLocked(
	activeOnly bool,
	scopeFilter byte,
	siteHashFilter uint64,
) []RuntimeEntry {
	keys := make([]string, 0, len(m.entries))
	for key := range m.entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]RuntimeEntry, 0, len(keys))
	for _, key := range keys {
		entry := m.entries[key]
		if activeOnly && entry.BanUntilSec <= m.now {
			continue
		}
		if scopeFilter == 1 && entry.Scope != ban.ScopeSite {
			continue
		}
		if scopeFilter == 2 && entry.Scope != ban.ScopeGlobal {
			continue
		}
		if siteHashFilter != 0 && (entry.Scope != ban.ScopeSite || entry.SiteHash != siteHashFilter) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func encodeSnapshotPage(next, total uint32, entries []RuntimeEntry) []byte {
	out := make([]byte, 12, 12+len(entries)*StateWireBytes)
	binary.LittleEndian.PutUint32(out[0:4], next)
	binary.LittleEndian.PutUint32(out[4:8], total)
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(entries)))
	for _, entry := range entries {
		out = append(out, encodeRuntimeEntryWire(entry)...)
	}
	return out
}

func encodeRuntimeEntryWire(entry RuntimeEntry) []byte {
	scope, _ := scopeWire(entry.Scope)
	family, addr, _ := encodeIP(entry.IP)
	out := make([]byte, StateWireBytes)
	out[0] = scope
	out[1] = family
	binary.LittleEndian.PutUint64(out[4:12], entry.SiteHash)
	copy(out[12:28], addr[:])
	binary.LittleEndian.PutUint32(out[28:32], entry.DayKeyDays)
	binary.LittleEndian.PutUint32(out[32:36], entry.DailyBanCount)
	binary.LittleEndian.PutUint32(out[36:40], entry.TierIndex)
	binary.LittleEndian.PutUint32(out[40:44], entry.OffenseCount)
	binary.LittleEndian.PutUint64(out[48:56], entry.BanUntilSec)
	binary.LittleEndian.PutUint64(out[56:64], entry.OffenseWindowStartSec)
	binary.LittleEndian.PutUint64(out[64:72], entry.LastTriggerSec)
	return out
}

func entryKey(scope ban.Scope, siteHash uint64, family uint8, ip string) string {
	buf := make([]byte, 0, 32)
	buf = append(buf, byte(scope[0]), byte(scope[1]), family)
	for i := 0; i < 8; i++ {
		buf = append(buf, byte(siteHash>>(8*i)))
	}
	return string(buf) + ip
}

func (m *fakeModule) callsFor(opcode byte) []fakeCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]fakeCall, 0)
	for _, call := range m.calls {
		if call.opcode == opcode {
			out = append(out, call)
		}
	}
	return out
}

func (m *fakeModule) setEpoch(epoch uint64) {
	m.mu.Lock()
	m.epoch = epoch
	m.mu.Unlock()
}

func (m *fakeModule) setEntries(entries []RuntimeEntry) {
	m.mu.Lock()
	m.entries = make(map[string]RuntimeEntry, len(entries))
	for _, entry := range entries {
		m.entries[entryKey(entry.Scope, entry.SiteHash, entry.Family, entry.IP)] = entry
	}
	m.revision++
	m.mu.Unlock()
}

func (m *fakeModule) entrySnapshot() []RuntimeEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.filteredEntriesLocked(false, 0, 0)
}

func (m *fakeModule) failNext(opcode byte, status uint16) {
	m.mu.Lock()
	m.failStatus[opcode] = status
	m.mu.Unlock()
}

func (m *fakeModule) reset() {
	m.mu.Lock()
	m.manualBody = nil
	m.policyBody = nil
	m.policyEnabled = false
	m.policyScope = 0
	m.entries = make(map[string]RuntimeEntry)
	m.revision++
	m.mu.Unlock()
}
