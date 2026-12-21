package api

import (
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/ban"
	"github.com/0waf/0waf/pkg/banadmin"
)

type apiFakeBanCall struct {
	opcode byte
	body   []byte
}

// apiFakeBanModule serves the module side of the Unix-socket protocol for API
// tests. Commands are recorded, and LIST/SNAPSHOT responses return the runtime
// states configured by the test.
type apiFakeBanModule struct {
	path   string
	ln     net.Listener
	closed chan struct{}
	wg     sync.WaitGroup

	mu            sync.Mutex
	epoch         uint64
	revision      uint64
	states        []ban.RuntimeState
	policyEnabled bool
	policyScope   byte
	calls         []apiFakeBanCall
	failStatus    map[byte]uint16
}

func startAPIFakeBanModule(t *testing.T) *apiFakeBanModule {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "waf-api-ban-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	path := filepath.Join(dir, "ban.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("listen unix: %v", err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod unix socket: %v", err)
	}
	m := &apiFakeBanModule{
		path:       path,
		ln:         ln,
		closed:     make(chan struct{}),
		epoch:      42,
		revision:   1,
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

func (m *apiFakeBanModule) acceptLoop() {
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

func (m *apiFakeBanModule) serveConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	frameLen := binary.LittleEndian.Uint32(lenBuf[:])
	if frameLen < banadmin.HeaderBytes || frameLen > banadmin.MaxFrameBytes {
		return
	}
	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(conn, frame); err != nil {
		return
	}
	if frame[0] != banadmin.ProtocolVersion || binary.LittleEndian.Uint16(frame[2:4]) != 0 {
		return
	}
	opcode := frame[1]
	requestID := binary.LittleEndian.Uint32(frame[4:8])
	bodyLen := binary.LittleEndian.Uint32(frame[16:20])
	if bodyLen != frameLen-banadmin.HeaderBytes {
		return
	}
	body := append([]byte(nil), frame[banadmin.HeaderBytes:]...)

	m.mu.Lock()
	m.calls = append(m.calls, apiFakeBanCall{opcode: opcode, body: body})
	status, responseBody, revision := m.dispatchLocked(opcode, body)
	if forced, ok := m.failStatus[opcode]; ok {
		delete(m.failStatus, opcode)
		status = forced
		responseBody = nil
	}
	m.mu.Unlock()

	header := make([]byte, 4+banadmin.HeaderBytes)
	binary.LittleEndian.PutUint32(header[0:4], uint32(banadmin.HeaderBytes+len(responseBody)))
	header[4] = banadmin.ProtocolVersion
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

func (m *apiFakeBanModule) dispatchLocked(opcode byte, body []byte) (uint16, []byte, uint64) {
	switch opcode {
	case banadmin.OpHello:
		out := make([]byte, banadmin.StatsBytes)
		binary.LittleEndian.PutUint32(out[0:4], banadmin.ProtocolVersion)
		binary.LittleEndian.PutUint64(out[8:16], m.epoch)
		binary.LittleEndian.PutUint64(out[16:24], m.revision)
		binary.LittleEndian.PutUint64(out[32:40], uint64(len(m.callsForLocked(banadmin.OpReplaceManualRules))))
		binary.LittleEndian.PutUint64(out[40:48], 4096)
		binary.LittleEndian.PutUint64(out[48:56], uint64(len(m.states)))
		binary.LittleEndian.PutUint64(out[56:64], 131072)
		if m.policyEnabled {
			out[64] = 1
		}
		out[65] = m.policyScope
		return banadmin.StatusOK, out, m.revision
	case banadmin.OpReplaceManualRules:
		if len(body) < 4 {
			return banadmin.StatusInvalid, nil, m.revision
		}
		m.revision++
		return banadmin.StatusOK, nil, m.revision
	case banadmin.OpReplaceAutoPolicy:
		if len(body) != banadmin.PolicyWireBytes || body[0] > 1 || body[1] > 1 {
			return banadmin.StatusInvalid, nil, m.revision
		}
		m.policyEnabled = body[0] != 0
		m.policyScope = body[1]
		if !m.policyEnabled {
			m.states = nil
		}
		m.revision++
		return banadmin.StatusOK, nil, m.revision
	case banadmin.OpRestoreRuntimeState:
		m.revision++
		return banadmin.StatusOK, nil, m.revision
	case banadmin.OpListActive, banadmin.OpSnapshotState:
		if len(body) != 24 {
			return banadmin.StatusInvalid, nil, m.revision
		}
		page, err := apiFakeBanPage(m.states)
		if err != nil {
			return banadmin.StatusInvalid, nil, m.revision
		}
		return banadmin.StatusOK, page, m.revision
	case banadmin.OpRemoveAutoBan:
		if len(body) != 32 {
			return banadmin.StatusInvalid, nil, m.revision
		}
		m.revision++
		return banadmin.StatusOK, nil, m.revision
	case banadmin.OpClearSiteBans:
		if len(body) != 8 {
			return banadmin.StatusInvalid, nil, m.revision
		}
		m.revision++
		return banadmin.StatusOK, nil, m.revision
	default:
		return banadmin.StatusInvalid, nil, m.revision
	}
}

func apiFakeBanPage(states []ban.RuntimeState) ([]byte, error) {
	out := make([]byte, 12)
	binary.LittleEndian.PutUint32(out[0:4], 0)
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(states)))
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(states)))
	if len(states) == 0 {
		return out, nil
	}
	section, err := banadmin.EncodeStateSection(states)
	if err != nil {
		return nil, err
	}
	out = append(out, section[4:]...)
	return out, nil
}

func (m *apiFakeBanModule) callsForLocked(opcode byte) []apiFakeBanCall {
	out := make([]apiFakeBanCall, 0)
	for _, call := range m.calls {
		if call.opcode == opcode {
			out = append(out, call)
		}
	}
	return out
}

func (m *apiFakeBanModule) callsFor(opcode byte) []apiFakeBanCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callsForLocked(opcode)
}

func (m *apiFakeBanModule) setStates(states []ban.RuntimeState) {
	m.mu.Lock()
	m.states = append([]ban.RuntimeState(nil), states...)
	m.revision++
	m.mu.Unlock()
}

func (m *apiFakeBanModule) failNext(opcode byte, status uint16) {
	m.mu.Lock()
	m.failStatus[opcode] = status
	m.mu.Unlock()
}

func newBanAPIEnv(
	t *testing.T,
	configure func(*Options),
) (*testAPIEnv, *apiFakeBanModule, *banadmin.Service, string) {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	base := t.TempDir()
	clock := &testAPIClock{now: time.Date(2026, 12, 19, 4, 0, 0, 0, time.UTC)}
	fake := &fakeDeployer{}
	module := startAPIFakeBanModule(t)
	statePath := filepath.Join(base, "ban-state.bin")
	svc, err := banadmin.New(banadmin.Options{
		Store:      st,
		SocketPath: module.path,
		StatePath:  statePath,
		Now:        clock.Now,
	})
	if err != nil {
		t.Fatalf("banadmin.New: %v", err)
	}
	options := Options{
		Now:  clock.Now,
		Bans: svc,
		Apply: ApplyOptions{
			ArtifactsRoot:           filepath.Join(base, "artifacts"),
			InstallRoot:             filepath.Join(base, "install"),
			DiagnosticsStatusListen: "127.0.0.1:28080",
			Deployer:                fake,
		},
	}
	if configure != nil {
		configure(&options)
	}
	ts := httptest.NewServer(NewWithOptions(st, nil, options))
	t.Cleanup(ts.Close)
	env := &testAPIEnv{
		ts:            ts,
		st:            st,
		deployer:      fake,
		clock:         clock,
		artifactsRoot: options.Apply.ArtifactsRoot,
		installRoot:   options.Apply.InstallRoot,
	}
	return env, module, svc, statePath
}
