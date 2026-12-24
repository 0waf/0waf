package syslogfwd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/config"
)

func waitCondition(t *testing.T, timeout time.Duration, fn func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func testSyslogConfig(addr string) config.SyslogConfig {
	cfg := config.DefaultSyslogConfig()
	cfg.Enabled = true
	cfg.Transport = "tcp"
	cfg.Address = addr
	cfg.Timeout = "500ms"
	return cfg
}

type tcpSyslogReceiver struct {
	listener net.Listener
	lines    chan string
	done     chan struct{}
}

func newTCPSyslogReceiver(t *testing.T) *tcpSyslogReceiver {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	r := &tcpSyslogReceiver{
		listener: ln,
		lines:    make(chan string, 64),
		done:     make(chan struct{}),
	}
	go func() {
		defer close(r.done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go r.readConn(conn)
		}
	}()
	return r
}

func (r *tcpSyslogReceiver) readConn(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSuffix(line, "\n")
		select {
		case r.lines <- line:
		default:
		}
	}
}

func (r *tcpSyslogReceiver) close() {
	_ = r.listener.Close()
}

func TestManagerForwardsWAFEventAndDefaultSourceSwitches(t *testing.T) {
	receiver := newTCPSyslogReceiver(t)
	defer receiver.close()
	cfg := testSyslogConfig(receiver.listener.Addr().String())
	if !cfg.Sources.Events || cfg.Sources.Audit || cfg.Sources.Ops.Enabled {
		t.Fatal("unexpected default source switches")
	}
	manager, err := NewManager(nil, cfg, "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer manager.Close(0)
	if !waitCondition(t, 2*time.Second, func() bool { return manager.Status().Connected }) {
		t.Fatalf("manager did not connect: %+v", manager.Status())
	}

	event := map[string]any{
		"schema_version": 1,
		"event_id":       "evt_1",
		"ts":             "2026-12-21T08:00:00.123456789Z",
		"site_id":        "site_a",
		"action":         "block",
	}
	raw, _ := json.Marshal(event)
	if !manager.EnqueueWAFEvent(raw, time.Date(2026, 12, 21, 8, 0, 0, 123456789, time.UTC), SeverityWarning) {
		t.Fatal("enqueue WAF event failed")
	}
	line := receiveLine(t, receiver.lines)
	header, envelope := parseSyslogLine(t, line)
	if !strings.Contains(header, "<132>1 ") || !strings.Contains(header, " waf-event -") {
		t.Fatalf("unexpected header %q", header)
	}
	if envelope.Kind != KindWAFEvent || envelope.Source != SourceWAF {
		t.Fatalf("unexpected envelope %+v", envelope)
	}
	var data map[string]any
	if err := json.Unmarshal(envelope.Data, &data); err != nil {
		t.Fatalf("decode event data: %v", err)
	}
	if data["event_id"] != "evt_1" {
		t.Fatalf("event_id = %v", data["event_id"])
	}

	// Audit and ops are off by default.
	audit := json.RawMessage(`{"id":1,"ts":"2026-12-21T08:00:00Z","result":"success","action":"test"}`)
	if manager.EnqueueAudit(audit, time.Now(), "success") {
		t.Fatal("audit was forwarded while disabled")
	}
	if manager.EnqueueOps(OpsRecord{Source: SourceControl, Level: OpsLevelInfo, Message: "ops"}) {
		t.Fatal("ops was forwarded while disabled")
	}

	// Enabling audit keeps the existing connection and filters correctly.
	cfg.Sources.Audit = true
	status, err := manager.Apply(cfg)
	if err != nil {
		t.Fatalf("Apply sources: %v", err)
	}
	if !status.Enabled || !status.Lanes.Audit.Enabled {
		t.Fatalf("unexpected status after source update: %+v", status)
	}
	if !manager.EnqueueAudit(audit, time.Now(), "success") {
		t.Fatal("enabled audit was not forwarded")
	}
	line = receiveLine(t, receiver.lines)
	header, envelope = parseSyslogLine(t, line)
	if !strings.Contains(header, " audit-event -") || envelope.Kind != KindAuditEvent {
		t.Fatalf("unexpected audit message: %q", line)
	}
	if !waitCondition(t, time.Second, func() bool {
		return manager.Status().Lanes.Audit.Sent == 1
	}) {
		t.Fatalf("audit sent counter not updated: %+v", manager.Status())
	}
}

type parsedEnvelope struct {
	FormatVersion int             `json:"format_version"`
	Kind          string          `json:"kind"`
	Timestamp     string          `json:"ts"`
	Source        string          `json:"source"`
	Data          json.RawMessage `json:"data"`
}

func parseSyslogLine(t *testing.T, line string) (string, parsedEnvelope) {
	t.Helper()
	idx := strings.Index(line, " - {")
	if idx < 0 {
		t.Fatalf("syslog line has no structured-data separator: %q", line)
	}
	header := line[:idx+2]
	payload := line[idx+3:]
	var envelope parsedEnvelope
	if err := json.Unmarshal([]byte(payload), &envelope); err != nil {
		t.Fatalf("decode envelope from %q: %v", payload, err)
	}
	if envelope.FormatVersion != EnvelopeFormatVersion {
		t.Fatalf("format_version = %d", envelope.FormatVersion)
	}
	return header, envelope
}

func receiveLine(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case line := <-ch:
		return line
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for syslog line")
		return ""
	}
}

func TestManagerTestMessageAndOversizeDrop(t *testing.T) {
	receiver := newTCPSyslogReceiver(t)
	defer receiver.close()
	cfg := testSyslogConfig(receiver.listener.Addr().String())
	cfg.MaxMessageBytes = 512
	cfg.QueueMaxBytes = 64 << 10
	manager, err := NewManager(nil, cfg, "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer manager.Close(0)
	if !waitCondition(t, 2*time.Second, func() bool { return manager.Status().Connected }) {
		t.Fatalf("manager did not connect")
	}
	tested, err := manager.Test(context.Background())
	if err != nil || tested.IsZero() {
		t.Fatalf("Test: %v", err)
	}
	line := receiveLine(t, receiver.lines)
	header, envelope := parseSyslogLine(t, line)
	if !strings.Contains(header, " syslog-test -") || envelope.Kind != KindSyslogTest {
		t.Fatalf("unexpected test message: %q", line)
	}

	big := json.RawMessage(`{"schema_version":1,"event_id":"evt_big","data":"` + strings.Repeat("x", 700) + `"}`)
	if manager.EnqueueWAFEvent(big, time.Now(), SeverityInfo) {
		t.Fatal("oversize event was accepted")
	}
	if got := manager.Status().Lanes.Events.OversizedDropped; got != 1 {
		t.Fatalf("oversized counter = %d", got)
	}
}

func TestManagerUDPTransport(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer conn.Close()
	cfg := config.DefaultSyslogConfig()
	cfg.Enabled = true
	cfg.Transport = "udp"
	cfg.Address = conn.LocalAddr().String()
	cfg.Timeout = "500ms"
	manager, err := NewManager(nil, cfg, "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer manager.Close(0)
	if !waitCondition(t, 2*time.Second, func() bool { return manager.Status().Connected }) {
		t.Fatalf("UDP manager did not connect: %+v", manager.Status())
	}
	raw := json.RawMessage(`{"schema_version":1,"event_id":"udp_1","action":"block"}`)
	if !manager.EnqueueWAFEvent(raw, time.Now(), SeverityWarning) {
		t.Fatal("UDP enqueue failed")
	}
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom UDP: %v", err)
	}
	_, envelope := parseSyslogLine(t, string(buf[:n]))
	if envelope.Kind != KindWAFEvent {
		t.Fatalf("UDP envelope = %+v", envelope)
	}
}

func TestLaneQueueDropsOldestWithinCountAndByteLimits(t *testing.T) {
	var q laneQueue
	if dropped := q.push([]byte("a"), 2, 100); dropped != 0 {
		t.Fatalf("first push dropped %d", dropped)
	}
	if dropped := q.push([]byte("b"), 2, 100); dropped != 0 {
		t.Fatalf("second push dropped %d", dropped)
	}
	if dropped := q.push([]byte("c"), 2, 100); dropped != 1 {
		t.Fatalf("overflow dropped %d, want 1", dropped)
	}
	if got := string(q.pop()); got != "b" {
		t.Fatalf("first pop = %q, want b", got)
	}
	if got := string(q.pop()); got != "c" {
		t.Fatalf("second pop = %q, want c", got)
	}

	var byBytes laneQueue
	if dropped := byBytes.push([]byte("aa"), 10, 3); dropped != 0 {
		t.Fatalf("byte push 1 dropped %d", dropped)
	}
	if dropped := byBytes.push([]byte("bb"), 10, 3); dropped != 1 {
		t.Fatalf("byte overflow dropped %d, want 1", dropped)
	}
	if got := string(byBytes.pop()); got != "bb" {
		t.Fatalf("byte pop = %q, want bb", got)
	}
}

func TestTeeHandlerPreservesStderrAndForwardsRecord(t *testing.T) {
	var logs bytes.Buffer
	next := slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})
	var got OpsRecord
	logger := slog.New(NewTeeHandler(next, SourceControl, func(rec OpsRecord) {
		got = rec
	}))
	logger.Warn("control warning", "count", 2, "group", slog.GroupValue(
		slog.String("key", "value"),
	))
	if !strings.Contains(logs.String(), `"msg":"control warning"`) {
		t.Fatalf("underlying output missing message: %s", logs.String())
	}
	if got.Source != SourceControl ||
		got.Level != OpsLevelWarn ||
		got.Message != "control warning" ||
		got.Fields["count"] != int64(2) {
		t.Fatalf("unexpected tee record: %+v", got)
	}
	if got.Fields["group.key"] != "value" {
		t.Fatalf("group fields = %#v", got.Fields)
	}
}

func TestSanitizeTextAndOpsData(t *testing.T) {
	raw := "GET /x?token=secret&q=ok Authorization: Bearer abc.def.ghi jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig password=hunter2"
	clean := SanitizeText(raw, 4096)
	for _, bad := range []string{"secret", "abc.def.ghi", "hunter2", "eyJhbGci"} {
		if strings.Contains(clean, bad) {
			t.Fatalf("sanitized text still contains %q: %q", bad, clean)
		}
	}
	if !strings.Contains(clean, "q=ok") && !strings.Contains(clean, "q=[REDACTED]") {
		// URL query values are redacted wholesale by textutil; either form is safe.
		t.Fatalf("unexpected sanitized text %q", clean)
	}

	fields := map[string]any{
		"password": "secret",
		"nested": map[string]any{
			"authorization": "Bearer abc",
			"ok":            "visible",
		},
	}
	data, level, severity, err := BuildOpsData("info", 42, "hello", fields)
	if err != nil {
		t.Fatalf("BuildOpsData: %v", err)
	}
	if level != OpsLevelInfo || severity != SeverityInfo {
		t.Fatalf("level=%q severity=%d", level, severity)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if strings.Contains(string(data), "secret") || strings.Contains(string(data), "Bearer abc") {
		t.Fatalf("ops data leaked secret: %s", data)
	}
	fieldsDecoded := decoded["fields"].(map[string]any)
	if fieldsDecoded["password"] != "[REDACTED]" {
		t.Fatalf("password field = %v", fieldsDecoded["password"])
	}
}

func TestParseIngestEnvelope(t *testing.T) {
	payload, err := EncodeOpsIngest(
		SourceEntrypoint,
		OpsLevelWarn,
		12,
		"startup warning",
		map[string]any{"token": "abc"},
		time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatalf("EncodeOpsIngest: %v", err)
	}
	msg, err := ParseIngestEnvelope(payload, time.Now())
	if err != nil {
		t.Fatalf("ParseIngestEnvelope: %v", err)
	}
	if msg.Kind != KindOpsLog || msg.Source != SourceEntrypoint || msg.Severity != SeverityWarning {
		t.Fatalf("parsed message %+v", msg)
	}
	if strings.Contains(string(msg.Data), "abc") {
		t.Fatalf("ops data leaked token: %s", msg.Data)
	}

	bad := []byte(`{"schema_version":1,"kind":"audit","source":"nginx","ts":"2026-12-21T08:00:00Z","data":{}}`)
	if _, err := ParseIngestEnvelope(bad, time.Now()); err == nil {
		t.Fatal("accepted audit from nginx source")
	}
}

func TestLocalClientDeliversToUnixgramSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forward.sock")
	conn, err := net.ListenUnixgram(
		"unixgram",
		&net.UnixAddr{Name: path, Net: "unixgram"},
	)
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	defer conn.Close()

	client := NewLocalClient(path)
	defer client.Close()
	if !client.SendOps(OpsRecord{
		Timestamp: time.Now(),
		Source:    SourceControl,
		Level:     OpsLevelWarn,
		PID:       9,
		Message:   "local client test",
		Fields:    map[string]any{"password": "hidden"},
	}) {
		t.Fatal("SendOps returned false")
	}
	buf := make([]byte, MaxIngestDatagramBytes+1)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := conn.ReadFromUnix(buf)
	if err != nil {
		t.Fatalf("ReadFromUnix: %v", err)
	}
	msg, err := ParseIngestEnvelope(buf[:n], time.Now())
	if err != nil {
		t.Fatalf("ParseIngestEnvelope: %v", err)
	}
	if msg.Kind != KindOpsLog || msg.Source != SourceControl {
		t.Fatalf("unexpected message: %+v", msg)
	}
	if strings.Contains(string(msg.Data), "hidden") {
		t.Fatalf("local client leaked secret: %s", msg.Data)
	}
}

func TestSendIngestOnceDeliversPayload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forward.sock")
	conn, err := net.ListenUnixgram(
		"unixgram",
		&net.UnixAddr{Name: path, Net: "unixgram"},
	)
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	defer conn.Close()
	payload, err := EncodeOpsIngest(
		SourceEntrypoint,
		OpsLevelInfo,
		1,
		"one shot",
		nil,
		time.Now(),
	)
	if err != nil {
		t.Fatalf("EncodeOpsIngest: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := SendIngestOnce(ctx, path, payload); err != nil {
		t.Fatalf("SendIngestOnce: %v", err)
	}
	buf := make([]byte, MaxIngestDatagramBytes+1)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := conn.ReadFromUnix(buf)
	if err != nil {
		t.Fatalf("ReadFromUnix: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestManagerTLSVerificationAndInsecureSkip(t *testing.T) {
	caFile, _, _, cert := generateTLSMaterial(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	received := make(chan string, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				line, err := reader.ReadString('\n')
				if err == nil {
					received <- strings.TrimSuffix(line, "\n")
				}
			}(conn)
		}
	}()

	cfg := testSyslogConfig(ln.Addr().String())
	cfg.Transport = "tls"
	raw := json.RawMessage(`{"schema_version":1,"event_id":"tls_1","action":"block"}`)

	// Default verification rejects the self-signed server certificate.
	failCfg := cfg
	failMgr, err := NewManager(nil, failCfg, "")
	if err != nil {
		t.Fatalf("NewManager tls fail case: %v", err)
	}
	if !waitCondition(t, 2*time.Second, func() bool {
		return failMgr.Status().LastError != ""
	}) {
		t.Fatalf("TLS verification did not fail: %+v", failMgr.Status())
	}
	if failMgr.Status().Connected {
		t.Fatal("untrusted TLS server was reported connected")
	}
	failMgr.Close(0)

	// Custom CA succeeds.
	caCfg := cfg
	caCfg.TLS.CAFile = caFile
	caMgr, err := NewManager(nil, caCfg, "")
	if err != nil {
		t.Fatalf("NewManager custom CA: %v", err)
	}
	if !waitCondition(t, 2*time.Second, func() bool { return caMgr.Status().Connected }) {
		t.Fatalf("custom CA did not connect: %+v", caMgr.Status())
	}
	if !caMgr.EnqueueWAFEvent(raw, time.Now(), SeverityWarning) {
		t.Fatal("custom CA enqueue failed")
	}
	receiveLine(t, received)
	caMgr.Close(0)

	// Explicit skip verification succeeds and logs a warning.
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	skipCfg := cfg
	skipCfg.TLS.InsecureSkipVerify = true
	skipMgr, err := NewManager(logger, skipCfg, "")
	if err != nil {
		t.Fatalf("NewManager skip verify: %v", err)
	}
	if !waitCondition(t, 2*time.Second, func() bool { return skipMgr.Status().Connected }) {
		t.Fatalf("skip verify did not connect: %+v", skipMgr.Status())
	}
	if !skipMgr.EnqueueWAFEvent(raw, time.Now(), SeverityWarning) {
		t.Fatal("skip verify enqueue failed")
	}
	receiveLine(t, received)
	skipMgr.Close(0)
	if !strings.Contains(logs.String(), "verification is disabled") {
		t.Fatalf("missing insecure TLS warning log: %s", logs.String())
	}
}

func TestTLSClientKeyPermissionAndSymlinkChecks(t *testing.T) {
	caFile, certFile, keyFile, _ := generateTLSMaterial(t)
	cfg := testSyslogConfig("127.0.0.1:6514")
	cfg.Transport = "tls"
	cfg.TLS.CAFile = caFile
	cfg.TLS.ClientCertFile = certFile
	cfg.TLS.ClientKeyFile = keyFile
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatalf("chmod key: %v", err)
	}
	if _, err := resolveTransport(cfg); err == nil ||
		!strings.Contains(err.Error(), "private key permissions") {
		t.Fatalf("world-readable key error = %v", err)
	}
	if err := os.Chmod(keyFile, 0o600); err != nil {
		t.Fatalf("chmod key back: %v", err)
	}
	link := filepath.Join(t.TempDir(), "ca-link.pem")
	if err := os.Symlink(caFile, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	cfg.TLS.CAFile = link
	if _, err := resolveTransport(cfg); err == nil ||
		!strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink CA error = %v", err)
	}
}

func TestAdminSocketRoundTrip(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	cfg := config.DefaultSyslogConfig()
	cfg.Enabled = true
	cfg.Transport = "tcp"
	cfg.Address = "127.0.0.1:1"
	manager, err := NewManager(nil, cfg, "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer manager.Close(0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = ServeAdmin(ctx, ln, []uint32{uint32(os.Geteuid())}, func(
			_ context.Context,
			req AdminRequest,
		) AdminResponse {
			switch req.Op {
			case "status":
				return AdminResponse{OK: true, Status: manager.Status()}
			case "apply":
				if req.Config == nil {
					return AdminResponse{OK: false, Error: "missing config"}
				}
				status, err := manager.Apply(*req.Config)
				if err != nil {
					return AdminResponse{OK: false, Error: err.Error()}
				}
				return AdminResponse{OK: true, Status: status}
			case "test":
				at, err := manager.Test(context.Background())
				if err != nil {
					return AdminResponse{OK: false, Error: err.Error()}
				}
				return AdminResponse{OK: true, TestedAt: at.Format(time.RFC3339Nano)}
			default:
				return AdminResponse{OK: false, Error: "unknown op"}
			}
		})
	}()
	client := NewAdminClient(socket)
	status, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !status.Enabled {
		t.Fatalf("status not enabled: %+v", status)
	}
	next := cfg
	next.Sources.Audit = true
	status, err = client.Apply(context.Background(), next)
	if err != nil || !status.Lanes.Audit.Enabled {
		t.Fatalf("Apply: %+v %v", status, err)
	}
	cancel()
}

func generateTLSMaterial(t *testing.T) (string, string, string, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	serverPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})
	keyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	if err := os.WriteFile(certFile, serverPEM, 0o644); err != nil {
		t.Fatalf("write server cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write server key: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}
	return caFile, certFile, keyFile, cert
}
