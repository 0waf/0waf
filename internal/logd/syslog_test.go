package logd

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/syslogfwd"
)

type testSyslogReceiver struct {
	listener net.Listener
	lines    chan string
}

func newTestSyslogReceiver(t *testing.T) *testSyslogReceiver {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	receiver := &testSyslogReceiver{
		listener: ln,
		lines:    make(chan string, 64),
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					select {
					case receiver.lines <- strings.TrimSuffix(line, "\n"):
					default:
					}
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return receiver
}

func waitSyslogLine(t *testing.T, ch <-chan string, timeout time.Duration) string {
	t.Helper()
	select {
	case line := <-ch:
		return line
	case <-time.After(timeout):
		t.Fatal("timed out waiting for syslog message")
		return ""
	}
}

type testSyslogEnvelope struct {
	FormatVersion int             `json:"format_version"`
	Kind          string          `json:"kind"`
	Timestamp     string          `json:"ts"`
	Source        string          `json:"source"`
	Data          json.RawMessage `json:"data"`
}

func decodeTestSyslogLine(t *testing.T, line string) (string, testSyslogEnvelope) {
	t.Helper()
	idx := strings.Index(line, " - {")
	if idx < 0 {
		t.Fatalf("line has no RFC5424 separator: %q", line)
	}
	var envelope testSyslogEnvelope
	if err := json.Unmarshal([]byte(line[idx+3:]), &envelope); err != nil {
		t.Fatalf("decode envelope: %v\n%s", err, line)
	}
	if envelope.FormatVersion != syslogfwd.EnvelopeFormatVersion {
		t.Fatalf("format_version = %d", envelope.FormatVersion)
	}
	return line[:idx+2], envelope
}

func TestLogdSyslogHubForwardsEventsAuditAndOps(t *testing.T) {
	receiver := newTestSyslogReceiver(t)
	base := t.TempDir()
	eventsSocket := filepath.Join(base, "events.sock")
	forwardSocket := filepath.Join(base, "forward.sock")
	controlSocket := filepath.Join(base, "control.sock")
	cfg := config.DefaultSyslogConfig()
	cfg.Enabled = true
	cfg.Transport = "tcp"
	cfg.Address = receiver.listener.Addr().String()
	cfg.Timeout = "500ms"

	srv, _ := startTestServer(t, Options{
		SocketPath:    eventsSocket,
		ForwardSocket: forwardSocket,
		ControlSocket: controlSocket,
		EventDBPath:   filepath.Join(base, "events.db"),
		ArchiveDir:    filepath.Join(base, "archive"),
		QueueCapacity: 16,
		Syslog:        cfg,
	})
	admin := syslogfwd.NewAdminClient(controlSocket)
	if !waitForCondition(t, 2*time.Second, func() bool {
		status, err := admin.Status(context.Background())
		return err == nil && status.Connected
	}) {
		t.Fatalf("logd syslog did not connect: %+v", srv.Stats().Syslog)
	}
	for path, wantMode := range map[string]os.FileMode{
		forwardSocket: 0o660,
		controlSocket: 0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("%s mode = %o, want %o", path, info.Mode().Perm(), wantMode)
		}
	}

	event := testEvent("evt_syslog_1")
	event.Request = &Request{Query: "token=SUPER_SECRET&q=keep"}
	sendDatagram(t, eventsSocket, mustEventJSON(t, event))
	line := waitSyslogLine(t, receiver.lines, 2*time.Second)
	_, envelope := decodeTestSyslogLine(t, line)
	if envelope.Kind != syslogfwd.KindWAFEvent || envelope.Source != syslogfwd.SourceWAF {
		t.Fatalf("unexpected envelope %+v", envelope)
	}
	if strings.Contains(line, "SUPER_SECRET") || !strings.Contains(line, "q=keep") {
		t.Fatalf("WAF event redaction mismatch: %s", line)
	}
	if !waitForCondition(t, 2*time.Second, func() bool {
		return srv.Stats().Persisted == 1
	}) {
		t.Fatalf("event persistence affected: %+v", srv.Stats())
	}

	// Audit and operational sources are disabled by default.
	auditEnvelope, err := syslogfwd.EncodeAuditIngest(
		[]byte(`{"id":1,"ts":"2026-12-21T08:00:00Z","result":"success","action":"test","detail":{"password":"SECRET_AUDIT"}}`),
		time.Now(),
	)
	if err != nil {
		t.Fatalf("EncodeAuditIngest: %v", err)
	}
	sendDatagram(t, forwardSocket, auditEnvelope)
	opsEnvelope, err := syslogfwd.EncodeOpsIngest(
		syslogfwd.SourceEntrypoint,
		syslogfwd.OpsLevelInfo,
		7,
		"entrypoint test",
		map[string]any{"token": "SECRET_OPS"},
		time.Now(),
	)
	if err != nil {
		t.Fatalf("EncodeOpsIngest: %v", err)
	}
	sendDatagram(t, forwardSocket, opsEnvelope)
	select {
	case line := <-receiver.lines:
		t.Fatalf("disabled source forwarded a message: %s", line)
	case <-time.After(200 * time.Millisecond):
	}

	updated := cfg
	updated.Sources.Audit = true
	updated.Sources.Ops.Enabled = true
	updated.Sources.Ops.MinLevel = syslogfwd.OpsLevelDebug
	if _, err := admin.Apply(context.Background(), updated); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	sendDatagram(t, forwardSocket, auditEnvelope)
	sendDatagram(t, forwardSocket, opsEnvelope)
	got := make(map[string]testSyslogEnvelope)
	for len(got) < 2 {
		line := waitSyslogLine(t, receiver.lines, 2*time.Second)
		_, env := decodeTestSyslogLine(t, line)
		got[env.Kind] = env
		if strings.Contains(line, "SECRET_AUDIT") || strings.Contains(line, "SECRET_OPS") {
			t.Fatalf("ingress secret leaked: %s", line)
		}
	}
	if _, ok := got[syslogfwd.KindAuditEvent]; !ok {
		t.Fatalf("missing audit envelope: %+v", got)
	}
	if _, ok := got[syslogfwd.KindOpsLog]; !ok {
		t.Fatalf("missing ops envelope: %+v", got)
	}

	// Malformed ingress is counted without affecting other sources.
	sendDatagram(t, forwardSocket, []byte(`{"bad":`))
	if !waitForCondition(t, 2*time.Second, func() bool {
		return srv.Stats().Syslog != nil && srv.Stats().Syslog.IngestRejected >= 1
	}) {
		t.Fatalf("malformed ingress not counted: %+v", srv.Stats().Syslog)
	}

	// Test message.
	if _, err := admin.Test(context.Background()); err != nil {
		t.Fatalf("Test: %v", err)
	}
	line = waitSyslogLine(t, receiver.lines, 2*time.Second)
	_, envelope = decodeTestSyslogLine(t, line)
	if envelope.Kind != syslogfwd.KindSyslogTest {
		t.Fatalf("test message kind = %q", envelope.Kind)
	}
}

func TestLogdSyslogNginxErrorTailer(t *testing.T) {
	receiver := newTestSyslogReceiver(t)
	base := t.TempDir()
	nginxLog := filepath.Join(base, "nginx-error.log")
	if err := os.WriteFile(
		nginxLog,
		[]byte("2026/12/21 00:00:00 [info] old line\n"),
		0o600,
	); err != nil {
		t.Fatalf("write nginx log: %v", err)
	}
	cfg := config.DefaultSyslogConfig()
	cfg.Enabled = true
	cfg.Transport = "tcp"
	cfg.Address = receiver.listener.Addr().String()
	cfg.Timeout = "500ms"
	cfg.Sources.Events = false
	cfg.Sources.Audit = false
	cfg.Sources.Ops.Enabled = true
	cfg.Sources.Ops.MinLevel = syslogfwd.OpsLevelDebug
	cfg.Sources.Ops.WAFD = false
	cfg.Sources.Ops.Entrypoint = false
	cfg.Sources.Ops.Nginx = true
	cfg.Sources.Ops.NginxLogFile = nginxLog

	srv, _ := startTestServer(t, Options{
		SocketPath:    filepath.Join(base, "events.sock"),
		ForwardSocket: filepath.Join(base, "forward.sock"),
		ControlSocket: filepath.Join(base, "control.sock"),
		EventDBPath:   filepath.Join(base, "events.db"),
		Syslog:        cfg,
	})
	if !waitForCondition(t, 2*time.Second, func() bool {
		return srv.Stats().Syslog != nil && srv.Stats().Syslog.Connected
	}) {
		t.Fatalf("syslog did not connect: %+v", srv.Stats().Syslog)
	}
	select {
	case <-srv.nginxTailer.opened:
	case <-time.After(2 * time.Second):
		t.Fatal("nginx tailer did not open the error log")
	}
	file, err := os.OpenFile(nginxLog, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open nginx log: %v", err)
	}
	if _, err := file.WriteString(
		"2026/12/21 01:02:03 [error] request: \"GET /?token=NGINX_SECRET HTTP/1.1\" upstream failed\n",
	); err != nil {
		t.Fatalf("append nginx log: %v", err)
	}
	_ = file.Close()

	var line string
	select {
	case line = <-receiver.lines:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for nginx syslog message; syslog=%+v", srv.Stats().Syslog)
	}
	_, envelope := decodeTestSyslogLine(t, line)
	if envelope.Kind != syslogfwd.KindOpsLog || envelope.Source != syslogfwd.SourceNginx {
		t.Fatalf("unexpected nginx envelope %+v", envelope)
	}
	var data struct {
		Level  string         `json:"level"`
		Msg    string         `json:"msg"`
		Fields map[string]any `json:"fields"`
	}
	if err := json.Unmarshal(envelope.Data, &data); err != nil {
		t.Fatalf("decode ops data: %v", err)
	}
	if data.Level != "error" || data.Fields["nginx_level"] != "error" {
		t.Fatalf("level mapping mismatch: %+v", data)
	}
	if strings.Contains(data.Msg, "NGINX_SECRET") {
		t.Fatalf("nginx secret leaked: %s", data.Msg)
	}
	if strings.HasPrefix(data.Msg, "2026/12/21 00:00:00") {
		t.Fatalf("old nginx line was replayed: %s", data.Msg)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool) bool {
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
