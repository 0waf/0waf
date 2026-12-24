package main

import (
	"bytes"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/syslogfwd"
)

func TestLogSendDeliversIngestEnvelope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forward.sock")
	conn, err := net.ListenUnixgram(
		"unixgram",
		&net.UnixAddr{Name: path, Net: "unixgram"},
	)
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	defer conn.Close()

	received := make(chan []byte, 1)
	go func() {
		buf := make([]byte, syslogfwd.MaxIngestDatagramBytes+1)
		n, _, err := conn.ReadFromUnix(buf)
		if err == nil {
			received <- append([]byte(nil), buf[:n]...)
		}
	}()

	var stdout, stderr bytes.Buffer
	err = runWithInput(
		[]string{
			"log-send",
			"--socket", path,
			"--source", "entrypoint",
			"--level", "warn",
			"--pid", "42",
		},
		strings.NewReader("startup warning\n"),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("run log-send: %v", err)
	}
	select {
	case raw := <-received:
		msg, err := syslogfwd.ParseIngestEnvelope(raw, time.Now())
		if err != nil {
			t.Fatalf("ParseIngestEnvelope: %v", err)
		}
		if msg.Kind != syslogfwd.KindOpsLog ||
			msg.Source != syslogfwd.SourceEntrypoint ||
			msg.Severity != syslogfwd.SeverityWarning {
			t.Fatalf("unexpected message: %+v", msg)
		}
		var ops syslogfwd.OpsData
		if err := json.Unmarshal(msg.Data, &ops); err != nil {
			t.Fatalf("decode ops: %v", err)
		}
		if ops.Msg != "startup warning" || ops.PID != 42 || ops.Level != "warn" {
			t.Fatalf("unexpected ops payload: %+v", ops)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ingest datagram")
	}
}

func TestLogSendRejectsOversizedMessage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := runWithInput(
		[]string{"log-send", "--socket", "/tmp/does-not-matter"},
		strings.NewReader(strings.Repeat("x", syslogfwd.MaxOpsMessageBytes+1)),
		&stdout,
		&stderr,
	)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("error = %v, want size error", err)
	}
}
