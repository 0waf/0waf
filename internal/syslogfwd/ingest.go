package syslogfwd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/0waf/0waf/pkg/jsonstrict"
)

const localWriteTimeout = 250 * time.Millisecond

// ParseIngestEnvelope validates a local audit/ops ingress datagram.
func ParseIngestEnvelope(raw []byte, now time.Time) (Message, error) {
	if len(raw) == 0 || len(raw) > MaxIngestDatagramBytes {
		return Message{}, errors.New("ingest envelope size is invalid")
	}
	var env IngestEnvelope
	if err := jsonstrict.Decode(raw, &env); err != nil {
		return Message{}, fmt.Errorf("decode ingest envelope: %w", err)
	}
	if env.SchemaVersion != 1 {
		return Message{}, errors.New("ingest envelope schema_version must be 1")
	}
	ts, err := time.Parse(time.RFC3339Nano, env.Timestamp)
	if err != nil || ts.IsZero() {
		return Message{}, errors.New("ingest envelope ts is invalid")
	}
	if len(env.Data) == 0 || len(env.Data) > MaxIngestDataBytes || !json.Valid(env.Data) {
		return Message{}, errors.New("ingest envelope data must be bounded valid JSON")
	}
	switch env.Kind {
	case "audit":
		if env.Source != SourceControl {
			return Message{}, errors.New("audit ingest source must be control")
		}
		safe, object, err := sanitizeJSONObject(env.Data, MaxIngestDataBytes)
		if err != nil {
			return Message{}, err
		}
		result, _ := object["result"].(string)
		if result != "success" && result != "failure" {
			return Message{}, errors.New("audit ingest result is invalid")
		}
		severity := SeverityInfo
		if result == "failure" {
			severity = SeverityWarning
		}
		return Message{
			Kind:      KindAuditEvent,
			Source:    SourceControl,
			Timestamp: ts,
			Severity:  severity,
			Data:      safe,
		}, nil
	case "ops":
		switch env.Source {
		case SourceControl, SourceDeployer, SourceLogd, SourceEntrypoint:
		default:
			return Message{}, errors.New("unsupported ops ingest source")
		}
		var ops OpsData
		if err := jsonstrict.Decode(env.Data, &ops); err != nil {
			return Message{}, fmt.Errorf("decode ops ingest data: %w", err)
		}
		if ops.PID < 0 {
			return Message{}, errors.New("ops ingest pid must not be negative")
		}
		data, canonical, severity, err := BuildOpsData(
			ops.Level,
			ops.PID,
			ops.Msg,
			ops.Fields,
		)
		if err != nil {
			return Message{}, err
		}
		return Message{
			Kind:      KindOpsLog,
			Source:    env.Source,
			Timestamp: ts,
			Severity:  severity,
			OpsLevel:  canonical,
			Data:      data,
		}, nil
	default:
		return Message{}, errors.New("unsupported ingest envelope kind")
	}
}

// EncodeOpsIngest builds one internal ops ingest envelope.
func EncodeOpsIngest(
	source string,
	level string,
	pid int,
	msg string,
	fields map[string]any,
	ts time.Time,
) ([]byte, error) {
	switch source {
	case SourceControl, SourceDeployer, SourceLogd, SourceEntrypoint:
	default:
		return nil, fmt.Errorf("unsupported ops ingest source %q", source)
	}
	if pid < 0 {
		return nil, errors.New("ops pid must not be negative")
	}
	data, _, _, err := BuildOpsData(level, pid, msg, fields)
	if err != nil {
		return nil, err
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	return json.Marshal(IngestEnvelope{
		SchemaVersion: 1,
		Kind:          "ops",
		Source:        source,
		Timestamp:     ts.UTC().Format(time.RFC3339Nano),
		Data:          data,
	})
}

// EncodeAuditIngest builds one internal audit ingest envelope.
func EncodeAuditIngest(auditJSON []byte, ts time.Time) ([]byte, error) {
	if len(auditJSON) == 0 || len(auditJSON) > MaxIngestDataBytes || !json.Valid(auditJSON) {
		return nil, errors.New("audit data must be bounded valid JSON")
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	return json.Marshal(IngestEnvelope{
		SchemaVersion: 1,
		Kind:          "audit",
		Source:        SourceControl,
		Timestamp:     ts.UTC().Format(time.RFC3339Nano),
		Data:          json.RawMessage(auditJSON),
	})
}

// LocalClient asynchronously sends bounded internal ingest datagrams to logd.
// It is best-effort and never blocks the caller or logs its own failures.
type LocalClient struct {
	socketPath string
	ch         chan []byte
	stopCh     chan struct{}
	doneCh     chan struct{}
	mu         sync.Mutex
	closed     bool
}

// NewLocalClient starts a local datagram sender. An empty socket path creates
// an inert client.
func NewLocalClient(socketPath string) *LocalClient {
	c := &LocalClient{
		socketPath: socketPath,
		ch:         make(chan []byte, LocalQueueCapacity),
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
	if socketPath == "" {
		close(c.doneCh)
		c.closed = true
		return c
	}
	go c.run()
	return c
}

func (c *LocalClient) run() {
	defer close(c.doneCh)
	var conn net.Conn
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	for {
		select {
		case payload := <-c.ch:
			if conn == nil {
				dialed, err := net.Dial("unixgram", c.socketPath)
				if err != nil {
					continue
				}
				conn = dialed
			}
			_ = conn.SetWriteDeadline(time.Now().Add(localWriteTimeout))
			if _, err := conn.Write(payload); err != nil {
				_ = conn.Close()
				conn = nil
			}
		case <-c.stopCh:
			return
		}
	}
}

// Send enqueues one already-encoded ingest datagram without blocking.
func (c *LocalClient) Send(payload []byte) bool {
	if c == nil || c.socketPath == "" || len(payload) == 0 || len(payload) > MaxIngestDatagramBytes {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	copyPayload := append([]byte(nil), payload...)
	select {
	case c.ch <- copyPayload:
		return true
	default:
		return false
	}
}

// SendOps enqueues one operational log record.
func (c *LocalClient) SendOps(rec OpsRecord) bool {
	payload, err := EncodeOpsIngest(
		rec.Source,
		rec.Level,
		rec.PID,
		rec.Message,
		rec.Fields,
		rec.Timestamp,
	)
	if err != nil {
		return false
	}
	return c.Send(payload)
}

// SendAudit enqueues one sanitized audit record.
func (c *LocalClient) SendAudit(auditJSON []byte, ts time.Time) bool {
	payload, err := EncodeAuditIngest(auditJSON, ts)
	if err != nil {
		return false
	}
	return c.Send(payload)
}

// Close stops the background sender and drops any queued datagrams.
func (c *LocalClient) Close() {
	if c == nil || c.socketPath == "" {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	close(c.stopCh)
	c.mu.Unlock()
	<-c.doneCh
}

// SendIngestOnce synchronously sends one ingest datagram with a bounded
// timeout. It is used by the one-shot `wafd log-send` helper.
func SendIngestOnce(
	ctx context.Context,
	socketPath string,
	payload []byte,
) error {
	if socketPath == "" {
		return errors.New("log forward socket path is required")
	}
	if len(payload) == 0 || len(payload) > MaxIngestDatagramBytes {
		return errors.New("log ingest payload size is invalid")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < timeout {
			timeout = remaining
		}
	}
	if timeout <= 0 {
		return context.DeadlineExceeded
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "unixgram", socketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err = conn.Write(payload)
	return err
}
