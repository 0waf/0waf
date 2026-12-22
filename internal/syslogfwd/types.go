// Package syslogfwd implements bounded, asynchronous WAF/audit/operational
// log forwarding to a remote RFC 5424 syslog target.
package syslogfwd

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/0waf/0waf/internal/config"
)

const (
	// Envelope format version shared by every syslog JSON payload.
	EnvelopeFormatVersion = 1

	KindWAFEvent     = "waf_event"
	KindAuditEvent   = "audit_event"
	KindOpsLog       = "ops_log"
	KindSyslogTest   = "syslog_test"
	SourceWAF        = "waf"
	SourceControl    = "control"
	SourceDeployer   = "deployer"
	SourceLogd       = "logd"
	SourceEntrypoint = "entrypoint"
	SourceNginx      = "nginx"
	SourceTest       = "test"

	MsgIDWAFEvent   = "waf-event"
	MsgIDAuditEvent = "audit-event"
	MsgIDOpsLog     = "ops-log"
	MsgIDSyslogTest = "syslog-test"
	AppName         = "0waf"

	OpsLevelDebug = "debug"
	OpsLevelInfo  = "info"
	OpsLevelWarn  = "warn"
	OpsLevelError = "error"

	SeverityEmerg   = 0
	SeverityAlert   = 1
	SeverityCrit    = 2
	SeverityErr     = 3
	SeverityWarning = 4
	SeverityNotice  = 5
	SeverityInfo    = 6
	SeverityDebug   = 7

	MaxIngestDatagramBytes = 16 << 10
	MaxIngestDataBytes     = 8 << 10
	MaxOpsMessageBytes     = 4 << 10
	MaxAdminRequestBytes   = 64 << 10
	MaxAdminResponseBytes  = 256 << 10
	LocalQueueCapacity     = 256
)

var (
	// ErrMessageTooLarge reports an encoded message above max_message_bytes.
	ErrMessageTooLarge = errors.New("syslog message exceeds max_message_bytes")
	// ErrDisabled reports a test request while syslog forwarding is disabled.
	ErrDisabled = errors.New("syslog forwarding is disabled")
	// ErrAdminUnavailable reports a missing or unreachable logd control socket.
	ErrAdminUnavailable = errors.New("logd syslog control socket is unavailable")
)

// AdminError is returned when logd rejects an administrative operation.
type AdminError struct {
	Detail string
}

func (e *AdminError) Error() string { return e.Detail }

// Message is one pre-formatted log record passed to the forwarding manager.
type Message struct {
	Kind      string
	Source    string
	Timestamp time.Time
	Severity  int
	OpsLevel  string
	Data      json.RawMessage
}

// OpsRecord is a structured operational log record emitted by a process logger
// or file tailer.
type OpsRecord struct {
	Timestamp time.Time
	Source    string
	Level     string
	PID       int
	Message   string
	Fields    map[string]any
}

// LaneStatus reports queue and delivery counters for one log class.
type LaneStatus struct {
	Enabled          bool   `json:"enabled"`
	Sent             uint64 `json:"sent"`
	Failed           uint64 `json:"failed"`
	QueueDropped     uint64 `json:"queue_dropped"`
	OversizedDropped uint64 `json:"oversized_dropped"`
	QueueDepth       int    `json:"queue_depth"`
	QueueCapacity    int    `json:"queue_capacity"`
	QueueBytes       int64  `json:"queue_bytes"`
	QueueMaxBytes    int64  `json:"queue_max_bytes"`
}

// LanesStatus groups the three forwarding lanes.
type LanesStatus struct {
	Events LaneStatus `json:"events"`
	Audit  LaneStatus `json:"audit"`
	Ops    LaneStatus `json:"ops"`
}

// RuntimeStatus is a race-safe snapshot exposed by logd and the control API.
type RuntimeStatus struct {
	Available             bool        `json:"available"`
	Enabled               bool        `json:"enabled"`
	Connected             bool        `json:"connected"`
	Transport             string      `json:"transport,omitempty"`
	Address               string      `json:"address,omitempty"`
	ConfigSHA256          string      `json:"config_sha256,omitempty"`
	AppliedAt             string      `json:"applied_at,omitempty"`
	Reconnects            uint64      `json:"reconnects"`
	LastError             string      `json:"last_error,omitempty"`
	LastErrorAt           string      `json:"last_error_at,omitempty"`
	TLSInsecureSkipVerify bool        `json:"tls_insecure_skip_verify,omitempty"`
	Lanes                 LanesStatus `json:"lanes"`
	IngestRejected        uint64      `json:"ingest_rejected"`
	ConfigChangeDropped   uint64      `json:"config_change_dropped"`
}

// AdminRequest is one request to the logd control socket.
type AdminRequest struct {
	Op        string                       `json:"op"`
	Config    *config.SyslogConfig         `json:"config,omitempty"`
	Retention *config.EventRetentionConfig `json:"retention,omitempty"`
}

// AdminResponse is one response from the logd control socket.
type AdminResponse struct {
	OK        bool                         `json:"ok"`
	Error     string                       `json:"error,omitempty"`
	Status    RuntimeStatus                `json:"status,omitempty"`
	Retention *config.EventRetentionConfig `json:"retention,omitempty"`
	TestedAt  string                       `json:"tested_at,omitempty"`
}

// IngestEnvelope is the local audit/operational log wire envelope.
type IngestEnvelope struct {
	SchemaVersion int             `json:"schema_version"`
	Kind          string          `json:"kind"`
	Source        string          `json:"source"`
	Timestamp     string          `json:"ts"`
	Data          json.RawMessage `json:"data"`
}

// OpsData is the JSON payload of an ops_log message.
type OpsData struct {
	Level  string         `json:"level"`
	PID    int            `json:"pid,omitempty"`
	Msg    string         `json:"msg"`
	Fields map[string]any `json:"fields,omitempty"`
}

type laneIndex int

const (
	laneEvents laneIndex = iota
	laneAudit
	laneOps
	laneCount
)

func laneForKind(kind string) (laneIndex, bool) {
	switch kind {
	case KindWAFEvent:
		return laneEvents, true
	case KindAuditEvent:
		return laneAudit, true
	case KindOpsLog:
		return laneOps, true
	default:
		return 0, false
	}
}

func canonicalOpsLevel(level string) (string, int, bool) {
	switch level {
	case OpsLevelDebug:
		return OpsLevelDebug, SeverityDebug, true
	case OpsLevelInfo:
		return OpsLevelInfo, SeverityInfo, true
	case OpsLevelWarn:
		return OpsLevelWarn, SeverityWarning, true
	case OpsLevelError:
		return OpsLevelError, SeverityErr, true
	default:
		return "", 0, false
	}
}
