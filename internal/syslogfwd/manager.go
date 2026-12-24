package syslogfwd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/0waf/0waf/internal/config"
)

// Manager owns the mutable syslog forwarding configuration, active sender,
// counters, and runtime status.
type Manager struct {
	applyMu sync.Mutex

	mu        sync.Mutex
	cfg       config.SyslogConfig
	rt        transportRuntime
	fwd       *forwarder
	configSHA string
	appliedAt time.Time
	lastErr   string
	lastErrAt time.Time
	closed    bool

	counters counters
	logger   *slog.Logger
	now      func() time.Time
}

// NewManager creates a forwarding manager. initErr is non-empty when a
// persisted UI override failed to load; in that case forwarding starts
// disabled with the error visible in status instead of falling back to a
// possibly unintended baseline target.
func NewManager(
	logger *slog.Logger,
	initial config.SyslogConfig,
	initErr string,
) (*Manager, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := initial.Validate(); err != nil {
		return nil, fmt.Errorf("syslog config: %w", err)
	}
	m := &Manager{
		logger: logger,
		now:    time.Now,
	}
	effective := initial
	if initErr != "" {
		effective.Enabled = false
		m.lastErr = SanitizeText(initErr, 512)
		m.lastErrAt = m.now().UTC()
	}
	rt, err := resolveTransport(effective)
	if err != nil {
		if initErr != "" {
			// A corrupt override should not prevent logd from starting.
			effective.Enabled = false
			rt, err = resolveTransport(effective)
		}
		if err != nil {
			return nil, fmt.Errorf("resolve syslog transport: %w", err)
		}
	}
	sha := ConfigSHA256(effective)
	m.cfg = effective
	m.rt = rt
	m.configSHA = sha
	if effective.Enabled {
		m.fwd = newForwarder(rt, &m.counters, logger, m.recordError)
		m.appliedAt = m.now().UTC()
	}
	m.logConfigured(effective, rt)
	if initErr != "" {
		logger.Warn(
			"syslog forwarding disabled due to invalid persisted override",
			"error", SanitizeText(initErr, 512),
		)
	}
	return m, nil
}

// Apply validates, resolves, and atomically activates a new configuration.
func (m *Manager) Apply(cfg config.SyslogConfig) (RuntimeStatus, error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if err := cfg.Validate(); err != nil {
		return RuntimeStatus{}, fmt.Errorf("syslog config: %w", err)
	}
	rt, err := resolveTransport(cfg)
	if err != nil {
		return RuntimeStatus{}, err
	}
	canonical, sha, err := EncodeConfig(cfg)
	if err != nil {
		return RuntimeStatus{}, err
	}
	_ = canonical

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return RuntimeStatus{}, errors.New("syslog manager is closed")
	}
	oldCfg := m.cfg
	oldFwd := m.fwd
	oldRT := m.rt
	if oldFwd != nil && cfg.Enabled && sameExceptSources(oldCfg, cfg) {
		m.cfg = cfg
		m.rt = rt
		m.configSHA = sha
		m.appliedAt = m.now().UTC()
		m.mu.Unlock()
		m.logConfigured(cfg, rt)
		return m.Status(), nil
	}
	m.fwd = nil
	m.mu.Unlock()

	if oldFwd != nil {
		if cfg.Enabled {
			// Never deliver messages queued for the old target to a new one.
			oldFwd.stop(0)
		} else {
			drain := oldRT.timeout
			if drain > time.Second {
				drain = time.Second
			}
			oldFwd.stop(drain)
		}
	}

	var newFwd *forwarder
	if cfg.Enabled {
		newFwd = newForwarder(rt, &m.counters, m.logger, m.recordError)
	}

	m.mu.Lock()
	m.cfg = cfg
	m.rt = rt
	m.fwd = newFwd
	m.configSHA = sha
	m.appliedAt = m.now().UTC()
	m.lastErr = ""
	m.lastErrAt = time.Time{}
	m.mu.Unlock()

	m.logConfigured(cfg, rt)
	return m.Status(), nil
}

// Close stops the active sender and rejects future enqueues.
func (m *Manager) Close(drain time.Duration) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	fwd := m.fwd
	m.fwd = nil
	m.mu.Unlock()
	if fwd != nil {
		fwd.stop(drain)
	}
}

// Config returns a copy of the current applied configuration.
func (m *Manager) Config() config.SyslogConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// Enqueue filters and enqueues one structured message. It never blocks on I/O.
func (m *Manager) Enqueue(msg Message) bool {
	m.mu.Lock()
	cfg := m.cfg
	rt := m.rt
	fwd := m.fwd
	closed := m.closed
	m.mu.Unlock()
	if closed || !cfg.Enabled || fwd == nil {
		return false
	}
	if !messageEnabled(cfg, msg) {
		return false
	}
	lane, ok := laneForKind(msg.Kind)
	if !ok {
		return false
	}
	if msg.Timestamp.IsZero() {
		msg.Timestamp = m.now()
	}
	if msg.Kind == KindOpsLog {
		if canonical, severity, ok := canonicalOpsLevel(msg.OpsLevel); ok {
			msg.OpsLevel = canonical
			msg.Severity = severity
		}
	}
	payload, err := buildRFC5424(msg, rt.header, cfg.MaxMessageBytes)
	if err != nil {
		if errors.Is(err, ErrMessageTooLarge) {
			m.counters.oversized[lane].Add(1)
		}
		return false
	}
	return fwd.enqueue(lane, payload)
}

// EnqueueWAFEvent forwards one already validated and redacted WAF event.
func (m *Manager) EnqueueWAFEvent(
	eventJSON []byte,
	ts time.Time,
	severity int,
) bool {
	return m.Enqueue(Message{
		Kind:      KindWAFEvent,
		Source:    SourceWAF,
		Timestamp: ts,
		Severity:  severity,
		Data:      json.RawMessage(eventJSON),
	})
}

// EnqueueAudit forwards one sanitized audit record.
func (m *Manager) EnqueueAudit(
	auditJSON []byte,
	ts time.Time,
	result string,
) bool {
	severity := SeverityInfo
	if result == "failure" {
		severity = SeverityWarning
	}
	safe, _, err := sanitizeJSONObject(auditJSON, MaxIngestDataBytes)
	if err != nil {
		m.counters.ingestRejected.Add(1)
		return false
	}
	return m.Enqueue(Message{
		Kind:      KindAuditEvent,
		Source:    SourceControl,
		Timestamp: ts,
		Severity:  severity,
		Data:      safe,
	})
}

// EnqueueOps sanitizes and forwards one operational log record.
func (m *Manager) EnqueueOps(rec OpsRecord) bool {
	data, canonical, severity, err := BuildOpsData(
		rec.Level,
		rec.PID,
		rec.Message,
		rec.Fields,
	)
	if err != nil {
		return false
	}
	ts := rec.Timestamp
	if ts.IsZero() {
		ts = m.now()
	}
	return m.Enqueue(Message{
		Kind:      KindOpsLog,
		Source:    rec.Source,
		Timestamp: ts,
		Severity:  severity,
		OpsLevel:  canonical,
		Data:      data,
	})
}

// EnqueueIngest decodes one internal audit/ops ingest envelope and enqueues it.
// It returns an error for malformed or disallowed envelopes (counted as
// ingest_rejected).
func (m *Manager) EnqueueIngest(raw []byte) error {
	msg, err := ParseIngestEnvelope(raw, m.now())
	if err != nil {
		m.counters.ingestRejected.Add(1)
		return err
	}
	m.Enqueue(msg)
	return nil
}

// WantsKind reports whether the active configuration would consider messages
// of kind eligible for forwarding. It is a cheap pre-filter before encoding.
func (m *Manager) WantsKind(kind string) bool {
	m.mu.Lock()
	cfg := m.cfg
	closed := m.closed
	m.mu.Unlock()
	if closed || !cfg.Enabled {
		return false
	}
	switch kind {
	case KindWAFEvent:
		return cfg.Sources.Events
	case KindAuditEvent:
		return cfg.Sources.Audit
	case KindOpsLog:
		return cfg.Sources.Ops.Enabled
	default:
		return false
	}
}

// RecordIngestRejected increments the rejected ingress counter.
func (m *Manager) RecordIngestRejected() {
	m.counters.ingestRejected.Add(1)
}

// Test sends one synthetic message using the current active configuration.
func (m *Manager) Test(ctx context.Context) (time.Time, error) {
	m.mu.Lock()
	cfg := m.cfg
	rt := m.rt
	closed := m.closed
	m.mu.Unlock()
	if closed || !cfg.Enabled {
		return time.Time{}, ErrDisabled
	}
	now := m.now().UTC()
	payload, err := buildRFC5424(Message{
		Kind:      KindSyslogTest,
		Source:    SourceTest,
		Timestamp: now,
		Severity:  SeverityInfo,
		Data:      json.RawMessage(`{"message":"0waf syslog connectivity test"}`),
	}, rt.header, cfg.MaxMessageBytes)
	if err != nil {
		return time.Time{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := writeTimeoutFor(rt, ctx)
	if timeout <= 0 {
		return time.Time{}, errors.New("syslog test timed out")
	}
	testCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialSyslog(testCtx, rt)
	if err != nil {
		return time.Time{}, err
	}
	defer conn.Close()
	if err := writeSyslogMessage(
		conn,
		cfg.Transport,
		payload,
		timeout,
	); err != nil {
		return time.Time{}, err
	}
	return now, nil
}

// Status returns a race-safe runtime snapshot.
func (m *Manager) Status() RuntimeStatus {
	m.mu.Lock()
	cfg := m.cfg
	fwd := m.fwd
	sha := m.configSHA
	appliedAt := m.appliedAt
	lastErr := m.lastErr
	lastErrAt := m.lastErrAt
	closed := m.closed
	m.mu.Unlock()

	status := RuntimeStatus{
		Available:             true,
		Enabled:               cfg.Enabled && !closed,
		Transport:             cfg.Transport,
		Address:               cfg.Address,
		ConfigSHA256:          sha,
		Reconnects:            m.counters.reconnects.Load(),
		LastError:             lastErr,
		TLSInsecureSkipVerify: cfg.TLS.InsecureSkipVerify,
		IngestRejected:        m.counters.ingestRejected.Load(),
		ConfigChangeDropped:   m.counters.configChangeDropped.Load(),
	}
	if !appliedAt.IsZero() {
		status.AppliedAt = appliedAt.UTC().Format(time.RFC3339Nano)
	}
	if !lastErrAt.IsZero() {
		status.LastErrorAt = lastErrAt.UTC().Format(time.RFC3339Nano)
	}
	lanes := status.Lanes
	if fwd != nil {
		connected, snap := fwd.snapshot()
		status.Connected = connected && status.Enabled
		lanes.Events = snap[laneEvents]
		lanes.Audit = snap[laneAudit]
		lanes.Ops = snap[laneOps]
	} else {
		lanes.Events.QueueCapacity = cfg.QueueCapacity
		lanes.Audit.QueueCapacity = cfg.QueueCapacity
		lanes.Ops.QueueCapacity = cfg.QueueCapacity
		lanes.Events.QueueMaxBytes = cfg.QueueMaxBytes
		lanes.Audit.QueueMaxBytes = cfg.QueueMaxBytes
		lanes.Ops.QueueMaxBytes = cfg.QueueMaxBytes
	}
	lanes.Events.Enabled = status.Enabled && cfg.Sources.Events
	lanes.Audit.Enabled = status.Enabled && cfg.Sources.Audit
	lanes.Ops.Enabled = status.Enabled && cfg.Sources.Ops.Enabled
	lanes.Events.Sent = m.counters.sent[laneEvents].Load()
	lanes.Audit.Sent = m.counters.sent[laneAudit].Load()
	lanes.Ops.Sent = m.counters.sent[laneOps].Load()
	lanes.Events.Failed = m.counters.failed[laneEvents].Load()
	lanes.Audit.Failed = m.counters.failed[laneAudit].Load()
	lanes.Ops.Failed = m.counters.failed[laneOps].Load()
	lanes.Events.QueueDropped = m.counters.queueDropped[laneEvents].Load()
	lanes.Audit.QueueDropped = m.counters.queueDropped[laneAudit].Load()
	lanes.Ops.QueueDropped = m.counters.queueDropped[laneOps].Load()
	lanes.Events.OversizedDropped = m.counters.oversized[laneEvents].Load()
	lanes.Audit.OversizedDropped = m.counters.oversized[laneAudit].Load()
	lanes.Ops.OversizedDropped = m.counters.oversized[laneOps].Load()
	status.Lanes = lanes
	return status
}

func (m *Manager) recordError(detail string) {
	safe := SanitizeText(detail, 512)
	if safe == "" {
		return
	}
	m.mu.Lock()
	m.lastErr = safe
	m.lastErrAt = m.now().UTC()
	cfg := m.cfg
	m.mu.Unlock()
	m.logger.Warn(
		"syslog forwarding connection or write failed",
		"error", safe,
		"transport", cfg.Transport,
		"address", cfg.Address,
	)
}

func (m *Manager) logConfigured(cfg config.SyslogConfig, rt transportRuntime) {
	m.logger.Info(
		"syslog forwarding configuration",
		"enabled", cfg.Enabled,
		"transport", cfg.Transport,
		"address", cfg.Address,
		"facility", cfg.Facility,
		"hostname", rt.header.Hostname,
		"sources_events", cfg.Sources.Events,
		"sources_audit", cfg.Sources.Audit,
		"sources_ops", cfg.Sources.Ops.Enabled,
		"ops_min_level", cfg.Sources.Ops.MinLevel,
		"max_message_bytes", cfg.MaxMessageBytes,
		"queue_capacity", cfg.QueueCapacity,
		"queue_max_bytes", cfg.QueueMaxBytes,
		"tls_configured", rt.tlsConfig != nil,
		"tls_insecure_skip_verify", cfg.TLS.InsecureSkipVerify,
	)
	if cfg.Enabled && cfg.Transport == "tls" && cfg.TLS.InsecureSkipVerify {
		m.logger.Warn(
			"syslog TLS certificate verification is disabled",
			"transport", cfg.Transport,
			"address", cfg.Address,
		)
	}
}

func sameExceptSources(a, b config.SyslogConfig) bool {
	a.Sources = config.SyslogSourcesConfig{}
	b.Sources = config.SyslogSourcesConfig{}
	return a == b
}

func messageEnabled(cfg config.SyslogConfig, msg Message) bool {
	switch msg.Kind {
	case KindWAFEvent:
		return cfg.Sources.Events
	case KindAuditEvent:
		return cfg.Sources.Audit
	case KindOpsLog:
		if !cfg.Sources.Ops.Enabled {
			return false
		}
		switch msg.Source {
		case SourceControl, SourceDeployer, SourceLogd:
			if !cfg.Sources.Ops.WAFD {
				return false
			}
		case SourceNginx:
			if !cfg.Sources.Ops.Nginx {
				return false
			}
		case SourceEntrypoint:
			if !cfg.Sources.Ops.Entrypoint {
				return false
			}
		default:
			return false
		}
		levelRank, ok := config.SyslogOpsLevelRank(msg.OpsLevel)
		if !ok {
			return false
		}
		minRank, ok := config.SyslogOpsLevelRank(cfg.Sources.Ops.MinLevel)
		return ok && levelRank >= minRank
	default:
		return false
	}
}
