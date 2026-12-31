package logd

import (
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	// SchemaVersion is the only event envelope version accepted by logd.
	SchemaVersion = 1

	// MaxEventBytes bounds one event datagram. It matches the documented
	// 32 KiB event ceiling shared with the data plane.
	MaxEventBytes = 32 << 10

	// MaxRequestSampleBytes is the hard ceiling for the optional request body
	// excerpt, regardless of the configured value.
	MaxRequestSampleBytes = domain.MaxLogdRequestSampleBytes

	// MaxHits is the documented hit list ceiling. Larger lists must be
	// truncated by the emitter and reported via hits_truncated.
	MaxHits = 64

	// Bounds for the optional safe request context object.
	MaxRequestHeaders          = 24
	MaxRequestQueryBytes       = 1024
	MaxRequestUserAgentBytes   = 256
	MaxRequestRefererBytes     = 512
	MaxRequestContentTypeBytes = 256
	MaxRequestBodyExcerptBytes = 2048
	MaxRequestHeaderNameBytes  = 64
	MaxRequestHeaderValueBytes = 256
	MaxRequestHeadersBytes     = 2048
	MaxMatchedTextBytes        = 256

	maxIDBytes     = 128
	maxTokenBytes  = 128
	maxReasonBytes = 512
	maxPathBytes   = 4096
	maxHostBytes   = 255
)

// ErrOversized reports an event datagram or field that exceeds its bound.
var ErrOversized = errors.New("event exceeds size limit")

// Hit is one rule hit carried inside the event envelope.
type Hit struct {
	RuleID      string   `json:"rule_id,omitempty"`
	Family      string   `json:"family,omitempty"`
	Confidence  string   `json:"confidence,omitempty"`
	Field       string   `json:"field,omitempty"`
	Stage       string   `json:"stage,omitempty"`
	DecodePath  []string `json:"decode_path,omitempty"`
	Offset      *int64   `json:"offset,omitempty"`
	MatchedText string   `json:"matched_text,omitempty"`
}

// RequestHeader is one safe request header captured for an event.
type RequestHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Request is the optional safe request context carried by attack and
// exception events. Sensitive headers are absent and credentials in query,
// body, headers, and hit evidence are redacted by logd before persistence.
type Request struct {
	Scheme        string          `json:"scheme,omitempty"`
	HTTPVersion   string          `json:"http_version,omitempty"`
	Method        string          `json:"method,omitempty"`
	Host          string          `json:"host,omitempty"`
	Path          string          `json:"path,omitempty"`
	Query         string          `json:"query,omitempty"`
	UserAgent     string          `json:"user_agent,omitempty"`
	Referer       string          `json:"referer,omitempty"`
	ContentType   string          `json:"content_type,omitempty"`
	ContentLength *int64          `json:"content_length,omitempty"`
	ClientIP      string          `json:"client_ip,omitempty"`
	Country       string          `json:"country,omitempty"`
	Headers       []RequestHeader `json:"headers,omitempty"`
	BodyExcerpt   string          `json:"body_excerpt,omitempty"`
	BodyBytes     int64           `json:"body_bytes,omitempty"`
	BodyTruncated bool            `json:"body_truncated,omitempty"`
	Truncated     bool            `json:"truncated,omitempty"`
}

// Event is the schema version 1 event envelope accepted from the local event
// emitter. Unknown JSON fields are rejected during decoding.
type Event struct {
	SchemaVersion int    `json:"schema_version"`
	EventID       string `json:"event_id"`
	Timestamp     string `json:"ts"`
	EventType     string `json:"event_type,omitempty"`

	RequestID   string `json:"request_id,omitempty"`
	SiteID      string `json:"site_id"`
	ExceptionID string `json:"exception_id,omitempty"`

	PolicyRevision int64  `json:"policy_revision,omitempty"`
	PackID         string `json:"pack_id,omitempty"`

	Host            string `json:"host,omitempty"`
	Method          string `json:"method,omitempty"`
	Path            string `json:"path,omitempty"`
	TrustedClientIP string `json:"trusted_client_ip,omitempty"`
	Country         string `json:"country,omitempty"`

	Action      string   `json:"action"`
	WouldBlock  bool     `json:"would_block,omitempty"`
	Status      int      `json:"status,omitempty"`
	Stage       string   `json:"stage,omitempty"`
	RuleSet     string   `json:"rule_set,omitempty"`
	RuleID      string   `json:"rule_id,omitempty"`
	Family      string   `json:"family,omitempty"`
	Field       string   `json:"field,omitempty"`
	FieldOffset int64    `json:"field_offset,omitempty"`
	Confidence  string   `json:"confidence,omitempty"`
	DecodePath  []string `json:"decode_path,omitempty"`

	BytesInspected            int64  `json:"bytes_inspected,omitempty"`
	WindowSeconds             int64  `json:"window_seconds,omitempty"`
	WindowHits                int64  `json:"window_hits,omitempty"`
	BodyWindowBytes           int64  `json:"body_window_bytes,omitempty"`
	BodyOverlapBytes          int64  `json:"body_overlap_bytes,omitempty"`
	BodyMode                  string `json:"body_mode,omitempty"`
	StreamForward             bool   `json:"stream_forward,omitempty"`
	BytesForwardedBeforeBlock int64  `json:"bytes_forwarded_before_block,omitempty"`

	HitsTruncated int   `json:"hits_truncated,omitempty"`
	Hits          []Hit `json:"hits,omitempty"`

	DecisionReason string   `json:"decision_reason,omitempty"`
	Request        *Request `json:"request,omitempty"`
}

// DecodeOptions controls optional request evidence handling.
type DecodeOptions struct {
	StoreRequestSamples   bool
	MaxRequestSampleBytes int
}

// DecodeEvent decodes exactly one schema version 1 JSON event, validates its
// required fields and bounds, then applies redaction and the sample policy.
func DecodeEvent(data []byte, opts DecodeOptions) (Event, error) {
	if len(data) == 0 {
		return Event{}, errors.New("event is empty")
	}
	if len(data) > MaxEventBytes {
		return Event{}, fmt.Errorf("%w: %d > %d bytes", ErrOversized, len(data), MaxEventBytes)
	}
	if !utf8.Valid(data) {
		return Event{}, errors.New("event is not valid UTF-8")
	}

	var event Event
	if err := jsonstrict.Decode(data, &event); err != nil {
		switch {
		case errors.Is(err, jsonstrict.ErrMultipleValues):
			return Event{}, errors.New("event contains more than one JSON value")
		case jsonstrict.IsTrailing(err):
			return Event{}, fmt.Errorf("decode trailing event data: %w", err)
		default:
			return Event{}, fmt.Errorf("decode event JSON: %w", err)
		}
	}

	if err := event.validate(); err != nil {
		return Event{}, err
	}
	if err := event.applyDecodePolicy(opts); err != nil {
		return Event{}, err
	}
	return event, nil
}

// OccurredAt returns the validated event timestamp.
func (e Event) OccurredAt() time.Time {
	ts, _ := time.Parse(time.RFC3339Nano, e.Timestamp)
	return ts
}

// IsAllowlistBypass reports whether the event only records a whitelist
// bypass decision rather than an attack, observation, or exception hit.
func (e Event) IsAllowlistBypass() bool {
	return e.Stage == "allowlist"
}
