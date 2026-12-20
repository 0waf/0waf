package logd

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/domain"
)

func (e *Event) validate() error {
	if err := e.validateEnvelope(); err != nil {
		return err
	}
	if err := e.validateDecision(); err != nil {
		return err
	}
	if err := e.validateRequest(); err != nil {
		return err
	}
	return nil
}

func (e *Event) validateEnvelope() error {
	if e.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version must be %d", SchemaVersion)
	}
	if err := validateIdentifier("event_id", e.EventID, true); err != nil {
		return err
	}
	if err := validateIdentifier("site_id", e.SiteID, true); err != nil {
		return err
	}
	if err := validateIdentifier("request_id", e.RequestID, false); err != nil {
		return err
	}
	if err := validateIdentifier("exception_id", e.ExceptionID, false); err != nil {
		return err
	}
	if e.Timestamp == "" {
		return errors.New("ts is required")
	}
	ts, err := time.Parse(time.RFC3339Nano, e.Timestamp)
	if err != nil {
		return fmt.Errorf("ts must be RFC3339: %w", err)
	}
	if ts.IsZero() {
		return errors.New("ts must not be zero")
	}
	if err := validateToken("event_type", e.EventType, 64, false); err != nil {
		return err
	}
	if err := validateEventAction(e.Action); err != nil {
		return err
	}
	if e.Status != 0 && (e.Status < 100 || e.Status > 599) {
		return errors.New("status must be 0 or between 100 and 599")
	}
	if err := validateToken("stage", e.Stage, 64, false); err != nil {
		return err
	}
	if err := validateToken("rule_set", e.RuleSet, maxTokenBytes, false); err != nil {
		return err
	}
	if err := validateToken("rule_id", e.RuleID, maxTokenBytes, false); err != nil {
		return err
	}
	if err := validateToken("family", e.Family, maxTokenBytes, false); err != nil {
		return err
	}
	if err := validateToken("field", e.Field, maxTokenBytes, false); err != nil {
		return err
	}
	if err := validateConfidence(e.Confidence); err != nil {
		return err
	}
	if err := validateDecodePath(e.DecodePath); err != nil {
		return err
	}
	return validatePackID(e.PackID)
}

func (e *Event) validateDecision() error {
	if e.PolicyRevision < 0 {
		return errors.New("policy_revision must not be negative")
	}
	if e.FieldOffset < 0 {
		return errors.New("field_offset must not be negative")
	}
	if err := validateCounter("bytes_inspected", e.BytesInspected); err != nil {
		return err
	}
	if err := validateCounter("window_seconds", e.WindowSeconds); err != nil {
		return err
	}
	if err := validateCounter("window_hits", e.WindowHits); err != nil {
		return err
	}
	if err := validateCounter("body_window_bytes", e.BodyWindowBytes); err != nil {
		return err
	}
	if err := validateCounter("body_overlap_bytes", e.BodyOverlapBytes); err != nil {
		return err
	}
	if err := validateCounter("bytes_forwarded_before_block", e.BytesForwardedBeforeBlock); err != nil {
		return err
	}
	if e.HitsTruncated < 0 || e.HitsTruncated > 1_000_000 {
		return errors.New("hits_truncated must be between 0 and 1000000")
	}
	if len(e.Hits) > MaxHits {
		return fmt.Errorf("hits must contain at most %d entries", MaxHits)
	}
	for i := range e.Hits {
		if err := e.Hits[i].validate(); err != nil {
			return fmt.Errorf("hits[%d]: %w", i, err)
		}
	}
	return nil
}

func (e *Event) validateRequest() error {
	if err := validateText("host", e.Host, maxHostBytes); err != nil {
		return err
	}
	if err := validateToken("method", e.Method, 16, false); err != nil {
		return err
	}
	if err := validateText("path", e.Path, maxPathBytes); err != nil {
		return err
	}
	if e.TrustedClientIP != "" {
		addr, err := netip.ParseAddr(e.TrustedClientIP)
		if err != nil || addr.Zone() != "" {
			return errors.New("trusted_client_ip must be an IP address")
		}
	}
	if e.Country != "" && (len(e.Country) != 2 || !isUpperASCII(e.Country)) {
		return errors.New("country must be a two-letter uppercase code")
	}
	if e.BodyMode != "" {
		switch e.BodyMode {
		case "header_only", "stream", "buffer":
		default:
			return errors.New("body_mode must be header_only, stream, or buffer")
		}
	}
	if err := validateText("decision_reason", e.DecisionReason, maxReasonBytes); err != nil {
		return err
	}
	return e.Request.validate()
}

func (h *Hit) validate() error {
	if err := validateToken("rule_id", h.RuleID, maxTokenBytes, false); err != nil {
		return err
	}
	if err := validateToken("family", h.Family, maxTokenBytes, false); err != nil {
		return err
	}
	if err := validateConfidence(h.Confidence); err != nil {
		return err
	}
	if err := validateToken("field", h.Field, maxTokenBytes, false); err != nil {
		return err
	}
	if err := validateToken("stage", h.Stage, 64, false); err != nil {
		return err
	}
	if err := validateDecodePath(h.DecodePath); err != nil {
		return err
	}
	if h.Offset != nil {
		if err := validateCounter("offset", *h.Offset); err != nil {
			return err
		}
	}
	return validateText("matched_text", h.MatchedText, MaxMatchedTextBytes)
}

// requestTextFields is the single source for request text field limits,
// shared by validation and post-redaction truncation.
type requestTextField struct {
	name     string
	get      func(*Request) *string
	limit    int
	token    bool
	validate bool
}

var requestTextFields = []requestTextField{
	{name: "request.scheme", get: func(r *Request) *string { return &r.Scheme }, limit: 16, token: true, validate: true},
	{name: "request.http_version", get: func(r *Request) *string { return &r.HTTPVersion }, limit: 16, token: true, validate: true},
	{name: "request.method", get: func(r *Request) *string { return &r.Method }, limit: 16, token: true, validate: true},
	{name: "request.host", get: func(r *Request) *string { return &r.Host }, limit: maxHostBytes, validate: true},
	{name: "request.path", get: func(r *Request) *string { return &r.Path }, limit: maxPathBytes, validate: true},
	{name: "request.query", get: func(r *Request) *string { return &r.Query }, limit: MaxRequestQueryBytes, validate: true},
	{name: "request.user_agent", get: func(r *Request) *string { return &r.UserAgent }, limit: MaxRequestUserAgentBytes, validate: true},
	{name: "request.referer", get: func(r *Request) *string { return &r.Referer }, limit: MaxRequestRefererBytes, validate: true},
	{name: "request.content_type", get: func(r *Request) *string { return &r.ContentType }, limit: MaxRequestContentTypeBytes, validate: true},
	{name: "request.client_ip", get: func(r *Request) *string { return &r.ClientIP }, limit: 64},
	{name: "request.country", get: func(r *Request) *string { return &r.Country }, limit: 2},
}

func (r *Request) validate() error {
	if r == nil {
		return nil
	}
	for _, field := range requestTextFields {
		if !field.validate {
			continue
		}
		var err error
		if field.token {
			err = validateToken(field.name, *field.get(r), field.limit, false)
		} else {
			err = validateText(field.name, *field.get(r), field.limit)
		}
		if err != nil {
			return err
		}
	}
	if r.ContentLength != nil {
		if err := validateCounter("request.content_length", *r.ContentLength); err != nil {
			return err
		}
	}
	if r.ClientIP != "" {
		addr, err := netip.ParseAddr(r.ClientIP)
		if err != nil || addr.Zone() != "" {
			return errors.New("request.client_ip must be an IP address")
		}
	}
	if r.Country != "" && (len(r.Country) != 2 || !isUpperASCII(r.Country)) {
		return errors.New("request.country must be a two-letter uppercase code")
	}
	if len(r.Headers) > MaxRequestHeaders {
		return fmt.Errorf("request.headers must contain at most %d entries", MaxRequestHeaders)
	}
	headerBytes := 0
	for i, header := range r.Headers {
		if err := validateHTTPHeaderName(
			fmt.Sprintf("request.headers[%d].name", i),
			header.Name,
			MaxRequestHeaderNameBytes,
		); err != nil {
			return err
		}
		if err := validateText(
			fmt.Sprintf("request.headers[%d].value", i),
			header.Value,
			MaxRequestHeaderValueBytes,
		); err != nil {
			return err
		}
		headerBytes += len(header.Name) + len(header.Value)
	}
	if headerBytes > MaxRequestHeadersBytes {
		return fmt.Errorf("request.headers exceed %d total bytes", MaxRequestHeadersBytes)
	}
	if err := validateText("request.body_excerpt", r.BodyExcerpt, MaxRequestBodyExcerptBytes); err != nil {
		return err
	}
	if err := validateCounter("request.body_bytes", r.BodyBytes); err != nil {
		return err
	}
	return nil
}

func validateIdentifier(name, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}
	if len(value) > maxIDBytes {
		return fmt.Errorf("%s exceeds %d bytes", name, maxIDBytes)
	}
	if !domain.IsValidIdentifier(value) {
		for i := 0; i < len(value); i++ {
			if !domain.IsIdentifierByte(value[i]) {
				return fmt.Errorf("%s contains an unsupported character", name)
			}
		}
		return fmt.Errorf("%s must start with an alphanumeric character", name)
	}
	return nil
}

func validateEventAction(action string) error {
	if action == "" {
		return errors.New("action is required")
	}
	switch action {
	case "allow", "block":
		return nil
	default:
		return fmt.Errorf("unsupported action %q", action)
	}
}

func validateActionFilter(action string) error {
	switch action {
	case "allow", "block", "observe":
		return nil
	default:
		return fmt.Errorf("unsupported action %q", action)
	}
}

func validateConfidence(confidence string) error {
	switch confidence {
	case "", "high", "medium", "low":
		return nil
	default:
		return fmt.Errorf("unsupported confidence %q", confidence)
	}
}

func validateDecodePath(path []string) error {
	if len(path) > 16 {
		return errors.New("decode_path must contain at most 16 entries")
	}
	for i, step := range path {
		if err := validateToken(fmt.Sprintf("decode_path[%d]", i), step, 64, true); err != nil {
			return err
		}
	}
	return nil
}

func validatePackID(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 256 {
		return errors.New("pack_id exceeds 256 bytes")
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		ok := c >= 'A' && c <= 'Z' ||
			c >= 'a' && c <= 'z' ||
			c >= '0' && c <= '9' ||
			c == '_' || c == '-' || c == '.' || c == ':'
		if !ok {
			return errors.New("pack_id contains an unsupported character")
		}
	}
	return nil
}

func validateCommonFields(name, value string, limit int) error {
	if len(value) > limit {
		return fmt.Errorf("%s exceeds %d bytes", name, limit)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", name)
	}
	return nil
}

func validateToken(name, value string, limit int, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}
	if err := validateCommonFields(name, value, limit); err != nil {
		return err
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f || r == '\\' || r == '/' {
			return fmt.Errorf("%s contains whitespace or an unsupported character", name)
		}
	}
	return nil
}

func validateText(name, value string, limit int) error {
	if value == "" {
		return nil
	}
	if err := validateCommonFields(name, value, limit); err != nil {
		return err
	}
	if strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("%s contains NUL", name)
	}
	return nil
}

func validateHTTPHeaderName(name, value string, limit int) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	if err := validateCommonFields(name, value, limit); err != nil {
		return err
	}
	if !isHTTPHeaderName(value) {
		return fmt.Errorf("%s contains an unsupported character", name)
	}
	return nil
}

// isHTTPHeaderName reports whether value is a non-empty RFC 9110 token name.
func isHTTPHeaderName(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		ok := c >= 'a' && c <= 'z' ||
			c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))
		if !ok {
			return false
		}
	}
	return true
}

func validateCounter(name string, value int64) error {
	if value < 0 || value > 1<<40 {
		return fmt.Errorf("%s must be between 0 and %d", name, int64(1<<40))
	}
	return nil
}

func isUpperASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 'A' || value[i] > 'Z' {
			return false
		}
	}
	return true
}
