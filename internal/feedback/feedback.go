// Package feedback builds privacy-bounded false-positive feedback payloads
// and submits them to the fixed official rule-manager endpoint.
package feedback

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/buildinfo"
	"github.com/0waf/0waf/internal/logd"
)

const (
	SchemaVersion       = 1
	DefaultRequestLimit = 10 * time.Second
	maxResponseBytes    = 4 << 10
	maxHits             = 16
	maxFeedbackEmail    = 254
)

type Payload struct {
	SchemaVersion int             `json:"schema_version"`
	WAFVersion    string          `json:"waf_version"`
	PackID        string          `json:"pack_id,omitempty"`
	RuleSet       string          `json:"rule_set,omitempty"`
	EventType     string          `json:"event_type,omitempty"`
	Action        string          `json:"action"`
	WouldBlock    bool            `json:"would_block,omitempty"`
	Status        int             `json:"status,omitempty"`
	Stage         string          `json:"stage,omitempty"`
	RuleID        string          `json:"rule_id,omitempty"`
	Family        string          `json:"family,omitempty"`
	Field         string          `json:"field,omitempty"`
	Confidence    string          `json:"confidence,omitempty"`
	DecodePath    []string        `json:"decode_path,omitempty"`
	FieldOffset   int64           `json:"field_offset,omitempty"`
	Hits          []Hit           `json:"hits,omitempty"`
	Request       RequestEvidence `json:"request"`
	Body          BodyEvidence    `json:"body"`
	ContactEmail  string          `json:"contact_email,omitempty"`
}

type Hit struct {
	RuleID      string   `json:"rule_id,omitempty"`
	Family      string   `json:"family,omitempty"`
	Confidence  string   `json:"confidence,omitempty"`
	Field       string   `json:"field,omitempty"`
	Stage       string   `json:"stage,omitempty"`
	DecodePath  []string `json:"decode_path,omitempty"`
	Offset      int64    `json:"offset,omitempty"`
	MatchedText string   `json:"matched_text,omitempty"`
}

type RequestEvidence struct {
	Method        string `json:"method,omitempty"`
	Path          string `json:"path,omitempty"`
	Query         string `json:"query,omitempty"`
	BodyExcerpt   string `json:"body_excerpt,omitempty"`
	BodyBytes     int64  `json:"body_bytes,omitempty"`
	BodyTruncated bool   `json:"body_truncated,omitempty"`
	Truncated     bool   `json:"truncated,omitempty"`
}

type BodyEvidence struct {
	Mode          string `json:"mode,omitempty"`
	WindowBytes   int64  `json:"window_bytes,omitempty"`
	OverlapBytes  int64  `json:"overlap_bytes,omitempty"`
	StreamForward bool   `json:"stream_forward,omitempty"`
}

type Receipt struct {
	ID         string `json:"id"`
	ReceivedAt string `json:"received_at"`
}

type Client struct {
	endpoint    string
	destination string
	httpClient  *http.Client
	timeout     time.Duration
}

type UpstreamError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *UpstreamError) Error() string {
	return fmt.Sprintf("feedback upstream returned HTTP %d", e.Status)
}

// Eligible reports whether an event has enough rule context to form useful
// false-positive feedback.
func Eligible(event logd.Event) bool {
	if event.Stage == "allowlist" {
		return false
	}
	switch event.EventType {
	case "", "attack", "waf_exception_hit":
	default:
		return false
	}
	if event.Action != "allow" && event.Action != "block" {
		return false
	}
	if event.RuleID != "" || event.Family != "" {
		return true
	}
	for _, hit := range event.Hits {
		if hit.RuleID != "" || hit.Family != "" {
			return true
		}
	}
	return false
}

// Build constructs the only payload shape 0waf can submit. Host, headers,
// client IP, site IDs, event IDs, and request IDs are never copied.
func Build(event logd.Event, email string) Payload {
	request := event.Request
	method := event.Method
	path := event.Path
	if request != nil {
		if method == "" {
			method = request.Method
		}
		if path == "" {
			path = request.Path
		}
	}
	payload := Payload{
		SchemaVersion: SchemaVersion,
		WAFVersion:    buildinfo.Version,
		PackID:        event.PackID,
		RuleSet:       event.RuleSet,
		EventType:     event.EventType,
		Action:        event.Action,
		WouldBlock:    event.WouldBlock,
		Status:        event.Status,
		Stage:         event.Stage,
		RuleID:        event.RuleID,
		Family:        event.Family,
		Field:         event.Field,
		Confidence:    event.Confidence,
		DecodePath:    boundedTokens(event.DecodePath, 8, 64),
		FieldOffset:   event.FieldOffset,
		Request: RequestEvidence{
			Method: strings.ToUpper(strings.TrimSpace(method)),
			Path:   redactAndBound(path, 4096),
		},
		Body: BodyEvidence{
			Mode:          event.BodyMode,
			WindowBytes:   event.BodyWindowBytes,
			OverlapBytes:  event.BodyOverlapBytes,
			StreamForward: event.StreamForward,
		},
		ContactEmail: strings.TrimSpace(email),
	}
	if request != nil {
		payload.Request.Query = redactAndBound(request.Query, 1024)
		payload.Request.BodyExcerpt = redactAndBound(request.BodyExcerpt, 2048)
		payload.Request.BodyBytes = request.BodyBytes
		payload.Request.BodyTruncated = request.BodyTruncated
		payload.Request.Truncated = request.Truncated
	}
	for _, hit := range event.Hits {
		if len(payload.Hits) >= maxHits {
			break
		}
		payload.Hits = append(payload.Hits, Hit{
			RuleID:      hit.RuleID,
			Family:      hit.Family,
			Confidence:  hit.Confidence,
			Field:       hit.Field,
			Stage:       hit.Stage,
			DecodePath:  boundedTokens(hit.DecodePath, 8, 64),
			Offset:      dereferenceOffset(hit.Offset),
			MatchedText: redactAndBound(hit.MatchedText, 512),
		})
	}
	return payload
}

func dereferenceOffset(value *int64) int64 {
	if value == nil || *value < 0 {
		return 0
	}
	return *value
}

func boundedTokens(values []string, maxEntries, maxBytes int) []string {
	if len(values) == 0 {
		return nil
	}
	if len(values) > maxEntries {
		values = values[:maxEntries]
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || len(value) > maxBytes || !utf8.ValidString(value) ||
			!printableToken(value) {
			continue
		}
		result = append(result, value)
	}
	return result
}

func printableToken(value string) bool {
	for _, char := range value {
		if char < 0x21 || char > 0x7e || char == '"' || char == '\\' {
			return false
		}
	}
	return true
}

var (
	encodedSecretKV = regexp.MustCompile(
		`(?i)((?:^|[^A-Za-z0-9_-])(?:access_token|api[_-]?key|authorization|cookie|csrf|id_token|password|passwd|private[_-]?key|refresh_token|secret|session(?:id|_token)?|token|jwt)\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s&,;<>\"']+)`,
	)
	authCredential   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	jwtCredential    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`)
	pemCredential    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	receiptIDPattern = regexp.MustCompile(
		`^fb_[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
	)
)

func redactAndBound(value string, maxBytes int) string {
	if value == "" {
		return ""
	}
	redacted := logd.RedactEvidenceText(value)
	redacted = logd.RedactQuerySecrets(redacted)
	redacted = pemCredential.ReplaceAllString(redacted, "[REDACTED]")
	redacted = authCredential.ReplaceAllString(redacted, "${1} [REDACTED]")
	redacted = jwtCredential.ReplaceAllString(redacted, "[REDACTED]")
	redacted = encodedSecretKV.ReplaceAllString(redacted, "${1}[REDACTED]")

	decoded := value
	for range 2 {
		next, err := url.QueryUnescape(decoded)
		if err != nil || next == decoded {
			break
		}
		decoded = next
	}
	if decoded != value && redactPlain(decoded) != decoded {
		redacted = "[REDACTED]"
	}
	return truncateUTF8(redacted, maxBytes)
}

func redactPlain(value string) string {
	value = logd.RedactEvidenceText(value)
	value = logd.RedactQuerySecrets(value)
	value = pemCredential.ReplaceAllString(value, "[REDACTED]")
	value = authCredential.ReplaceAllString(value, "${1} [REDACTED]")
	value = jwtCredential.ReplaceAllString(value, "[REDACTED]")
	return encodedSecretKV.ReplaceAllString(value, "${1}[REDACTED]")
}

func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	cut := 0
	for index := range value {
		if index > maxBytes {
			break
		}
		cut = index
	}
	return value[:cut]
}

// CanonicalPayload returns the exact outbound JSON and its SHA-256 digest.
func CanonicalPayload(payload Payload) ([]byte, string, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

// NewClient validates and creates a client for one fixed endpoint.
func NewClient(endpoint string, httpClient *http.Client, timeout time.Duration) (*Client, error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed == nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New("feedback endpoint must be an absolute URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("feedback endpoint must not contain credentials, query, or fragment")
	}
	if parsed.Scheme != "https" {
		host := parsed.Hostname()
		addr, parseErr := netipParse(host)
		if parsed.Scheme != "http" || parseErr != nil || !addr.IsLoopback() {
			return nil, errors.New("feedback endpoint must use HTTPS except on loopback")
		}
	}
	if timeout <= 0 {
		timeout = DefaultRequestLimit
	}
	if httpClient == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		httpClient = &http.Client{Transport: transport}
	}
	clone := *httpClient
	clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Client{
		endpoint:    parsed.String(),
		destination: parsed.Host,
		httpClient:  &clone,
		timeout:     timeout,
	}, nil
}

func netipParse(host string) (net.IP, error) {
	addr := net.ParseIP(host)
	if addr == nil {
		return nil, errors.New("not an IP address")
	}
	return addr, nil
}

func (c *Client) Destination() string {
	return c.destination
}

func (c *Client) Endpoint() string {
	return c.endpoint
}

func (c *Client) Submit(
	ctx context.Context,
	payload Payload,
	idempotencyKey string,
) (Receipt, error) {
	data, _, err := CanonicalPayload(payload)
	if err != nil {
		return Receipt{}, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(
		requestCtx,
		http.MethodPost,
		c.endpoint,
		bytes.NewReader(data),
	)
	if err != nil {
		return Receipt{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Idempotency-Key", idempotencyKey)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Receipt{}, fmt.Errorf("submit feedback: %w", err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		return Receipt{}, fmt.Errorf("read feedback response: %w", readErr)
	}
	if len(body) > maxResponseBytes {
		return Receipt{}, errors.New("feedback response exceeds limit")
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return Receipt{}, &UpstreamError{
			Status:     resp.StatusCode,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
	}
	var receipt Receipt
	if err := json.Unmarshal(body, &receipt); err != nil {
		return Receipt{}, errors.New("feedback response is invalid JSON")
	}
	if !receiptIDPattern.MatchString(receipt.ID) || receipt.ReceivedAt == "" {
		return Receipt{}, errors.New("feedback response is incomplete")
	}
	if _, err := time.Parse(time.RFC3339Nano, receipt.ReceivedAt); err != nil {
		return Receipt{}, errors.New("feedback response timestamp is invalid")
	}
	return receipt, nil
}

func parseRetryAfter(raw string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(raw))
	if err == nil && seconds > 0 {
		value := time.Duration(seconds) * time.Second
		if value > 24*time.Hour {
			return 24 * time.Hour
		}
		return value
	}
	if when, err := http.ParseTime(raw); err == nil {
		value := time.Until(when)
		if value > 0 {
			if value > 24*time.Hour {
				return 24 * time.Hour
			}
			return value
		}
	}
	return 0
}
