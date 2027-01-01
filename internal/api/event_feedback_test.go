package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
)

func TestEventFeedbackPreviewSubmitAndAudit(t *testing.T) {
	eventsDB := filepath.Join(t.TempDir(), "events.db")
	siteID := "site_feedback"
	event := withAPIEventEvidence(apiTestEvent(
		"evt_feedback_01",
		siteID,
		time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC),
		"block",
		"custom.feedback",
		"attack",
	))
	event.BodyMode = "buffer"
	event.BodyWindowBytes = 8192
	event.BodyOverlapBytes = 1024
	seedAPIEventStoreAt(t, eventsDB, event)

	var (
		mu              sync.Mutex
		upstreamStatus  = http.StatusTooManyRequests
		upstreamCalls   int
		upstreamBody    []byte
		upstreamIdem    string
		upstreamContent string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		upstreamCalls++
		upstreamBody = append([]byte(nil), data...)
		upstreamIdem = r.Header.Get("Idempotency-Key")
		upstreamContent = r.Header.Get("Content-Type")
		status := upstreamStatus
		mu.Unlock()
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"fb_12345678-1234-7123-8123-123456789abc","received_at":"2027-01-01T10:01:00Z"}`))
	}))
	t.Cleanup(upstream.Close)

	env := newTestAPIEnv(t, func(options *Options) {
		options.Events.Database = eventsDB
		options.Feedback.Endpoint = upstream.URL
		options.Feedback.RequestTimeout = 2 * time.Second
	})
	basePath := env.ts.URL + "/api/v1/sites/" + siteID +
		"/events/evt_feedback_01/feedback"

	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		basePath+"/preview",
		`{"email":"security@example.com"}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("feedback preview status=%d body=%s", resp.StatusCode, body)
	}
	var preview feedbackPreviewResponse
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode preview: %v body=%s", err, body)
	}
	if preview.Destination != strings.TrimPrefix(upstream.URL, "http://") ||
		!preview.HostRemoved ||
		len(preview.Digest) != 64 ||
		preview.Payload.ContactEmail != "security@example.com" {
		t.Fatalf("preview = %+v", preview)
	}
	rawPreview, _ := json.Marshal(preview)
	for _, forbidden := range []string{
		`"host":`,
		"shop.example",
		"203.0.113.9",
		"QUERY_SECRET",
		"BODY_SECRET",
		"site_feedback",
		"evt_feedback_01",
		"req_evt_feedback_01",
	} {
		if bytesContains(rawPreview, forbidden) {
			t.Fatalf("feedback preview leaked %q: %s", forbidden, rawPreview)
		}
	}
	if !strings.Contains(string(rawPreview), "[REDACTED]") {
		t.Fatalf("feedback preview missing redaction marker: %s", rawPreview)
	}

	submit := func(email, digest string, confirmed bool) (*http.Response, []byte) {
		payload, _ := json.Marshal(map[string]any{
			"email":           email,
			"preview_digest":  digest,
			"idempotency_key": "feedback-event-000001",
			"confirmed":       confirmed,
		})
		return doJSONRequest(t, http.MethodPost, basePath, string(payload), nil)
	}
	resp, body = submit("security@example.com", preview.Digest, false)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unconfirmed feedback status=%d body=%s", resp.StatusCode, body)
	}
	resp, body = submit("other@example.com", preview.Digest, true)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("changed email with old digest status=%d body=%s", resp.StatusCode, body)
	}
	mu.Lock()
	if upstreamCalls != 0 {
		t.Fatalf("invalid confirmations reached upstream %d times", upstreamCalls)
	}
	mu.Unlock()

	resp, body = submit("security@example.com", preview.Digest, true)
	if resp.StatusCode != http.StatusTooManyRequests ||
		resp.Header.Get("Retry-After") != "7" {
		t.Fatalf("upstream rate limit status=%d retry=%q body=%s",
			resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	mu.Lock()
	upstreamStatus = http.StatusCreated
	mu.Unlock()
	resp, body = submit("security@example.com", preview.Digest, true)
	if resp.StatusCode != http.StatusCreated ||
		!strings.Contains(string(body), "fb_12345678-1234-7123-8123-123456789abc") {
		t.Fatalf("feedback submit status=%d body=%s", resp.StatusCode, body)
	}

	mu.Lock()
	captured := append([]byte(nil), upstreamBody...)
	idem := upstreamIdem
	contentType := upstreamContent
	calls := upstreamCalls
	mu.Unlock()
	if calls != 2 || idem != "feedback-event-000001" || contentType != "application/json" {
		t.Fatalf("upstream calls=%d idem=%q content-type=%q", calls, idem, contentType)
	}
	for _, forbidden := range []string{
		`"host":`,
		"shop.example",
		"203.0.113.9",
		"QUERY_SECRET",
		"BODY_SECRET",
		"site_feedback",
		"evt_feedback_01",
	} {
		if bytesContains(captured, forbidden) {
			t.Fatalf("outbound feedback leaked %q: %s", forbidden, captured)
		}
	}
	if !bytesContains(captured, `"contact_email":"security@example.com"`) ||
		!bytesContains(captured, `"body":{"mode":"buffer"`) {
		t.Fatalf("outbound feedback missing approved fields: %s", captured)
	}

	audits, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "feedback.submit",
		Limit:  20,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	if len(audits.AuditLogs) == 0 {
		t.Fatal("feedback submission was not audited")
	}
	auditJSON, _ := json.Marshal(audits.AuditLogs)
	for _, forbidden := range []string{
		"security@example.com",
		"QUERY_SECRET",
		"BODY_SECRET",
		"feedback-event-000001",
	} {
		if strings.Contains(string(auditJSON), forbidden) {
			t.Fatalf("feedback audit leaked %q: %s", forbidden, auditJSON)
		}
	}
}

func TestEventFeedbackRejectsIneligibleEvent(t *testing.T) {
	eventsDB := filepath.Join(t.TempDir(), "events.db")
	event := apiTestEvent(
		"evt_feedback_no_rule",
		"site_feedback",
		time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC),
		"allow",
		"",
		"attack",
	)
	event.Hits = nil
	event.Family = ""
	seedAPIEventStoreAt(t, eventsDB, event)
	env := newTestAPIEnv(t, func(options *Options) {
		options.Events.Database = eventsDB
		options.Feedback.Endpoint = "http://127.0.0.1:1/api/v1/feedback"
	})
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites/site_feedback/events/evt_feedback_no_rule/feedback/preview",
		`{}`,
		nil,
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("ineligible feedback status=%d body=%s", resp.StatusCode, body)
	}
}

func bytesContains(data []byte, needle string) bool {
	return strings.Contains(string(data), needle)
}
