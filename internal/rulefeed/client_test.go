package rulefeed

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestValidateFeedURL(t *testing.T) {
	t.Parallel()
	valid := []struct {
		url           string
		allowInsecure bool
	}{
		{"https://rules.example.com/api/v1/feed/latest", false},
		{"https://rules.example.com:9443/feed?channel=latest", false},
		{"http://127.0.0.1:19090/api/v1/feed/latest", true},
		{"http://localhost:19090/feed", true},
		{"http://[::1]:19090/feed", true},
	}
	for _, tc := range valid {
		got, err := ValidateFeedURL(tc.url, tc.allowInsecure)
		if err != nil || got != tc.url {
			t.Fatalf("ValidateFeedURL(%q, %v) = %q, %v", tc.url, tc.allowInsecure, got, err)
		}
	}
	invalid := []struct {
		url           string
		allowInsecure bool
	}{
		{"", false},
		{"rules.example.com/feed", false},
		{"ftp://rules.example.com/feed", false},
		{"http://rules.example.com/feed", false},
		{"http://rules.example.com/feed", true},
		{"http://10.0.0.5/feed", true},
		{"http://127.0.0.1:19090/feed", false},
		{"https://user:pass@rules.example.com/feed", false},
		{"https://rules.example.com/feed#frag", false},
		{"https://rules.example.com:0/feed", false},
		{"https://rules.example.com:70000/feed", false},
		{"https://rules.example.com:/feed", false},
		{"https://rules.example.com/feed path", false},
		{"https:///feed", false},
		{"file:///etc/passwd", false},
	}
	for _, tc := range invalid {
		if _, err := ValidateFeedURL(tc.url, tc.allowInsecure); err == nil {
			t.Fatalf("ValidateFeedURL(%q, %v) accepted invalid URL", tc.url, tc.allowInsecure)
		}
	}
}

func TestFetcherSendsBearerAndLimitsResponses(t *testing.T) {
	t.Parallel()
	body := []byte(`{"ok":true}`)
	feed := newFeedHTTPServer(t, body)
	fetcher := NewFetcher(nil, true, 1024)
	got, err := fetcher.Fetch(context.Background(), feed.server.URL+"/feed", "wrm_live_secret_token")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got) != string(body) {
		t.Fatalf("Fetch body = %q, want %q", got, body)
	}
	auth := feed.authHeaders()
	if len(auth) != 1 || auth[0] != "Bearer wrm_live_secret_token" {
		t.Fatalf("Authorization headers = %v", auth)
	}

	feed.set([]byte(strings.Repeat("x", 2048)), http.StatusOK)
	fetcher = NewFetcher(nil, true, 128)
	_, err = fetcher.Fetch(context.Background(), feed.server.URL+"/feed", "wrm_live_secret_token")
	if !errors.Is(err, ErrUpstream) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized Fetch error = %v", err)
	}
	if strings.Contains(err.Error(), "wrm_live_secret_token") {
		t.Fatalf("Fetch error leaked token: %v", err)
	}

	feed.set([]byte("upstream error"), http.StatusInternalServerError)
	_, err = fetcher.Fetch(context.Background(), feed.server.URL+"/feed", "wrm_live_secret_token")
	if !errors.Is(err, ErrUpstream) || strings.Contains(err.Error(), "upstream error") {
		t.Fatalf("non-200 Fetch error = %v", err)
	}

	// Redirects to another host or from HTTPS to HTTP are rejected.
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/feed", http.StatusFound)
	}))
	defer redirectTarget.Close()
	fetcher = NewFetcher(nil, true, 1024)
	_, err = fetcher.Fetch(context.Background(), redirectTarget.URL+"/feed", "")
	if !errors.Is(err, ErrUpstream) {
		t.Fatalf("cross-host redirect error = %v, want ErrUpstream", err)
	}

	tlsFeed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/feed", http.StatusFound)
	}))
	defer tlsFeed.Close()
	fetcher = NewFetcher(tlsFeed.Client(), false, 1024)
	_, err = fetcher.Fetch(context.Background(), tlsFeed.URL+"/feed", "")
	if !errors.Is(err, ErrUpstream) || !strings.Contains(strings.ToLower(err.Error()), "redirect") {
		t.Fatalf("HTTPS downgrade redirect error = %v", err)
	}
}

func TestFetcherRedactsURLQueryAndUserInfoSecretsFromErrors(t *testing.T) {
	t.Parallel()

	const secret = "QUERY_SECRET_FETCH_123456"
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("upstream failed for %s", req.URL.String())
		}),
	}
	fetcher := NewFetcher(client, false, 1024)
	_, err := fetcher.Fetch(
		context.Background(),
		"https://rules.example.com/feed?token="+secret+"&channel=latest",
		"",
	)
	if !errors.Is(err, ErrUpstream) {
		t.Fatalf("Fetch error = %v, want ErrUpstream", err)
	}
	if strings.Contains(err.Error(), secret) ||
		strings.Contains(err.Error(), "token=") {
		t.Fatalf("Fetch error leaked URL query secret: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("Fetch error missing redaction marker: %v", err)
	}
}
