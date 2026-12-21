package rulefeed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/textutil"
)

const (
	// DefaultRequestTimeout bounds one feed HTTP request.
	DefaultRequestTimeout = 15 * time.Second
	// DefaultMaxResponseBytes bounds one signed feed response body.
	DefaultMaxResponseBytes = MaxFeedEnvelopeBytes

	maxFeedURLBytes  = 4096
	maxFeedRedirects = 3
	feedUserAgent    = "0waf-rule-feed/1"
)

// ValidateFeedURL validates a configured feed URL. HTTPS is required unless
// allowInsecure is explicitly enabled for local tests, and even then plain
// HTTP is accepted only for loopback hosts. Credentials, fragments, control
// characters, and invalid ports are rejected.
func ValidateFeedURL(raw string, allowInsecure bool) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("rule feed URL must not be empty")
	}
	if len(value) > maxFeedURLBytes {
		return "", fmt.Errorf("rule feed URL exceeds %d bytes", maxFeedURLBytes)
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f {
			return "", errors.New("rule feed URL contains whitespace or control characters")
		}
	}
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() || parsed.Opaque != "" || parsed.Host == "" {
		return "", errors.New("rule feed URL must be an absolute http(s) URL with a host")
	}
	if parsed.User != nil {
		return "", errors.New("rule feed URL must not contain credentials")
	}
	if parsed.Fragment != "" {
		return "", errors.New("rule feed URL must not contain a fragment")
	}
	if host := parsed.Hostname(); host == "" {
		return "", errors.New("rule feed URL host must not be empty")
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return "", errors.New("rule feed URL port is empty")
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return "", errors.New("rule feed URL port must be between 1 and 65535")
		}
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return value, nil
	case "http":
		if !allowInsecure {
			return "", errors.New("rule feed URL must use HTTPS (plain HTTP is only allowed with explicit local test allow-insecure)")
		}
		if !isLoopbackHost(parsed.Hostname()) {
			return "", errors.New("plain HTTP rule feed URL is only allowed for loopback test addresses")
		}
		return value, nil
	default:
		return "", errors.New("rule feed URL scheme must be https or http")
	}
}

func isLoopbackHost(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(lower, "[]"))
	return ip != nil && ip.IsLoopback()
}

type Fetcher struct {
	client           *http.Client
	allowInsecure    bool
	maxResponseBytes int64
}

// NewFetcher builds a bounded HTTP feed client. When client is nil a safe
// client with dial/TLS/response timeouts is created. Redirects never change
// host and never downgrade to an insecure target.
func NewFetcher(
	client *http.Client,
	allowInsecure bool,
	maxResponseBytes int64,
) *Fetcher {
	if maxResponseBytes <= 0 || maxResponseBytes > MaxFeedEnvelopeBytes {
		maxResponseBytes = DefaultMaxResponseBytes
	}
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.DialContext = (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
		transport.TLSHandshakeTimeout = 5 * time.Second
		transport.ResponseHeaderTimeout = 10 * time.Second
		transport.ExpectContinueTimeout = time.Second
		transport.IdleConnTimeout = 30 * time.Second
		transport.MaxIdleConns = 4
		client = &http.Client{
			Timeout:   DefaultRequestTimeout,
			Transport: transport,
		}
	}
	return &Fetcher{
		client:           client,
		allowInsecure:    allowInsecure,
		maxResponseBytes: maxResponseBytes,
	}
}

// Fetch performs one GET request. The token, when non-empty, is sent only as
// Authorization: Bearer and never appears in errors or logs.
func (f *Fetcher) Fetch(
	ctx context.Context,
	rawURL string,
	token string,
) ([]byte, error) {
	normalized, err := ValidateFeedURL(rawURL, f.allowInsecure)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	original, err := url.Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, normalized, nil)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: build request: %s",
			ErrUpstream,
			textutil.RedactURLSecrets(err.Error()),
		)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", feedUserAgent)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := *f.client
	customRedirect := client.CheckRedirect
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if err := safeRedirectCheck(original, next, via, f.allowInsecure); err != nil {
			return err
		}
		if customRedirect != nil {
			return customRedirect(next, via)
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, wrapFetchError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP status %d", ErrUpstream, resp.StatusCode)
	}
	if resp.ContentLength > f.maxResponseBytes {
		return nil, fmt.Errorf(
			"%w: response exceeds %d bytes",
			ErrUpstream,
			f.maxResponseBytes,
		)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, f.maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read response: %s",
			ErrUpstream,
			textutil.RedactURLSecrets(err.Error()),
		)
	}
	if int64(len(data)) > f.maxResponseBytes {
		return nil, fmt.Errorf(
			"%w: response exceeds %d bytes",
			ErrUpstream,
			f.maxResponseBytes,
		)
	}
	return data, nil
}

func wrapFetchError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		safeURL := textutil.RedactURLSecrets(urlErr.URL)
		if urlErr.Err != nil {
			return fmt.Errorf(
				"%w: %s %s: %s",
				ErrUpstream,
				urlErr.Op,
				safeURL,
				textutil.RedactURLSecrets(urlErr.Err.Error()),
			)
		}
		return fmt.Errorf("%w: %s %s", ErrUpstream, urlErr.Op, safeURL)
	}
	return fmt.Errorf(
		"%w: %s",
		ErrUpstream,
		textutil.RedactURLSecrets(err.Error()),
	)
}

func safeRedirectCheck(
	original *url.URL,
	next *http.Request,
	via []*http.Request,
	allowInsecure bool,
) error {
	if len(via) >= maxFeedRedirects {
		return fmt.Errorf("%w: too many redirects", ErrUpstream)
	}
	if next.URL == nil {
		return fmt.Errorf("%w: redirect target is missing", ErrUpstream)
	}
	target := strings.ToLower(next.URL.Scheme)
	if target != "https" && !(target == "http" && allowInsecure && isLoopbackHost(next.URL.Hostname())) {
		return fmt.Errorf("%w: insecure redirect target rejected", ErrUpstream)
	}
	if strings.EqualFold(original.Scheme, "https") && target != "https" {
		return fmt.Errorf("%w: HTTPS redirect downgrade rejected", ErrUpstream)
	}
	if !strings.EqualFold(next.URL.Host, original.Host) {
		return fmt.Errorf("%w: cross-host redirect rejected", ErrUpstream)
	}
	return nil
}
