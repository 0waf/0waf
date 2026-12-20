package deployer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// HTTPStatusReader reads only a loopback status endpoint and accepts the
// minimal observed identity fields.
type HTTPStatusReader struct {
	url      string
	client   *http.Client
	maxBytes int64
}

// ValidateStatusURL verifies that rawURL is an absolute http/https URL whose
// host is loopback. It is shared by config validation and the local observed
// status reader so both enforce the same contract.
func ValidateStatusURL(rawURL string) error {
	if rawURL == "" {
		return errors.New("nginx status URL is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse nginx status URL: %w", err)
	}
	if !parsed.IsAbs() || parsed.Opaque != "" {
		return errors.New("nginx status URL must be an absolute http or https URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("nginx status URL must use http or https")
	}
	if parsed.Host == "" {
		return errors.New("nginx status URL must include a host")
	}
	host := parsed.Hostname()
	if host == "" {
		return errors.New("nginx status URL must include a host")
	}
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("nginx status URL host %q is not loopback", host)
		}
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return errors.New("nginx status URL port must be between 1 and 65535")
		}
	}
	return nil
}

// NewStatusHTTPClient returns a bounded HTTP client for reading a loopback
// NGINX status endpoint. It bypasses proxies, bounds dial and request time,
// and only follows redirects that remain loopback http/https URLs.
func NewStatusHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   defaultStatusClientDialTimeout,
		KeepAlive: 30 * time.Second,
	}
	return &http.Client{
		Timeout: defaultStatusClientTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   defaultStatusClientDialTimeout,
			ResponseHeaderTimeout: defaultStatusClientTimeout,
			DisableCompression:    true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many nginx status redirects")
			}
			return ValidateStatusURL(req.URL.String())
		},
	}
}

// NewHTTPStatusReader validates that the status endpoint is loopback-only.
func NewHTTPStatusReader(rawURL string, client *http.Client) (*HTTPStatusReader, error) {
	if err := ValidateStatusURL(rawURL); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse nginx status URL: %w", err)
	}
	if client == nil {
		client = NewStatusHTTPClient()
	}
	return &HTTPStatusReader{
		url:      parsed.String(),
		client:   client,
		maxBytes: maxStatusResponseBytes,
	}, nil
}

// Status performs one observed-state read.
func (r *HTTPStatusReader) Status(ctx context.Context) (ObservedState, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return ObservedState{}, fmt.Errorf("create nginx status request: %w", err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return ObservedState{}, fmt.Errorf("read nginx status: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ObservedState{}, fmt.Errorf("nginx status returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, r.maxBytes+1))
	if err != nil {
		return ObservedState{}, fmt.Errorf("read nginx status body: %w", err)
	}
	if int64(len(body)) > r.maxBytes {
		return ObservedState{}, fmt.Errorf("nginx status body exceeds %d bytes", r.maxBytes)
	}
	var observed ObservedState
	if err := json.Unmarshal(body, &observed); err != nil {
		return ObservedState{}, fmt.Errorf("decode nginx status: %w", err)
	}
	return observed, nil
}
