package api

import (
	"context"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/0waf/0waf/pkg/id"
)

const (
	requestIDHeader = "X-Request-ID"
	csrfHeaderName  = "X-CSRF-Token"
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

type requestMeta struct {
	RequestID string
	ClientIP  string
}

type requestMetaKey struct{}

type authContextKey struct{}

func requestMetaFrom(ctx context.Context) requestMeta {
	meta, _ := ctx.Value(requestMetaKey{}).(requestMeta)
	return meta
}

func authContextFrom(r *http.Request) (authContext, bool) {
	value, ok := r.Context().Value(authContextKey{}).(authContext)
	return value, ok
}

func (a *API) newRequestID(r *http.Request) string {
	if incoming := strings.TrimSpace(r.Header.Get(requestIDHeader)); requestIDPattern.MatchString(incoming) {
		return incoming
	}
	generated, err := id.NewRequestID()
	if err != nil {
		return "req_unavailable"
	}
	return generated
}

func requestClientIP(r *http.Request) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	if remote == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(remote)
	if err == nil && host != "" {
		return host
	}
	return remote
}

func isStateChanging(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isAPIPath(path string) bool {
	return path == "/api/v1" || strings.HasPrefix(path, "/api/v1/")
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.wroteHeader {
		return
	}
	r.status = status
	r.wroteHeader = true
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(data []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	return r.ResponseWriter.Write(data)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}
