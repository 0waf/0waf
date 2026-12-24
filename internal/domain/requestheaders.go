package domain

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// MaxRequestHeaders bounds the configurable upstream request headers per site.
	MaxRequestHeaders = 32
	// MaxRequestHeaderNameBytes bounds one configurable header name.
	MaxRequestHeaderNameBytes = 64
	// MaxRequestHeaderValueBytes bounds one configurable header value.
	MaxRequestHeaderValueBytes = 1024
	// MaxRequestHeadersTotalBytes bounds the combined name and value bytes per site.
	MaxRequestHeadersTotalBytes = 8 << 10
)

// RequestHeader is one configurable proxy_set_header directive emitted for a
// site's upstream request. Values may contain NGINX variables.
type RequestHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

var reservedRequestHeaders = map[string]struct{}{
	"host":              {},
	"connection":        {},
	"upgrade":           {},
	"content-length":    {},
	"transfer-encoding": {},
}

// DefaultRequestHeaders returns the standard forwarding headers used when a
// site does not explicitly configure request_headers.
func DefaultRequestHeaders() []RequestHeader {
	return []RequestHeader{
		{Name: "X-Real-IP", Value: "$remote_addr"},
		{Name: "X-Forwarded-For", Value: "$remote_addr"},
		{Name: "X-Forwarded-Proto", Value: "$scheme"},
	}
}

// NormalizeRequestHeaders trims, validates, and preserves the order of the
// configured upstream request headers. Header names are unique
// case-insensitively; reserved proxy headers cannot be overridden.
func NormalizeRequestHeaders(field string, input []RequestHeader) ([]RequestHeader, error) {
	if len(input) > MaxRequestHeaders {
		return nil, fmt.Errorf(
			"%s: at most %d request headers are supported",
			field,
			MaxRequestHeaders,
		)
	}
	out := make([]RequestHeader, 0, len(input))
	seen := make(map[string]int, len(input))
	totalBytes := 0
	for index, header := range input {
		itemField := fmt.Sprintf("%s[%d]", field, index)
		name := strings.TrimSpace(header.Name)
		value := strings.TrimSpace(header.Value)
		if name == "" {
			return nil, fmt.Errorf("%s.name: must not be empty", itemField)
		}
		if len(name) > MaxRequestHeaderNameBytes {
			return nil, fmt.Errorf(
				"%s.name: length %d exceeds %d bytes",
				itemField,
				len(name),
				MaxRequestHeaderNameBytes,
			)
		}
		if !isHTTPHeaderName(name) {
			return nil, fmt.Errorf("%s.name: must be a valid HTTP header name", itemField)
		}
		lowerName := strings.ToLower(name)
		if _, reserved := reservedRequestHeaders[lowerName]; reserved {
			return nil, fmt.Errorf(
				"%s.name: header %q is reserved and cannot be configured",
				itemField,
				name,
			)
		}
		if previous, exists := seen[lowerName]; exists {
			return nil, fmt.Errorf(
				"%s.name: duplicate header name %q (already configured at index %d)",
				itemField,
				name,
				previous,
			)
		}
		seen[lowerName] = index
		if !utf8.ValidString(value) {
			return nil, fmt.Errorf("%s.value: must be valid UTF-8", itemField)
		}
		if len(value) > MaxRequestHeaderValueBytes {
			return nil, fmt.Errorf(
				"%s.value: length %d exceeds %d bytes",
				itemField,
				len(value),
				MaxRequestHeaderValueBytes,
			)
		}
		for i := 0; i < len(value); i++ {
			if value[i] < 0x20 || value[i] == 0x7f {
				return nil, fmt.Errorf(
					"%s.value: must not contain control characters",
					itemField,
				)
			}
		}
		totalBytes += len(name) + len(value)
		if totalBytes > MaxRequestHeadersTotalBytes {
			return nil, fmt.Errorf(
				"%s: total header bytes exceed %d",
				field,
				MaxRequestHeadersTotalBytes,
			)
		}
		out = append(out, RequestHeader{Name: name, Value: value})
	}
	return out, nil
}

func isHTTPHeaderName(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}
