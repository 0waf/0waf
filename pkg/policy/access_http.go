package policy

import (
	"errors"
	"fmt"
	"mime"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// MaxAllowedContentTypes bounds the HTTP Content-Type allowlist.
	MaxAllowedContentTypes = 64
	// MaxContentTypeBytes bounds one canonical media type.
	MaxContentTypeBytes = 256

	// HTTP limit ranges. The Pack v2 section stores these values as u32.
	MinHTTPURLBytes    = 1
	MaxHTTPURLBytes    = 1 << 20
	MinHTTPHeaderCount = 1
	MaxHTTPHeaderCount = 10000
	MinHTTPHeaderBytes = 1
	MaxHTTPHeaderBytes = 1 << 24
	MinHTTPBodyBytes   = 1
	MaxHTTPBodyBytes   = 1 << 30
	MaxHTTPUploadBytes = MaxHTTPBodyBytes

	// Documented HTTP defaults.
	DefaultHTTPMaxURLBytes    = 8192
	DefaultHTTPMaxHeaderCount = 100
	DefaultHTTPMaxHeaderBytes = 65536
	DefaultHTTPMaxBodyBytes   = 16777216
	DefaultHTTPMaxUploadBytes = 16777216
)

// HTTP configures request method and size limits.
type HTTP struct {
	Enabled             bool     `json:"enabled"`
	AllowedMethods      []string `json:"allowed_methods"`
	MaxURLBytes         int      `json:"max_url_bytes"`
	MaxHeaderCount      int      `json:"max_header_count"`
	MaxHeaderBytes      int      `json:"max_header_bytes"`
	MaxBodyBytes        int      `json:"max_body_bytes"`
	MaxUploadBytes      int      `json:"max_upload_bytes"`
	AllowedContentTypes []string `json:"allowed_content_types"`
}

// DefaultHTTP returns the documented basic HTTP limit defaults. Limits are
// disabled by default; when enabled, TRACE is rejected and an empty
// allowed_content_types list means no Content-Type restriction.
func DefaultHTTP() HTTP {
	return HTTP{
		Enabled: false,
		AllowedMethods: []string{
			"GET",
			"HEAD",
			"POST",
		},
		MaxURLBytes:         DefaultHTTPMaxURLBytes,
		MaxHeaderCount:      DefaultHTTPMaxHeaderCount,
		MaxHeaderBytes:      DefaultHTTPMaxHeaderBytes,
		MaxBodyBytes:        DefaultHTTPMaxBodyBytes,
		MaxUploadBytes:      DefaultHTTPMaxUploadBytes,
		AllowedContentTypes: []string{},
	}
}

type httpInput struct {
	Enabled             *bool    `json:"enabled"`
	AllowedMethods      []string `json:"allowed_methods"`
	MaxURLBytes         *int     `json:"max_url_bytes"`
	MaxHeaderCount      *int     `json:"max_header_count"`
	MaxHeaderBytes      *int     `json:"max_header_bytes"`
	MaxBodyBytes        *int     `json:"max_body_bytes"`
	MaxUploadBytes      *int     `json:"max_upload_bytes"`
	AllowedContentTypes []string `json:"allowed_content_types"`
}

func normalizeHTTP(httpConfig HTTP) (HTTP, error) {
	methods, err := normalizeMethods(httpConfig.AllowedMethods)
	if err != nil {
		return HTTP{}, fmt.Errorf("http.allowed_methods: %w", err)
	}
	httpConfig.AllowedMethods = methods

	contentTypes, err := normalizeContentTypes(httpConfig.AllowedContentTypes)
	if err != nil {
		return HTTP{}, fmt.Errorf("http.allowed_content_types: %w", err)
	}
	httpConfig.AllowedContentTypes = contentTypes
	return httpConfig, nil
}

func validateHTTPLimits(httpConfig HTTP) error {
	if err := validateIntRange("http.max_url_bytes", httpConfig.MaxURLBytes, MinHTTPURLBytes, MaxHTTPURLBytes); err != nil {
		return err
	}
	if err := validateIntRange("http.max_header_count", httpConfig.MaxHeaderCount, MinHTTPHeaderCount, MaxHTTPHeaderCount); err != nil {
		return err
	}
	if err := validateIntRange("http.max_header_bytes", httpConfig.MaxHeaderBytes, MinHTTPHeaderBytes, MaxHTTPHeaderBytes); err != nil {
		return err
	}
	if httpConfig.MaxHeaderBytes < httpConfig.MaxHeaderCount {
		return errors.New("http.max_header_bytes must be greater than or equal to http.max_header_count")
	}
	if httpConfig.MaxURLBytes > httpConfig.MaxHeaderBytes {
		return errors.New("http.max_url_bytes must be less than or equal to http.max_header_bytes")
	}
	if err := validateIntRange("http.max_body_bytes", httpConfig.MaxBodyBytes, MinHTTPBodyBytes, MaxHTTPBodyBytes); err != nil {
		return err
	}
	if err := validateIntRange("http.max_upload_bytes", httpConfig.MaxUploadBytes, 0, MaxHTTPUploadBytes); err != nil {
		return err
	}
	if httpConfig.MaxUploadBytes > httpConfig.MaxBodyBytes {
		return errors.New("http.max_upload_bytes must be less than or equal to http.max_body_bytes")
	}
	return nil
}

func normalizeContentTypes(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" {
			return nil, errors.New("content type must not be empty")
		}
		if len(value) > MaxContentTypeBytes {
			return nil, fmt.Errorf("content type %q exceeds %d bytes", value, MaxContentTypeBytes)
		}
		if !utf8.ValidString(value) {
			return nil, fmt.Errorf("content type %q must be valid UTF-8", value)
		}
		if strings.IndexByte(value, 0) >= 0 {
			return nil, fmt.Errorf("content type %q must not contain NUL", value)
		}
		mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("content type %q is not a valid media type: %w", value, err)
		}
		mediaType = strings.ToLower(mediaType)
		if strings.Count(mediaType, "/") != 1 || strings.ContainsAny(mediaType, "*") {
			return nil, fmt.Errorf("content type %q is not a valid media type: need a concrete type/subtype", value)
		}
		seen[mediaType] = struct{}{}
	}
	normalized := make([]string, 0, len(seen))
	for value := range seen {
		normalized = append(normalized, value)
	}
	if len(normalized) > MaxAllowedContentTypes {
		return nil, fmt.Errorf("has %d entries, maximum is %d", len(normalized), MaxAllowedContentTypes)
	}
	slices.Sort(normalized)
	return normalized, nil
}
