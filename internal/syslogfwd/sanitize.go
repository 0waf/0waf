package syslogfwd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/textutil"
)

const (
	maxFieldStringBytes = 2048
	maxFieldDepth       = 4
	maxFieldKeys        = 32
	maxFieldSliceItems  = 16
	maxFieldsBudget     = 4096
)

var (
	authSchemePattern = regexp.MustCompile(
		`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`,
	)
	jwtPattern = regexp.MustCompile(
		`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`,
	)
	pemPrivateKeyBlock = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`,
	)
	pemPrivateKeyOpen = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$`,
	)
	sensitiveKVPattern = regexp.MustCompile(
		`(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|authorization|proxy-authorization|cookie|set-cookie|csrf|session[_-]?(?:id|token)|credential|access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?key)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s&,;]+)`,
	)
)

// SanitizeText redacts URL query secrets and credential-like patterns, then
// truncates to maxBytes on a UTF-8 boundary.
func SanitizeText(value string, maxBytes int) string {
	if value == "" {
		return ""
	}
	out := textutil.RedactURLSecrets(value)
	out = pemPrivateKeyBlock.ReplaceAllString(out, "[REDACTED]")
	out = pemPrivateKeyOpen.ReplaceAllString(out, "[REDACTED]")
	out = authSchemePattern.ReplaceAllString(out, "${1} [REDACTED]")
	out = jwtPattern.ReplaceAllString(out, "[REDACTED]")
	out = sensitiveKVPattern.ReplaceAllString(out, "${1}${2}[REDACTED]")
	return textutil.TruncateUTF8(out, maxBytes)
}

func isSensitiveFieldKey(key string) bool {
	normalized := strings.ToLower(strings.TrimSpace(key))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	for _, fragment := range []string{
		"password",
		"passwd",
		"secret",
		"token",
		"authorization",
		"cookie",
		"api_key",
		"apikey",
		"credential",
		"private_key",
		"client_key",
		"csrf",
		"session_id",
	} {
		if strings.Contains(normalized, fragment) {
			return true
		}
	}
	return false
}

// SanitizeFields returns a bounded, redacted copy of fields suitable for JSON.
func SanitizeFields(fields map[string]any) map[string]any {
	if len(fields) == 0 {
		return nil
	}
	sanitized, _ := sanitizeMap(fields, 0)
	return sanitized
}

func sanitizeMap(input map[string]any, depth int) (map[string]any, bool) {
	if len(input) == 0 {
		return nil, false
	}
	if depth >= maxFieldDepth {
		return map[string]any{"truncated": true}, true
	}
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(keys))
	truncated := false
	for i, key := range keys {
		if i >= maxFieldKeys {
			truncated = true
			break
		}
		value := input[key]
		if isSensitiveFieldKey(key) {
			out[key] = "[REDACTED]"
			continue
		}
		sanitized, childTruncated := sanitizeValue(value, depth+1)
		out[key] = sanitized
		if childTruncated {
			truncated = true
		}
	}
	if truncated {
		out["truncated"] = true
	}
	return out, truncated
}

func sanitizeValue(value any, depth int) (any, bool) {
	if value == nil {
		return nil, false
	}
	switch typed := value.(type) {
	case string:
		return SanitizeText(typed, maxFieldStringBytes), false
	case bool:
		return typed, false
	case json.Number:
		return typed, false
	case float64, float32,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64:
		return typed, false
	case time.Time:
		return typed.UTC().Format(time.RFC3339Nano), false
	case error:
		return SanitizeText(typed.Error(), maxFieldStringBytes), false
	case fmt.Stringer:
		return SanitizeText(typed.String(), maxFieldStringBytes), false
	case map[string]any:
		return sanitizeMap(typed, depth)
	case []any:
		limit := len(typed)
		truncated := false
		if limit > maxFieldSliceItems {
			limit = maxFieldSliceItems
			truncated = true
		}
		out := make([]any, 0, limit)
		for i := 0; i < limit; i++ {
			item, childTruncated := sanitizeValue(typed[i], depth+1)
			out = append(out, item)
			if childTruncated {
				truncated = true
			}
		}
		return out, truncated
	default:
		return SanitizeText(fmt.Sprint(value), maxFieldStringBytes), false
	}
}

func trimFieldsToBudget(fields map[string]any, budget int) (map[string]any, bool) {
	if len(fields) == 0 {
		return nil, false
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(keys))
	used := 2 // braces
	truncated := false
	for _, key := range keys {
		keyJSON, _ := json.Marshal(key)
		valueJSON, err := json.Marshal(fields[key])
		if err != nil {
			continue
		}
		add := len(keyJSON) + len(valueJSON) + 2
		if len(out) > 0 {
			add++
		}
		if used+add > budget {
			truncated = true
			continue
		}
		out[key] = fields[key]
		used += add
	}
	if len(out) == 0 {
		return nil, truncated
	}
	if truncated {
		out["truncated"] = true
	}
	return out, truncated
}

// BuildOpsData sanitizes and bounds one operational log payload.
func BuildOpsData(
	level string,
	pid int,
	msg string,
	fields map[string]any,
) (json.RawMessage, string, int, error) {
	canonical, severity, ok := canonicalOpsLevel(level)
	if !ok {
		return nil, "", 0, fmt.Errorf("unsupported ops level %q", level)
	}
	safeMsg := SanitizeText(msg, MaxOpsMessageBytes)
	sanitizedFields := SanitizeFields(fields)
	trimmed, _ := trimFieldsToBudget(sanitizedFields, maxFieldsBudget)
	payload := OpsData{
		Level:  canonical,
		PID:    pid,
		Msg:    safeMsg,
		Fields: trimmed,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, "", 0, fmt.Errorf("encode ops data: %w", err)
	}
	if len(encoded) > MaxIngestDataBytes {
		payload.Fields = map[string]any{"truncated": true}
		payload.Msg = SanitizeText(msg, 1024)
		encoded, err = json.Marshal(payload)
		if err != nil {
			return nil, "", 0, fmt.Errorf("encode bounded ops data: %w", err)
		}
		if len(encoded) > MaxIngestDataBytes {
			return nil, "", 0, errors.New("ops log exceeds size limit")
		}
	}
	return encoded, canonical, severity, nil
}

// DecodeJSONObjectSequence decodes exactly one JSON object from data.
func DecodeJSONObjectSequence(data []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("multiple JSON values")
		}
		return nil, err
	}
	if object == nil {
		return nil, errors.New("JSON object is required")
	}
	return object, nil
}

func sanitizeJSONObject(raw []byte, maxBytes int) (json.RawMessage, map[string]any, error) {
	object, err := DecodeJSONObjectSequence(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("decode JSON object: %w", err)
	}
	sanitized, _ := sanitizeMap(object, 0)
	encoded, err := json.Marshal(sanitized)
	if err != nil {
		return nil, nil, fmt.Errorf("encode sanitized JSON object: %w", err)
	}
	if len(encoded) > maxBytes {
		return nil, nil, fmt.Errorf("sanitized JSON exceeds %d bytes", maxBytes)
	}
	return encoded, sanitized, nil
}
