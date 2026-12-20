package logd

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var sensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"cookie":              {},
	"proxy-authorization": {},
	"set-cookie":          {},
	"x-api-key":           {},
	"x-auth-token":        {},
	"x-access-token":      {},
	"x-session-token":     {},
	"x-csrf-token":        {},
	"x-xsrf-token":        {},
	"api-key":             {},
}

var sensitiveHeaderFragments = []string{
	"token",
	"secret",
	"session",
	"auth",
	"cookie",
	"api-key",
	"apikey",
	"credential",
	"password",
	"passwd",
	"jwt",
}

var sensitiveQueryKeyNames = []string{
	"access_token",
	"api_key",
	"apikey",
	"auth",
	"auth_token",
	"authorization",
	"client_secret",
	"code",
	"cookie",
	"csrf",
	"csrf_token",
	"id_token",
	"jwt",
	"key",
	"pass",
	"passwd",
	"password",
	"private_key",
	"proxy-authorization",
	"pwd",
	"refresh_token",
	"secret",
	"secret_key",
	"set-cookie",
	"session",
	"session_id",
	"session_token",
	"sessionid",
	"sid",
	"sig",
	"signature",
	"token",
	"x-api-key",
	"x-auth-token",
	"xsrf",
	"xsrf_token",
}

var sensitiveQueryKeys = func() map[string]struct{} {
	keys := make(map[string]struct{}, len(sensitiveQueryKeyNames))
	for _, key := range sensitiveQueryKeyNames {
		keys[key] = struct{}{}
	}
	return keys
}()

var quotedSensitiveHeader = regexp.MustCompile(
	`(?i)("?` + buildSensitiveHeaderPattern() + `"?\s*:\s*)("[^"]*"|[^,}\r\n]+)`,
)

func buildSensitiveHeaderPattern() string {
	patterns := make([]string, 0, len(sensitiveHeaders)+len(sensitiveHeaderFragments))
	for name := range sensitiveHeaders {
		patterns = append(patterns, regexp.QuoteMeta(name))
	}
	for _, fragment := range sensitiveHeaderFragments {
		patterns = append(patterns, `[A-Za-z0-9._-]*`+regexp.QuoteMeta(fragment)+`[A-Za-z0-9._-]*`)
	}
	sort.Slice(patterns, func(i, j int) bool {
		if len(patterns[i]) != len(patterns[j]) {
			return len(patterns[i]) > len(patterns[j])
		}
		return patterns[i] < patterns[j]
	})
	return "(?:" + strings.Join(patterns, "|") + ")"
}

var sensitiveKeyPattern = buildSensitiveKeyPattern()

func buildSensitiveKeyPattern() string {
	keys := append([]string(nil), sensitiveQueryKeyNames...)
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	for i := range keys {
		keys[i] = regexp.QuoteMeta(keys[i])
	}
	return "(?:" + strings.Join(keys, "|") + ")"
}

var (
	sensitiveKVDoubleQuoted = regexp.MustCompile(
		`(?i)((?:^|[^A-Za-z0-9_-])(?:"|')?` + sensitiveKeyPattern + `(?:"|')?\s*[:=]\s*)"((?:\\.|[^"\\])*)"`,
	)
	sensitiveKVSingleQuoted = regexp.MustCompile(
		`(?i)((?:^|[^A-Za-z0-9_-])(?:"|')?` + sensitiveKeyPattern + `(?:"|')?\s*[:=]\s*)'((?:\\.|[^'\\])*)'`,
	)
	sensitiveKVUnquoted = regexp.MustCompile(
		`(?i)((?:^|[^A-Za-z0-9_-])(?:"|')?` + sensitiveKeyPattern + `(?:"|')?\s*[:=]\s*)([^\s&,;<>"'\x5b\x5d{}]+)`,
	)
	pemPrivateKeyBlock = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`,
	)
	pemPrivateKeyOpen = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$`,
	)
	authSchemePattern = regexp.MustCompile(
		`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`,
	)
	jwtPattern = regexp.MustCompile(
		`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`,
	)
)

// RedactQuery redacts sensitive parameters in a raw query string (with or
// without a leading '?') while preserving ordinary parameters such as q and x.
func RedactQuery(query string) string {
	return redactQueryLike(query)
}

func redactQueryLike(value string) string {
	if value == "" {
		return ""
	}
	out := redactDelimitedPairs(value)
	out = RedactQuerySecrets(out)
	return RedactSensitiveText(out)
}

// RedactSensitiveText removes credential-like patterns from a bounded text
// value without changing ordinary attack evidence such as "union select".
func RedactSensitiveText(value string) string {
	if value == "" {
		return ""
	}
	out := redactHeaderLines(value)
	out = redactQuotedHeaders(out)
	out = pemPrivateKeyBlock.ReplaceAllString(out, "[REDACTED]")
	out = pemPrivateKeyOpen.ReplaceAllString(out, "[REDACTED]")
	out = authSchemePattern.ReplaceAllString(out, "${1} [REDACTED]")
	out = jwtPattern.ReplaceAllString(out, "[REDACTED]")
	out = sensitiveKVDoubleQuoted.ReplaceAllString(out, `${1}"[REDACTED]"`)
	out = sensitiveKVSingleQuoted.ReplaceAllString(out, `${1}'[REDACTED]'`)
	out = sensitiveKVUnquoted.ReplaceAllString(out, `${1}[REDACTED]`)
	return out
}

// RedactHeaderValue redacts credentials and query secrets in a safe request
// header value (for example a Referer URL).
func RedactHeaderValue(value string) string {
	return redactHeaderLike(value)
}

// RedactEvidenceText redacts query secrets and credential-like patterns in one
// hit matched_text excerpt.
func RedactEvidenceText(value string) string {
	return redactHeaderLike(value)
}

func redactHeaderLike(value string) string {
	if value == "" {
		return ""
	}
	return RedactSensitiveText(RedactQuerySecrets(value))
}

// RedactBodyExcerpt redacts form/query secret parameters and credential-like
// patterns in a bounded body excerpt.
func RedactBodyExcerpt(value string) string {
	return redactQueryLike(value)
}

// RedactQuerySecrets replaces values of well-known secret query parameters
// while preserving the parameter names and the rest of the URL or text.
func RedactQuerySecrets(value string) string {
	if !strings.Contains(value, "?") {
		return value
	}

	var out strings.Builder
	out.Grow(len(value))
	rest := value
	for {
		q := strings.IndexByte(rest, '?')
		if q < 0 {
			out.WriteString(rest)
			break
		}
		out.WriteString(rest[:q+1])
		rest = rest[q+1:]

		end := len(rest)
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case ' ', '\t', '\r', '\n', '"', '\'', '#', '>', '}':
				end = i
				i = len(rest)
			}
		}

		query, _ := redactQueryString(rest[:end])
		out.WriteString(query)
		rest = rest[end:]
	}
	return out.String()
}

func redactDelimitedPairs(value string) string {
	if value == "" || !strings.ContainsAny(value, "=;") {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	start := 0
	for i := 0; i <= len(value); i++ {
		if i < len(value) && value[i] != '&' && value[i] != ';' {
			continue
		}
		pair := value[start:i]
		if key, _, ok := strings.Cut(pair, "="); ok {
			decoded, err := url.QueryUnescape(key)
			if err != nil {
				decoded = key
			}
			if isSensitiveQueryKey(decoded) {
				pair = key + "=[REDACTED]"
			}
		}
		out.WriteString(pair)
		if i < len(value) {
			out.WriteByte(value[i])
		}
		start = i + 1
	}
	return out.String()
}

func redactHeaderLines(sample string) string {
	lines := strings.SplitAfter(sample, "\n")
	for i, line := range lines {
		body := strings.TrimRight(line, "\r\n")
		suffix := line[len(body):]
		left := strings.TrimLeft(body, " \t")
		indent := body[:len(body)-len(left)]

		colon := strings.IndexByte(left, ':')
		if colon <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(left[:colon]))
		if !isHTTPHeaderName(name) {
			continue
		}
		if !isSensitiveHeaderName(name) {
			continue
		}
		lines[i] = indent + left[:colon+1] + " [REDACTED]" + suffix
	}
	return strings.Join(lines, "")
}

func redactQuotedHeaders(sample string) string {
	matches := quotedSensitiveHeader.FindAllStringSubmatchIndex(sample, -1)
	if len(matches) == 0 {
		return sample
	}
	var builder strings.Builder
	last := 0
	for _, sub := range matches {
		builder.WriteString(sample[last:sub[0]])
		prefix := sample[sub[2]:sub[3]]
		value := sample[sub[4]:sub[5]]
		builder.WriteString(prefix)
		if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
			builder.WriteString(`"[REDACTED]"`)
		} else {
			builder.WriteString("[REDACTED]")
		}
		last = sub[1]
	}
	builder.WriteString(sample[last:])
	return builder.String()
}

func redactQueryString(query string) (string, bool) {
	if query == "" {
		return query, false
	}
	redacted := redactDelimitedPairs(query)
	return redacted, redacted != query
}

func isSensitiveQueryKey(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, "[]")
	_, ok := sensitiveQueryKeys[name]
	return ok
}

func isSensitiveHeaderName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if _, ok := sensitiveHeaders[name]; ok {
		return true
	}
	for _, fragment := range sensitiveHeaderFragments {
		if strings.Contains(name, fragment) {
			return true
		}
	}
	return false
}
