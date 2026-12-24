package textutil

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	absoluteURLPattern = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s<>"'` + "`" + `]+`)
	queryParamPattern  = regexp.MustCompile(`([?&][A-Za-z0-9_.~%:-]+=)([^&#\s"'<>]+)`)
)

// RedactURLSecrets removes URL userinfo, query values, and fragment text from
// free-form diagnostics while retaining the scheme, host, and path. It also
// redacts query parameter values in relative URLs. Use this before storing or
// displaying errors that may contain operator-supplied feed URLs.
func RedactURLSecrets(value string) string {
	if value == "" {
		return value
	}
	redacted := absoluteURLPattern.ReplaceAllStringFunc(value, redactAbsoluteURL)
	return queryParamPattern.ReplaceAllString(redacted, "${1}[REDACTED]")
}

func redactAbsoluteURL(match string) string {
	trailing := ""
	for len(match) > 0 {
		last := match[len(match)-1]
		if !strings.ContainsRune(".,;:)]}", rune(last)) {
			break
		}
		trailing = string(last) + trailing
		match = match[:len(match)-1]
	}
	parsed, err := url.Parse(match)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		clean := match
		if at := strings.LastIndex(clean, "@"); at >= 0 {
			if scheme := strings.Index(clean, "://"); scheme >= 0 && at > scheme+3 {
				clean = clean[:scheme+3] + clean[at+1:]
			}
		}
		if query := strings.IndexByte(clean, '?'); query >= 0 {
			clean = clean[:query] + "?[REDACTED]"
		}
		if fragment := strings.IndexByte(clean, '#'); fragment >= 0 {
			clean = clean[:fragment]
		}
		return clean + trailing
	}

	hadQuery := parsed.RawQuery != "" || parsed.ForceQuery
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	clean := parsed.String()
	if hadQuery {
		clean += "?[REDACTED]"
	}
	return clean + trailing
}
