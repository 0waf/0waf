package domain

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// MaxCustomConfigBytes bounds the optional user-managed NGINX snippet
	// appended inside a site's generated server block.
	MaxCustomConfigBytes = 16 << 10
)

// NormalizeCustomConfig validates and canonicalizes an optional user-managed
// NGINX configuration snippet that is appended inside a site's generated
// server block. Line endings are normalized to LF, outer blank space is
// trimmed, control characters are rejected, and braces/quotes must balance so
// the snippet cannot escape the enclosing server block.
func NormalizeCustomConfig(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if !utf8.ValidString(value) {
		return "", errors.New("must be valid UTF-8")
	}
	normalized := strings.ReplaceAll(value, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	if len(normalized) > MaxCustomConfigBytes {
		return "", fmt.Errorf(
			"length %d exceeds %d bytes",
			len(normalized),
			MaxCustomConfigBytes,
		)
	}
	for index := 0; index < len(normalized); index++ {
		b := normalized[index]
		if b == '\n' || b == '\t' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return "", fmt.Errorf(
				"contains control byte 0x%02x at offset %d",
				b,
				index,
			)
		}
	}
	normalized = strings.TrimSpace(normalized)
	if err := validateCustomConfigBalance(normalized); err != nil {
		return "", err
	}
	return normalized, nil
}

func validateCustomConfigBalance(value string) error {
	const (
		stateNormal = iota
		stateSingleQuote
		stateDoubleQuote
		stateComment
	)
	state := stateNormal
	depth := 0
	atTokenStart := true
	escaped := false
	afterDollar := false
	for index := 0; index < len(value); index++ {
		ch := value[index]
		if state == stateComment {
			if ch == '\n' {
				state = stateNormal
				atTokenStart = true
				afterDollar = false
			}
			continue
		}
		if escaped {
			escaped = false
			atTokenStart = false
			afterDollar = false
			continue
		}
		if state == stateSingleQuote || state == stateDoubleQuote {
			if ch == '\\' && index+1 < len(value) {
				escaped = true
				continue
			}
			if (state == stateSingleQuote && ch == '\'') ||
				(state == stateDoubleQuote && ch == '"') {
				state = stateNormal
				atTokenStart = false
			}
			continue
		}
		if ch == '\n' || ch == ' ' || ch == '\t' || ch == '\r' {
			atTokenStart = true
			afterDollar = false
			continue
		}
		if afterDollar {
			afterDollar = false
			if ch == '{' {
				atTokenStart = false
				continue
			}
		}
		if atTokenStart {
			switch ch {
			case '#':
				state = stateComment
			case '{':
				depth++
				atTokenStart = true
			case '}':
				depth--
				if depth < 0 {
					return errors.New("unbalanced closing brace")
				}
				atTokenStart = true
			case ';':
				atTokenStart = true
			case '\'':
				state = stateSingleQuote
				atTokenStart = false
			case '"':
				state = stateDoubleQuote
				atTokenStart = false
			case '\\':
				escaped = true
				atTokenStart = false
			case '$':
				afterDollar = true
				atTokenStart = false
			default:
				atTokenStart = false
			}
			continue
		}
		switch ch {
		case '\\':
			escaped = true
		case '$':
			afterDollar = true
		case '{':
			depth++
			atTokenStart = true
		case ';':
			atTokenStart = true
		case '}':
			// A closing brace inside an unquoted token is a literal byte.
		}
	}
	if escaped {
		return errors.New("unterminated escape")
	}
	if state == stateSingleQuote || state == stateDoubleQuote {
		return errors.New("unterminated quote")
	}
	if depth != 0 {
		return errors.New("unbalanced braces")
	}
	return nil
}
