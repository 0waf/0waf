// Package textutil provides small shared string helpers.
package textutil

import "unicode/utf8"

// TruncateUTF8 truncates value to at most maxBytes bytes, trimming any
// trailing partial UTF-8 sequence. Non-positive limits yield an empty string.
func TruncateUTF8(value string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(value) <= maxBytes {
		return value
	}
	trimmed := value[:maxBytes]
	for len(trimmed) > 0 && !utf8.ValidString(trimmed) {
		trimmed = trimmed[:len(trimmed)-1]
	}
	return trimmed
}
