// Package cursor encodes and decodes opaque base64url JSON pagination cursors.
package cursor

import (
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/0waf/0waf/pkg/jsonstrict"
)

// ErrMalformed reports an invalid or oversized cursor.
var ErrMalformed = errors.New("cursor is malformed")

// Encode encodes value as a compact base64url JSON cursor.
func Encode(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

// Decode decodes one bounded base64url JSON cursor into dst.
func Decode(raw string, maxBytes int, dst any) error {
	if raw == "" || len(raw) > maxBytes {
		return ErrMalformed
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return ErrMalformed
	}
	if err := jsonstrict.Decode(data, dst); err != nil {
		return ErrMalformed
	}
	return nil
}
