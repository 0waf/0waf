// Package jsonstrict decodes single JSON values while rejecting unknown fields
// and trailing values.
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ErrMultipleValues reports a complete second JSON value after the first.
var ErrMultipleValues = errors.New("multiple JSON values")

// TrailingError reports malformed JSON following the first value.
type TrailingError struct {
	Err error
}

func (e *TrailingError) Error() string { return e.Err.Error() }
func (e *TrailingError) Unwrap() error { return e.Err }

// IsTrailing reports whether err is a trailing-JSON parse error.
func IsTrailing(err error) bool {
	var trailing *TrailingError
	return errors.As(err, &trailing)
}

// NewDecoder returns a strict JSON decoder for r.
func NewDecoder(r io.Reader) *json.Decoder {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	return decoder
}

// Decode decodes exactly one JSON value into dst. A complete second value
// returns ErrMultipleValues; malformed trailing bytes return *TrailingError.
func Decode(data []byte, dst any) error {
	decoder := NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra any
	switch err := decoder.Decode(&extra); {
	case err == io.EOF:
		return nil
	case err == nil:
		return ErrMultipleValues
	default:
		return &TrailingError{Err: err}
	}
}

// DecodeLabeled wraps Decode with the conventional "<label>" error messages.
func DecodeLabeled(data []byte, dst any, label string) error {
	err := Decode(data, dst)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrMultipleValues) {
		return fmt.Errorf("%s contains multiple JSON values", label)
	}
	var trailing *TrailingError
	if errors.As(err, &trailing) {
		return fmt.Errorf("decode trailing %s JSON: %w", label, trailing.Err)
	}
	return fmt.Errorf("decode %s JSON: %w", label, err)
}
