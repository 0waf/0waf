package main

import (
	"bytes"
	"encoding/json"
	"io"
)

// writeJSONSummary encodes one single-line JSON value with HTML escaping
// disabled, then writes it in one shot. Callers wrap the returned errors with
// their own command prefix.
func writeJSONSummary(w io.Writer, value any) (int, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return 0, err
	}
	return w.Write(buf.Bytes())
}
