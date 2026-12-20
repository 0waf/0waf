package logd

import (
	"encoding/json"
	"fmt"

	"github.com/0waf/0waf/internal/textutil"
)

func (e *Event) applyDecodePolicy(opts DecodeOptions) error {
	e.applyRedaction()
	if !opts.StoreRequestSamples {
		if e.Request != nil {
			e.Request.BodyExcerpt = ""
		}
	} else if e.Request != nil && e.Request.BodyExcerpt != "" {
		limit := opts.MaxRequestSampleBytes
		if limit <= 0 || limit > MaxRequestSampleBytes {
			limit = MaxRequestSampleBytes
		}
		if limit > MaxRequestBodyExcerptBytes {
			limit = MaxRequestBodyExcerptBytes
		}
		if len(e.Request.BodyExcerpt) > limit {
			e.Request.BodyExcerpt = textutil.TruncateUTF8(e.Request.BodyExcerpt, limit)
			e.Request.BodyTruncated = true
		}
	}
	e.capRedactedEvidence()
	return e.boundEventCeiling()
}

// capRedactedEvidence restores the schema field bounds after redaction.  A
// replacement such as "[REDACTED]" can be longer than the secret it replaces,
// so bounded fields must be clipped again without ever dropping an event.
func (e *Event) capRedactedEvidence() {
	for i := range e.Hits {
		e.Hits[i].MatchedText = textutil.TruncateUTF8(
			e.Hits[i].MatchedText, MaxMatchedTextBytes,
		)
	}
	if e.Request == nil {
		return
	}
	req := e.Request
	capField := func(value *string, limit int) {
		if len(*value) > limit {
			*value = textutil.TruncateUTF8(*value, limit)
			req.Truncated = true
		}
	}
	for _, field := range requestTextFields {
		capField(field.get(req), field.limit)
	}
	if len(req.BodyExcerpt) > MaxRequestBodyExcerptBytes {
		req.BodyExcerpt = textutil.TruncateUTF8(req.BodyExcerpt, MaxRequestBodyExcerptBytes)
		req.BodyTruncated = true
		req.Truncated = true
	}
	if len(req.Headers) > MaxRequestHeaders {
		req.Headers = req.Headers[:MaxRequestHeaders]
		req.Truncated = true
	}
	kept := make([]RequestHeader, 0, len(req.Headers))
	headerBytes := 0
	for _, header := range req.Headers {
		if len(header.Name) > MaxRequestHeaderNameBytes {
			header.Name = textutil.TruncateUTF8(header.Name, MaxRequestHeaderNameBytes)
			req.Truncated = true
		}
		if len(header.Value) > MaxRequestHeaderValueBytes {
			header.Value = textutil.TruncateUTF8(header.Value, MaxRequestHeaderValueBytes)
			req.Truncated = true
		}
		remaining := MaxRequestHeadersBytes - headerBytes
		if remaining < 0 {
			remaining = 0
		}
		if len(header.Name)+len(header.Value) > remaining {
			req.Truncated = true
			if remaining <= len(header.Name) {
				continue
			}
			header.Value = textutil.TruncateUTF8(header.Value, remaining-len(header.Name))
		}
		kept = append(kept, header)
		headerBytes += len(header.Name) + len(header.Value)
	}
	if len(kept) == 0 {
		req.Headers = nil
	} else {
		req.Headers = kept
	}
}

// boundEventCeiling guarantees that a valid input event remains at or below
// MaxEventBytes after redaction expansion.  It drops optional evidence in a
// deterministic order and records every reduction with the schema's explicit
// truncation counters/flags.
func (e *Event) boundEventCeiling() error {
	for {
		encoded, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("encode bounded event: %w", err)
		}
		if len(encoded) <= MaxEventBytes {
			return nil
		}
		if !e.trimOptionalEvidence() {
			return fmt.Errorf(
				"event exceeds %d bytes after reducing optional evidence",
				MaxEventBytes,
			)
		}
	}
}

func (e *Event) trimOptionalEvidence() bool {
	if e.Request != nil && e.Request.BodyExcerpt != "" {
		e.Request.BodyExcerpt = ""
		e.Request.BodyTruncated = true
		e.Request.Truncated = true
		return true
	}
	if e.dropOneHit() {
		return true
	}
	req := e.Request
	if req == nil {
		return false
	}
	if len(req.Headers) > 0 {
		req.Headers = req.Headers[:len(req.Headers)-1]
		req.Truncated = true
		return true
	}
	if req.Query != "" {
		if len(req.Query) > 64 {
			req.Query = textutil.TruncateUTF8(req.Query, len(req.Query)/2)
		} else {
			req.Query = ""
		}
		req.Truncated = true
		return true
	}
	if req.Referer != "" {
		req.Referer = ""
		req.Truncated = true
		return true
	}
	if len(req.Path) > 512 {
		req.Path = textutil.TruncateUTF8(req.Path, len(req.Path)/2)
		req.Truncated = true
		return true
	}
	// Last deterministic reductions: clear remaining optional request fields
	// one at a time, preserving the envelope and required fields.
	fields := []struct {
		value  *string
		active bool
	}{
		{&req.Path, req.Path != ""},
		{&req.UserAgent, req.UserAgent != ""},
		{&req.Referer, req.Referer != ""},
		{&req.ContentType, req.ContentType != ""},
		{&req.Host, req.Host != ""},
		{&req.Scheme, req.Scheme != ""},
		{&req.HTTPVersion, req.HTTPVersion != ""},
		{&req.Method, req.Method != ""},
		{&req.ClientIP, req.ClientIP != ""},
		{&req.Country, req.Country != ""},
	}
	for _, field := range fields {
		if field.active {
			*field.value = ""
			req.Truncated = true
			return true
		}
	}
	if req.ContentLength != nil {
		req.ContentLength = nil
		req.Truncated = true
		return true
	}
	if e.DecisionReason != "" {
		e.DecisionReason = ""
		return true
	}
	return false
}

func (e *Event) dropOneHit() bool {
	if len(e.Hits) == 0 {
		return false
	}
	e.Hits = e.Hits[:len(e.Hits)-1]
	if e.HitsTruncated < 1_000_000 {
		e.HitsTruncated++
	}
	return true
}

// applyRedaction removes secrets from the safe request context and hit
// evidence. It is safe to call more than once.
func (e *Event) applyRedaction() {
	// Query strings can carry credentials even in legacy path fields.
	e.Path = textutil.TruncateUTF8(RedactQuerySecrets(e.Path), maxPathBytes)

	for i := range e.Hits {
		e.Hits[i].MatchedText = RedactEvidenceText(e.Hits[i].MatchedText)
	}
	if e.Request == nil {
		return
	}

	req := e.Request
	req.Path = RedactQuerySecrets(req.Path)
	req.Query = RedactQuery(req.Query)
	req.UserAgent = RedactHeaderValue(req.UserAgent)
	req.Referer = RedactHeaderValue(req.Referer)
	req.ContentType = RedactHeaderValue(req.ContentType)
	req.BodyExcerpt = RedactBodyExcerpt(req.BodyExcerpt)

	if len(req.Headers) != 0 {
		filtered := req.Headers[:0]
		for _, header := range req.Headers {
			if isSensitiveHeaderName(header.Name) {
				continue
			}
			header.Value = RedactHeaderValue(header.Value)
			filtered = append(filtered, header)
		}
		if len(filtered) == 0 {
			req.Headers = nil
		} else {
			req.Headers = filtered
		}
	}
}

// RedactEventForExport returns a copy of an event with all request and hit
// evidence redacted. It is used by API exports as defense in depth even if a
// stored database row carries unredacted evidence.
func RedactEventForExport(e Event) Event {
	if e.Request != nil {
		req := *e.Request
		if len(req.Headers) != 0 {
			req.Headers = append([]RequestHeader(nil), req.Headers...)
		}
		e.Request = &req
	}
	if len(e.Hits) != 0 {
		e.Hits = append([]Hit(nil), e.Hits...)
	}
	e.applyRedaction()
	return e
}
