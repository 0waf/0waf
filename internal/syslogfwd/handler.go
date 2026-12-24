package syslogfwd

import (
	"context"
	"log/slog"
	"os"
)

// TeeHandler forwards slog records to an underlying handler (stderr JSON) and
// an asynchronous operational log sink.
type TeeHandler struct {
	next   slog.Handler
	source string
	sink   func(OpsRecord)
	attrs  []slog.Attr
	groups []string
}

// NewTeeHandler creates an slog handler that preserves next and tees each
// record to sink. The sink must be non-blocking.
func NewTeeHandler(
	next slog.Handler,
	source string,
	sink func(OpsRecord),
) *TeeHandler {
	return &TeeHandler{
		next:   next,
		source: source,
		sink:   sink,
	}
}

func (h *TeeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if h.next != nil {
		return h.next.Enabled(ctx, level)
	}
	return true
}

func (h *TeeHandler) Handle(ctx context.Context, record slog.Record) error {
	var nextErr error
	if h.next != nil {
		nextErr = h.next.Handle(ctx, record)
	}
	if h.sink != nil {
		fields := make(map[string]any)
		for _, attr := range h.attrs {
			addSlogAttr(fields, joinGroup(h.groups), attr)
		}
		record.Attrs(func(attr slog.Attr) bool {
			addSlogAttr(fields, joinGroup(h.groups), attr)
			return true
		})
		if len(fields) == 0 {
			fields = nil
		}
		src := h.source
		if src == "" {
			src = SourceLogd
		}
		h.sink(OpsRecord{
			Timestamp: record.Time,
			Source:    src,
			Level:     slogLevelName(record.Level),
			PID:       os.Getpid(),
			Message:   record.Message,
			Fields:    fields,
		})
	}
	return nextErr
}

func (h *TeeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	if h.next != nil {
		clone.next = h.next.WithAttrs(attrs)
	}
	return &clone
}

func (h *TeeHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	clone := *h
	clone.groups = append(append([]string(nil), h.groups...), name)
	if h.next != nil {
		clone.next = h.next.WithGroup(name)
	}
	return &clone
}

func slogLevelName(level slog.Level) string {
	switch {
	case level < slog.LevelInfo:
		return OpsLevelDebug
	case level < slog.LevelWarn:
		return OpsLevelInfo
	case level < slog.LevelError:
		return OpsLevelWarn
	default:
		return OpsLevelError
	}
}

func joinGroup(groups []string) string {
	if len(groups) == 0 {
		return ""
	}
	out := groups[0]
	for _, group := range groups[1:] {
		out += "." + group
	}
	return out
}

func addSlogAttr(fields map[string]any, prefix string, attr slog.Attr) {
	attr.Value = attr.Value.Resolve()
	key := attr.Key
	if prefix != "" && key != "" {
		key = prefix + "." + key
	} else if prefix != "" {
		key = prefix
	}
	if attr.Value.Kind() == slog.KindGroup {
		for _, child := range attr.Value.Group() {
			addSlogAttr(fields, key, child)
		}
		return
	}
	if key == "" {
		key = "value"
	}
	fields[key] = slogValueAny(attr.Value)
}

func slogValueAny(value slog.Value) any {
	switch value.Kind() {
	case slog.KindString:
		return value.String()
	case slog.KindInt64:
		return value.Int64()
	case slog.KindUint64:
		return value.Uint64()
	case slog.KindFloat64:
		return value.Float64()
	case slog.KindBool:
		return value.Bool()
	case slog.KindDuration:
		return value.Duration().String()
	case slog.KindTime:
		return value.Time()
	case slog.KindAny:
		return value.Any()
	default:
		return value.String()
	}
}
