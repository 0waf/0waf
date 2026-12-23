package traffic

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// RequestSeries is one waf_requests_total sample. Key is a canonical
// representation of all labels so counter deltas stay attached to the same
// series across scrapes.
type RequestSeries struct {
	Key    string
	Action string
	Value  int64
}

const (
	actionAllow   = "allow"
	actionBlock   = "block"
	actionObserve = "observe"
)

// ParseRequestMetrics parses only waf_requests_total samples from Prometheus
// text exposition. Other metrics and comments are ignored. Values exceeding
// int64 are rejected because stored traffic buckets are int64 counters.
func ParseRequestMetrics(data []byte) (map[string]RequestSeries, error) {
	series := make(map[string]RequestSeries)
	scanner := newLineScanner(data)
	for lineNo := 1; scanner.next(); lineNo++ {
		line := strings.TrimSpace(scanner.line())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, MetricRequests) {
			continue
		}
		rest := line[len(MetricRequests):]
		if rest == "" || (rest[0] != '{' && rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		labels := map[string]string{}
		if rest[0] == '{' {
			end, parsed, err := parseLabels(rest)
			if err != nil {
				return nil, fmt.Errorf("parse %s line %d labels: %w", MetricRequests, lineNo, err)
			}
			labels = parsed
			rest = rest[end:]
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return nil, fmt.Errorf("parse %s line %d: missing value", MetricRequests, lineNo)
		}
		value, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse %s line %d value: %w", MetricRequests, lineNo, err)
		}
		if value > uint64(^uint64(0)>>1) {
			return nil, fmt.Errorf("parse %s line %d: value exceeds int64", MetricRequests, lineNo)
		}
		key := canonicalLabelKey(labels)
		if _, exists := series[key]; exists {
			return nil, fmt.Errorf("parse %s line %d: duplicate series %s", MetricRequests, lineNo, key)
		}
		series[key] = RequestSeries{
			Key:    key,
			Action: labels["action"],
			Value:  int64(value),
		}
	}
	if err := scanner.err; err != nil {
		return nil, fmt.Errorf("read %s: %w", MetricRequests, err)
	}
	return series, nil
}

type lineScanner struct {
	lines []string
	index int
	err   error
}

func newLineScanner(data []byte) *lineScanner {
	if bytes.IndexByte(data, 0) >= 0 {
		return &lineScanner{err: errors.New("NUL byte in metrics body")}
	}
	return &lineScanner{lines: strings.Split(string(data), "\n"), index: -1}
}

func (s *lineScanner) next() bool {
	if s.err != nil {
		return false
	}
	s.index++
	return s.index < len(s.lines)
}

func (s *lineScanner) line() string {
	if s.index < 0 || s.index >= len(s.lines) {
		return ""
	}
	return s.lines[s.index]
}

func parseLabels(input string) (int, map[string]string, error) {
	if len(input) == 0 || input[0] != '{' {
		return 0, nil, errors.New("label set must start with '{'")
	}
	labels := make(map[string]string)
	i := 1
	for {
		for i < len(input) && (input[i] == ' ' || input[i] == '\t') {
			i++
		}
		if i >= len(input) {
			return 0, nil, errors.New("unterminated label set")
		}
		if input[i] == '}' {
			return i + 1, labels, nil
		}
		keyStart := i
		for i < len(input) && isLabelNameChar(input[i]) {
			i++
		}
		if i == keyStart {
			return 0, nil, errors.New("missing label name")
		}
		key := input[keyStart:i]
		for i < len(input) && (input[i] == ' ' || input[i] == '\t') {
			i++
		}
		if i >= len(input) || input[i] != '=' {
			return 0, nil, fmt.Errorf("label %q missing '='", key)
		}
		i++
		for i < len(input) && (input[i] == ' ' || input[i] == '\t') {
			i++
		}
		if i >= len(input) || input[i] != '"' {
			return 0, nil, fmt.Errorf("label %q missing quoted value", key)
		}
		i++
		var value strings.Builder
		closed := false
		for i < len(input) {
			ch := input[i]
			if ch == '"' {
				i++
				closed = true
				break
			}
			if ch == '\\' {
				i++
				if i >= len(input) {
					return 0, nil, fmt.Errorf("label %q has trailing escape", key)
				}
				switch input[i] {
				case 'n':
					value.WriteByte('\n')
				case '\\':
					value.WriteByte('\\')
				case '"':
					value.WriteByte('"')
				default:
					value.WriteByte(input[i])
				}
				i++
				continue
			}
			value.WriteByte(ch)
			i++
		}
		if !closed {
			return 0, nil, fmt.Errorf("label %q has unterminated value", key)
		}
		if _, exists := labels[key]; exists {
			return 0, nil, fmt.Errorf("duplicate label %q", key)
		}
		labels[key] = value.String()
		for i < len(input) && (input[i] == ' ' || input[i] == '\t') {
			i++
		}
		if i >= len(input) {
			return 0, nil, errors.New("unterminated label set")
		}
		switch input[i] {
		case ',':
			i++
		case '}':
			return i + 1, labels, nil
		default:
			return 0, nil, fmt.Errorf("unexpected character %q after label", input[i])
		}
	}
}

func isLabelNameChar(ch byte) bool {
	return ch == '_' || ch == ':' ||
		(ch >= 'a' && ch <= 'z') ||
		(ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9')
}

func canonicalLabelKey(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	for i, key := range keys {
		if i > 0 {
			builder.WriteByte('\x1f')
		}
		builder.WriteString(key)
		builder.WriteByte('=')
		builder.WriteString(labels[key])
	}
	return builder.String()
}
