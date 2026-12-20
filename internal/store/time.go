package store

import (
	"fmt"
	"strings"
	"time"
)

// storedTimeLayout is the single fixed-width UTC RFC 3339 layout used for
// persisted timestamps. Its fixed width makes SQLite string ordering match
// chronological ordering.
const storedTimeLayout = "2006-01-02T15:04:05.000000000Z07:00"

func formatStoredTime(t time.Time) string {
	return t.UTC().Format(storedTimeLayout)
}

func parseStoredTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse stored timestamp %q: %w", value, err)
	}
	return parsed.UTC(), nil
}

func nowStoredTime() string {
	return formatStoredTime(time.Now())
}

func normalizeStoredTime(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nowStoredTime(), nil
	}
	parsed, err := parseStoredTime(value)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return formatStoredTime(parsed), nil
}
