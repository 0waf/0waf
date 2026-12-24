package syslogfwd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/0waf/0waf/internal/config"
)

type headerConfig struct {
	Facility int
	Hostname string
	ProcID   string
}

type wireEnvelope struct {
	FormatVersion int             `json:"format_version"`
	Kind          string          `json:"kind"`
	Timestamp     string          `json:"ts"`
	Source        string          `json:"source"`
	Data          json.RawMessage `json:"data"`
}

func resolveHeader(cfg config.SyslogConfig) (headerConfig, error) {
	facility, ok := config.SyslogFacilityNumber(cfg.Facility)
	if !ok {
		return headerConfig{}, errors.New("invalid syslog facility")
	}
	hostname := cfg.Hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	if !validHeaderText(hostname, 255) {
		hostname = "-"
	}
	return headerConfig{
		Facility: facility,
		Hostname: hostname,
		ProcID:   strconv.Itoa(os.Getpid()),
	}, nil
}

func validHeaderText(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func msgIDForKind(kind string) (string, bool) {
	switch kind {
	case KindWAFEvent:
		return MsgIDWAFEvent, true
	case KindAuditEvent:
		return MsgIDAuditEvent, true
	case KindOpsLog:
		return MsgIDOpsLog, true
	case KindSyslogTest:
		return MsgIDSyslogTest, true
	default:
		return "", false
	}
}

func buildRFC5424(
	msg Message,
	header headerConfig,
	maxMessageBytes int,
) ([]byte, error) {
	msgID, ok := msgIDForKind(msg.Kind)
	if !ok {
		return nil, fmt.Errorf("unsupported syslog message kind %q", msg.Kind)
	}
	if msg.Severity < SeverityEmerg || msg.Severity > SeverityDebug {
		return nil, fmt.Errorf("severity %d is out of range", msg.Severity)
	}
	if !validHeaderText(msg.Source, 64) {
		return nil, errors.New("invalid syslog message source")
	}
	ts := msg.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	ts = ts.UTC()
	if ts.Year() < 0 || ts.Year() > 9999 {
		return nil, errors.New("syslog timestamp year is out of range")
	}
	if len(msg.Data) == 0 || !json.Valid(msg.Data) {
		return nil, errors.New("syslog message data must be valid JSON")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, msg.Data); err != nil {
		return nil, fmt.Errorf("compact syslog data: %w", err)
	}
	envelope := wireEnvelope{
		FormatVersion: EnvelopeFormatVersion,
		Kind:          msg.Kind,
		Timestamp:     ts.Format(time.RFC3339Nano),
		Source:        msg.Source,
		Data:          json.RawMessage(compact.Bytes()),
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("encode syslog envelope: %w", err)
	}
	if !validHeaderText(header.Hostname, 255) ||
		!validHeaderText(header.ProcID, 128) ||
		!validHeaderText(msgID, 32) ||
		!validHeaderText(AppName, 48) {
		return nil, errors.New("invalid syslog RFC 5424 header field")
	}
	pri := header.Facility*8 + msg.Severity
	// RFC 5424 permits at most six fractional second digits.
	headerTime := ts.Format("2006-01-02T15:04:05.000000Z")
	prefix := fmt.Sprintf(
		"<%d>1 %s %s %s %s %s - ",
		pri,
		headerTime,
		header.Hostname,
		AppName,
		header.ProcID,
		msgID,
	)
	total := len(prefix) + len(payload)
	if total > maxMessageBytes {
		return nil, fmt.Errorf(
			"%w: %d > %d bytes",
			ErrMessageTooLarge,
			total,
			maxMessageBytes,
		)
	}
	out := make([]byte, 0, total)
	out = append(out, prefix...)
	out = append(out, payload...)
	return out, nil
}
