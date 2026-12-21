package logd

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/0waf/0waf/internal/syslogfwd"
)

const (
	nginxTailMaxLineBytes = 8 << 10
	nginxTailPollInterval = 200 * time.Millisecond
	nginxTailMissingWait  = 500 * time.Millisecond
)

var nginxLogLevelPattern = regexp.MustCompile(
	`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[(debug|info|notice|warn|error|crit|alert|emerg)\]`,
)

type nginxTailer struct {
	logger  *slog.Logger
	manager *syslogfwd.Manager
	now     func() time.Time

	mu     sync.Mutex
	path   string
	wakeCh chan struct{}

	opened     chan struct{}
	openedOnce sync.Once
}

func newNginxTailer(
	logger *slog.Logger,
	manager *syslogfwd.Manager,
	path string,
	now func() time.Time,
) *nginxTailer {
	if now == nil {
		now = time.Now
	}
	return &nginxTailer{
		logger:  logger,
		manager: manager,
		now:     now,
		path:    path,
		wakeCh:  make(chan struct{}, 1),
		opened:  make(chan struct{}),
	}
}

func (t *nginxTailer) SetPath(path string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.path != path {
		t.path = path
		select {
		case t.wakeCh <- struct{}{}:
		default:
		}
	}
	t.mu.Unlock()
}

func (t *nginxTailer) currentPath() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.path
}

func (t *nginxTailer) wait(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.wakeCh:
		return true
	case <-timer.C:
		return true
	}
}

func (t *nginxTailer) run(ctx context.Context) {
	if t == nil || t.manager == nil {
		return
	}
	var (
		activePath     string
		file           *os.File
		fileInfo       os.FileInfo
		reader         *bufio.Reader
		openAtEndOnNew = true
	)
	closeFile := func() {
		if file != nil {
			_ = file.Close()
		}
		file = nil
		fileInfo = nil
		reader = nil
	}
	defer closeFile()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		path := t.currentPath()
		if path == "" {
			closeFile()
			activePath = ""
			if !t.wait(ctx, nginxTailMissingWait) {
				return
			}
			continue
		}

		if file == nil || activePath != path {
			closeFile()
			activePath = path
			openAtEnd := openAtEndOnNew
			openAtEndOnNew = true
			opened, info, bufferedReader, err := t.openFile(path, openAtEnd)
			if err != nil {
				// Missing files are normal before NGINX starts.
				if !t.wait(ctx, nginxTailMissingWait) {
					return
				}
				continue
			}
			file, fileInfo, reader = opened, info, bufferedReader
			t.openedOnce.Do(func() { close(t.opened) })
		}

		line, truncated, err := readBoundedNginxLine(reader, nginxTailMaxLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				stat, statErr := os.Stat(path)
				if statErr != nil {
					closeFile()
					continue
				}
				position, _ := file.Seek(0, io.SeekCurrent)
				if !os.SameFile(stat, fileInfo) || stat.Size() < position {
					// Rotation or truncation: read the new file from the start.
					openAtEndOnNew = false
					closeFile()
					continue
				}
				if !t.wait(ctx, nginxTailPollInterval) {
					return
				}
				continue
			}
			if !t.wait(ctx, nginxTailPollInterval) {
				return
			}
			closeFile()
			continue
		}
		if line == "" {
			continue
		}
		t.enqueueLine(line, truncated)
	}
}

func (t *nginxTailer) openFile(
	path string,
	atEnd bool,
) (*os.File, os.FileInfo, *bufio.Reader, error) {
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, nil, err
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 || !linkInfo.Mode().IsRegular() {
		return nil, nil, nil, errors.New("NGINX error log must be a regular non-symlink file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, nil, err
	}
	if atEnd {
		if _, err := file.Seek(0, io.SeekEnd); err != nil {
			_ = file.Close()
			return nil, nil, nil, err
		}
	}
	reader := bufio.NewReaderSize(file, nginxTailMaxLineBytes+1)
	return file, info, reader, nil
}

func (t *nginxTailer) enqueueLine(line string, truncated bool) {
	level, original := nginxLogLevel(line)
	var fields map[string]any
	if original != "" || truncated {
		fields = make(map[string]any)
		if original != "" {
			fields["nginx_level"] = original
		}
		if truncated {
			fields["truncated"] = true
		}
	}
	t.manager.EnqueueOps(syslogfwd.OpsRecord{
		Timestamp: t.now(),
		Source:    syslogfwd.SourceNginx,
		Level:     level,
		Message:   line,
		Fields:    fields,
	})
}

func nginxLogLevel(line string) (string, string) {
	match := nginxLogLevelPattern.FindStringSubmatch(line)
	if len(match) != 2 {
		return syslogfwd.OpsLevelInfo, ""
	}
	original := match[1]
	switch original {
	case "debug":
		return syslogfwd.OpsLevelDebug, original
	case "info", "notice":
		return syslogfwd.OpsLevelInfo, original
	case "warn":
		return syslogfwd.OpsLevelWarn, original
	default:
		return syslogfwd.OpsLevelError, original
	}
}

func readBoundedNginxLine(
	reader *bufio.Reader,
	maxBytes int,
) (string, bool, error) {
	var buf []byte
	truncated := false
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(fragment) > 0 && !truncated {
			remaining := maxBytes - len(buf)
			if remaining > 0 {
				take := len(fragment)
				if take > remaining {
					take = remaining
					truncated = true
				}
				buf = append(buf, fragment[:take]...)
			} else {
				truncated = true
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			truncated = true
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buf) == 0 && !truncated {
					return "", false, io.EOF
				}
				return trimNginxLine(buf), truncated, nil
			}
			return "", false, err
		}
		return trimNginxLine(buf), truncated, nil
	}
}

func trimNginxLine(line []byte) string {
	out := strings.TrimSuffix(string(line), "\n")
	return strings.TrimSuffix(out, "\r")
}
