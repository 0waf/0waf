package logd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
)

const archiveSuffix = ".jsonl.zst"

// jsonlArchive writes one zstd frame per event into a per-site, per-UTC-date
// JSONL file. Concatenated frames keep appends restart-safe: a new logd
// process can append without rewriting existing data.
type jsonlArchive struct {
	root string
	mu   sync.Mutex
}

func openJSONLArchive(root string) (*jsonlArchive, error) {
	if root == "" {
		return nil, errors.New("archive directory is required")
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("create archive directory: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("inspect archive directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("archive path %s is not a directory", root)
	}
	return &jsonlArchive{root: root}, nil
}

// ArchivePath returns the per-site/date JSONL.zst target. Dates are UTC so
// restart and replay choose the same file regardless of the event offset.
func ArchivePath(root string, event Event) (string, error) {
	if root == "" {
		return "", errors.New("archive root is required")
	}
	if event.SiteID == "" {
		return "", errors.New("event site_id is required for archive naming")
	}
	ts := event.OccurredAt()
	if ts.IsZero() {
		return "", errors.New("event ts is required for archive naming")
	}
	return filepath.Join(
		root,
		safeArchiveComponent(event.SiteID),
		ts.UTC().Format("20060102")+archiveSuffix,
	), nil
}

// append writes one independent zstd frame. If the write fails (for example
// because the disk is full), the file is truncated back to its previous size
// so an incomplete frame cannot poison later reads.
func (a *jsonlArchive) append(event Event) (string, error) {
	path, err := ArchivePath(a.root, event)
	if err != nil {
		return "", err
	}
	line, err := json.Marshal(event)
	if err != nil {
		return "", fmt.Errorf("marshal archived event: %w", err)
	}
	line = append(line, '\n')
	frame, err := encodeZstdFrame(line)
	if err != nil {
		return "", err
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", fmt.Errorf("create archive site directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return "", fmt.Errorf("open archive file: %w", err)
	}
	info, statErr := file.Stat()
	offset := int64(0)
	if statErr == nil {
		offset = info.Size()
	}
	if _, err := file.Write(frame); err != nil {
		if statErr == nil {
			_ = file.Truncate(offset)
		}
		_ = file.Close()
		return "", fmt.Errorf("append archive frame: %w", err)
	}
	if err := file.Close(); err != nil {
		if statErr == nil {
			// Reopen only to roll back a partial frame; failure here is
			// reported and the next read can still stop at the bad frame.
			if rollback, openErr := os.OpenFile(path, os.O_WRONLY, 0); openErr == nil {
				_ = rollback.Truncate(offset)
				_ = rollback.Close()
			}
		}
		return "", fmt.Errorf("close archive file: %w", err)
	}
	return path, nil
}

// pruneBefore removes archive files whose UTC date is before the cutoff date.
// It only looks two levels deep and never follows symlinks.
func (a *jsonlArchive) pruneBefore(cutoff time.Time) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	cutoffDay := time.Date(
		cutoff.UTC().Year(), cutoff.UTC().Month(), cutoff.UTC().Day(),
		0, 0, 0, 0, time.UTC,
	)

	a.mu.Lock()
	defer a.mu.Unlock()

	sites, err := os.ReadDir(a.root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read archive root: %w", err)
	}

	removed := 0
	for _, site := range sites {
		if !site.IsDir() {
			continue
		}
		siteDir := filepath.Join(a.root, site.Name())
		files, err := os.ReadDir(siteDir)
		if err != nil {
			return removed, fmt.Errorf("read archive site directory: %w", err)
		}
		for _, file := range files {
			if file.IsDir() {
				continue
			}
			day, ok := archiveFileDate(file.Name())
			if !ok || !day.Before(cutoffDay) {
				continue
			}
			if err := os.Remove(filepath.Join(siteDir, file.Name())); err != nil &&
				!errors.Is(err, os.ErrNotExist) {
				return removed, fmt.Errorf("remove expired archive file: %w", err)
			}
			removed++
		}
		// Only remove the directory when it became empty.
		if entries, err := os.ReadDir(siteDir); err == nil && len(entries) == 0 {
			_ = os.Remove(siteDir)
		}
	}
	return removed, nil
}

func archiveFileDate(name string) (time.Time, bool) {
	name = strings.TrimSuffix(name, ".partial")
	if !strings.HasSuffix(name, archiveSuffix) {
		return time.Time{}, false
	}
	day := strings.TrimSuffix(name, archiveSuffix)
	if len(day) != 8 {
		return time.Time{}, false
	}
	ts, err := time.ParseInLocation("20060102", day, time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return ts, true
}

func encodeZstdFrame(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	encoder, err := zstd.NewWriter(
		&buf,
		zstd.WithEncoderConcurrency(1),
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithWindowSize(64<<10),
	)
	if err != nil {
		return nil, fmt.Errorf("create zstd encoder: %w", err)
	}
	if _, err := encoder.Write(data); err != nil {
		encoder.Close()
		return nil, fmt.Errorf("compress archive frame: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return nil, fmt.Errorf("finish archive frame: %w", err)
	}
	return buf.Bytes(), nil
}

func safeArchiveComponent(value string) string {
	if value == "" {
		return "_unknown"
	}
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	component := b.String()
	if component == "" {
		return "_unknown"
	}
	if component == "." || component == ".." {
		return "_" + component
	}
	return component
}
