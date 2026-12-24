package logd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultArchivePageLimit is the default number of archive files per page.
	DefaultArchivePageLimit = 20
	// MaxArchivePageLimit bounds one archive listing page.
	MaxArchivePageLimit = 100
	maxArchiveSiteBytes = 128
)

var (
	// ErrInvalidArchiveQuery reports an invalid archive listing query.
	ErrInvalidArchiveQuery = errors.New("invalid archive query")
	// ErrInvalidArchivePath reports an invalid archive site/file path.
	ErrInvalidArchivePath = errors.New("invalid archive path")
	// ErrArchiveNotFound reports a missing archive file.
	ErrArchiveNotFound = errors.New("archive file not found")
)

// ArchiveQuery describes one bounded, newest-first archive listing request.
type ArchiveQuery struct {
	SiteID string
	Page   int
	Limit  int
}

// ArchiveFile is one persisted per-site/per-UTC-day JSONL.zst archive.
type ArchiveFile struct {
	SiteID     string `json:"site_id"`
	Date       string `json:"date"`
	Filename   string `json:"filename"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at"`
}

// ArchivePage is one page of archive files.
type ArchivePage struct {
	Files   []ArchiveFile `json:"files"`
	Page    int           `json:"page"`
	Limit   int           `json:"limit"`
	Total   int           `json:"total"`
	HasMore bool          `json:"has_more"`
}

// NormalizeArchiveQuery applies paging defaults and validates the site filter.
func NormalizeArchiveQuery(query ArchiveQuery) (ArchiveQuery, error) {
	if query.SiteID != "" {
		if err := validateArchiveSiteID(query.SiteID); err != nil {
			return ArchiveQuery{}, fmt.Errorf("%w: %v", ErrInvalidArchiveQuery, err)
		}
	}
	if query.Page == 0 {
		query.Page = 1
	}
	if query.Page < 1 {
		return ArchiveQuery{}, fmt.Errorf(
			"%w: page must be at least 1", ErrInvalidArchiveQuery,
		)
	}
	if query.Limit == 0 {
		query.Limit = DefaultArchivePageLimit
	}
	if query.Limit < 1 || query.Limit > MaxArchivePageLimit {
		return ArchiveQuery{}, fmt.Errorf(
			"%w: limit must be between 1 and %d",
			ErrInvalidArchiveQuery,
			MaxArchivePageLimit,
		)
	}
	return query, nil
}

// ListArchives enumerates persisted JSONL.zst archive files under root. It
// never follows symlinks and tolerates a missing archive directory as empty.
func ListArchives(root string, query ArchiveQuery) (ArchivePage, error) {
	if root == "" {
		return ArchivePage{}, errors.New("archive root is required")
	}
	normalized, err := NormalizeArchiveQuery(query)
	if err != nil {
		return ArchivePage{}, err
	}
	page := ArchivePage{
		Files: make([]ArchiveFile, 0),
		Page:  normalized.Page,
		Limit: normalized.Limit,
	}
	info, err := os.Stat(root)
	if errors.Is(err, os.ErrNotExist) {
		return page, nil
	}
	if err != nil {
		return ArchivePage{}, fmt.Errorf("inspect archive root: %w", err)
	}
	if !info.IsDir() {
		return ArchivePage{}, fmt.Errorf("archive path is not a directory")
	}

	files := make([]ArchiveFile, 0)
	if normalized.SiteID != "" {
		siteFiles, err := listArchiveSite(root, normalized.SiteID)
		if err != nil {
			return ArchivePage{}, err
		}
		files = append(files, siteFiles...)
	} else {
		entries, err := os.ReadDir(root)
		if err != nil {
			return ArchivePage{}, fmt.Errorf("read archive root: %w", err)
		}
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			if err := validateArchiveSiteID(entry.Name()); err != nil {
				continue
			}
			siteFiles, err := listArchiveSite(root, entry.Name())
			if err != nil {
				if errors.Is(err, os.ErrNotExist) ||
					errors.Is(err, ErrInvalidArchivePath) {
					continue
				}
				return ArchivePage{}, err
			}
			files = append(files, siteFiles...)
		}
	}

	sort.Slice(files, func(i, j int) bool {
		if files[i].Date != files[j].Date {
			return files[i].Date > files[j].Date
		}
		if files[i].SiteID != files[j].SiteID {
			return files[i].SiteID < files[j].SiteID
		}
		return files[i].Filename < files[j].Filename
	})

	page.Total = len(files)
	start := len(files)
	if normalized.Page == 1 {
		start = 0
	} else if normalized.Page-1 <= len(files)/normalized.Limit+1 {
		candidate := (normalized.Page - 1) * normalized.Limit
		if candidate < len(files) {
			start = candidate
		}
	}
	end := start + normalized.Limit
	if end > len(files) {
		end = len(files)
	}
	if start < end {
		page.Files = append(page.Files, files[start:end]...)
	}
	page.HasMore = end < len(files)
	return page, nil
}

func listArchiveSite(root, siteID string) ([]ArchiveFile, error) {
	siteDir := filepath.Join(root, siteID)
	info, err := os.Lstat(siteDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect archive site directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	entries, err := os.ReadDir(siteDir)
	if err != nil {
		return nil, fmt.Errorf("read archive site directory: %w", err)
	}
	files := make([]ArchiveFile, 0)
	for _, entry := range entries {
		day, ok := strictArchiveFileDate(entry.Name())
		if !ok {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect archive file: %w", err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		files = append(files, ArchiveFile{
			SiteID:     siteID,
			Date:       day.Format("2006-01-02"),
			Filename:   entry.Name(),
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339Nano),
		})
	}
	return files, nil
}

// OpenArchiveFile opens one validated archive file without following symlinks.
// The caller owns closing the returned file.
func OpenArchiveFile(
	root, siteID, filename string,
) (*os.File, ArchiveFile, error) {
	if root == "" {
		return nil, ArchiveFile{}, errors.New("archive root is required")
	}
	if err := validateArchiveSiteID(siteID); err != nil {
		return nil, ArchiveFile{}, err
	}
	day, ok := strictArchiveFileDate(filename)
	if !ok {
		return nil, ArchiveFile{}, fmt.Errorf(
			"%w: invalid archive filename", ErrInvalidArchivePath,
		)
	}
	siteDir := filepath.Join(root, siteID)
	dirInfo, err := os.Lstat(siteDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ArchiveFile{}, ErrArchiveNotFound
	}
	if err != nil {
		return nil, ArchiveFile{}, fmt.Errorf("inspect archive site directory: %w", err)
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, ArchiveFile{}, fmt.Errorf(
			"%w: archive site is not a directory", ErrInvalidArchivePath,
		)
	}

	path := filepath.Join(siteDir, filename)
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ArchiveFile{}, ErrArchiveNotFound
	}
	if errors.Is(err, syscall.ELOOP) {
		return nil, ArchiveFile{}, fmt.Errorf(
			"%w: archive file is a symlink", ErrInvalidArchivePath,
		)
	}
	if err != nil {
		return nil, ArchiveFile{}, fmt.Errorf("open archive file: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, ArchiveFile{}, fmt.Errorf("inspect archive file: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, ArchiveFile{}, fmt.Errorf(
			"%w: archive is not a regular file", ErrInvalidArchivePath,
		)
	}
	return file, ArchiveFile{
		SiteID:     siteID,
		Date:       day.Format("2006-01-02"),
		Filename:   filename,
		SizeBytes:  info.Size(),
		ModifiedAt: info.ModTime().UTC().Format(time.RFC3339Nano),
	}, nil
}

func strictArchiveFileDate(name string) (time.Time, bool) {
	if !strings.HasSuffix(name, archiveSuffix) {
		return time.Time{}, false
	}
	return archiveFileDate(name)
}

func validateArchiveSiteID(value string) error {
	if value == "" || len(value) > maxArchiveSiteBytes {
		return fmt.Errorf("%w: invalid site id", ErrInvalidArchivePath)
	}
	if value == "." || value == ".." {
		return fmt.Errorf("%w: invalid site id", ErrInvalidArchivePath)
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '_', r == '-', r == '.':
		default:
			return fmt.Errorf("%w: invalid site id", ErrInvalidArchivePath)
		}
	}
	return nil
}
