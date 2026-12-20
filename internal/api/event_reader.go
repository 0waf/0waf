package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"

	sqlite3 "modernc.org/sqlite/lib"

	"github.com/0waf/0waf/internal/logd"
)

// ensureEventReaderLocked returns a live read-only reader for the configured
// event database, opening it lazily and replacing stale readers. The caller
// must hold a.events.mu.
func (a *API) ensureEventReaderLocked() (*logd.EventReader, error) {
	if a.events.database == "" {
		return nil, fmt.Errorf(
			"%w: event database is not configured",
			logd.ErrEventQueryUnavailable,
		)
	}

	info, err := os.Stat(a.events.database)
	if err != nil {
		a.closeEventReaderLocked()
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf(
				"%w: event database does not exist",
				logd.ErrEventQueryUnavailable,
			)
		}
		return nil, fmt.Errorf(
			"%w: inspect event database: %v",
			logd.ErrEventQueryUnavailable,
			err,
		)
	}
	if !info.Mode().IsRegular() {
		a.closeEventReaderLocked()
		return nil, fmt.Errorf(
			"%w: event database is not a regular file",
			logd.ErrEventQueryUnavailable,
		)
	}

	if a.events.reader != nil && a.events.readerInfo != nil &&
		os.SameFile(a.events.readerInfo, info) &&
		a.events.readerInfo.Size() == info.Size() &&
		a.events.readerInfo.ModTime().Equal(info.ModTime()) {
		return a.events.reader, nil
	}

	// Either no reader exists yet or the database file was deleted, replaced,
	// or modified in place. Close any stale handle and open a fresh read-only
	// reader using the existing no-migration/no-create logd helper.
	a.closeEventReaderLocked()
	reader, err := logd.OpenEventReader(a.events.database)
	if err != nil {
		return nil, err
	}
	after, err := os.Stat(a.events.database)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(info, after) {
		_ = reader.Close()
		return nil, fmt.Errorf(
			"%w: event database changed while opening",
			logd.ErrEventQueryUnavailable,
		)
	}
	a.events.reader = reader
	a.events.readerInfo = after
	return reader, nil
}

func (a *API) closeEventReaderLocked() {
	if a.events.reader == nil {
		return
	}
	if err := a.events.reader.Close(); err != nil {
		a.logger.Warn("close event reader", "error", err)
	}
	a.events.reader = nil
	a.events.readerInfo = nil
}

func eventReaderRetry[T any](
	a *API,
	ctx context.Context,
	terminal func(error) bool,
	op func(*logd.EventReader) (T, error),
) (T, error) {
	a.events.mu.Lock()
	defer a.events.mu.Unlock()

	var zero T
	reader, err := a.ensureEventReaderLocked()
	if err != nil {
		return zero, err
	}
	result, err := op(reader)
	if err == nil || terminal(err) || ctx.Err() != nil {
		return result, err
	}

	// The reader may have gone stale between the file check and the query.
	// Drop it and retry once on a fresh read-only handle.
	a.closeEventReaderLocked()
	reader, reopenErr := a.ensureEventReaderLocked()
	if reopenErr != nil {
		return zero, reopenErr
	}
	result, err = op(reader)
	if err == nil || terminal(err) {
		return result, err
	}
	a.closeEventReaderLocked()
	if eventQueryUnavailable(err) {
		return zero, fmt.Errorf("%w: %w", logd.ErrEventQueryUnavailable, err)
	}
	return zero, err
}

func invalidEventQueryError(err error) bool {
	return errors.Is(err, logd.ErrInvalidEventQuery)
}

func invalidOrMissingEventError(err error) bool {
	return errors.Is(err, logd.ErrInvalidEventQuery) ||
		errors.Is(err, logd.ErrEventNotFound)
}

func (a *API) queryEvents(
	ctx context.Context,
	query logd.EventQuery,
) (logd.EventPage, error) {
	return eventReaderRetry(
		a,
		ctx,
		invalidEventQueryError,
		func(reader *logd.EventReader) (logd.EventPage, error) {
			return reader.QueryEventsNormalized(ctx, query)
		},
	)
}

func (a *API) getEvent(ctx context.Context, eventID string) (logd.Event, error) {
	return eventReaderRetry(
		a,
		ctx,
		invalidOrMissingEventError,
		func(reader *logd.EventReader) (logd.Event, error) {
			return reader.GetEvent(ctx, eventID)
		},
	)
}

func eventQueryUnavailable(err error) bool {
	if errors.Is(err, logd.ErrEventQueryUnavailable) ||
		errors.Is(err, sql.ErrConnDone) ||
		errors.Is(err, os.ErrNotExist) {
		return true
	}
	var coder interface{ Code() int }
	if errors.As(err, &coder) {
		switch coder.Code() & 0xff {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_READONLY,
			sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CORRUPT,
			sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_NOTADB:
			return true
		}
	}
	return false
}
