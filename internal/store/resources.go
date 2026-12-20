package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/0waf/0waf/internal/domain"
)

// Listener is the global shared NGINX listen socket domain type.
type Listener = domain.Listener

const listenerColumns = `
	id, bind_address, port, protocol, http2,
	created_at, updated_at
`

// CreateListener inserts a validated listener and returns the persisted
// canonical record.
func (s *Store) CreateListener(ctx context.Context, listener Listener) (Listener, error) {
	return s.CreateListenerWithApply(ctx, listener, nil)
}

// CreateListenerWithApply inserts a listener and, in the same transaction,
// records the successful runtime apply that made it active.
func (s *Store) CreateListenerWithApply(
	ctx context.Context,
	listener Listener,
	apply *ApplyRecord,
) (Listener, error) {
	listener, err := normalizeListener(listener)
	if err != nil {
		return Listener{}, err
	}
	if err := setCreateTimestamps(&listener.CreatedAt, &listener.UpdatedAt); err != nil {
		return Listener{}, err
	}
	err = s.withTx(ctx, "listener create", apply, func(tx *sql.Tx) error {
		if err := checkListenerAddressConflict(
			ctx, tx, listener.BindAddress, listener.Port, listener.Protocol, "",
		); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO listeners (
				id, bind_address, port, protocol, http2,
				created_at, updated_at
			)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`,
			listener.ID,
			listener.BindAddress,
			listener.Port,
			listener.Protocol,
			boolInt(listener.HTTP2),
			listener.CreatedAt,
			listener.UpdatedAt,
		)
		if err != nil {
			return mapResourceWriteError(
				err,
				fmt.Sprintf(
					"listener address %s already exists",
					domain.FormatListenAddress(listener.BindAddress, listener.Port),
				),
			)
		}
		return nil
	})
	if err != nil {
		return Listener{}, err
	}
	return listener, nil
}

// ListListeners returns all listeners in stable creation order.
func (s *Store) ListListeners(ctx context.Context) ([]Listener, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+listenerColumns+`
		FROM listeners
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list listeners: %w", err)
	}
	defer rows.Close()

	listeners := make([]Listener, 0)
	for rows.Next() {
		listener, err := scanListener(rows)
		if err != nil {
			return nil, fmt.Errorf("scan listener: %w", err)
		}
		listeners = append(listeners, listener)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list listeners: %w", err)
	}
	return listeners, nil
}

// GetListener returns one listener or ErrNotFound.
func (s *Store) GetListener(ctx context.Context, id string) (Listener, error) {
	return getListener(ctx, s.db, id)
}

// UpdateListener replaces a listener. When expectedUpdatedAt is non-empty, a
// different current updated_at returns ErrPreconditionFailed.
func (s *Store) UpdateListener(
	ctx context.Context,
	listener Listener,
	expectedUpdatedAt string,
) (Listener, error) {
	return s.UpdateListenerWithApply(ctx, listener, expectedUpdatedAt, nil)
}

// UpdateListenerWithApply updates a listener and optionally records the
// successful runtime apply in the same transaction.
func (s *Store) UpdateListenerWithApply(
	ctx context.Context,
	listener Listener,
	expectedUpdatedAt string,
	apply *ApplyRecord,
) (Listener, error) {
	listener, err := normalizeListener(listener)
	if err != nil {
		return Listener{}, err
	}
	err = s.withTx(ctx, "listener update", apply, func(tx *sql.Tx) error {
		current, err := getListener(ctx, tx, listener.ID)
		if err != nil {
			return err
		}
		if err := checkExpectedUpdatedAt(current.UpdatedAt, expectedUpdatedAt); err != nil {
			return err
		}
		if err := checkListenerAddressConflict(
			ctx, tx, listener.BindAddress, listener.Port, listener.Protocol, listener.ID,
		); err != nil {
			return err
		}
		listener.CreatedAt = current.CreatedAt
		normalized, err := normalizeStoredTime(listener.UpdatedAt)
		if err != nil {
			return err
		}
		if normalized == current.UpdatedAt {
			normalized = nowStoredTime()
		}
		listener.UpdatedAt = normalized
		result, err := tx.ExecContext(ctx, `
			UPDATE listeners
			SET bind_address = ?, port = ?, protocol = ?, http2 = ?,
				updated_at = ?
			WHERE id = ? AND updated_at = ?
		`,
			listener.BindAddress,
			listener.Port,
			listener.Protocol,
			boolInt(listener.HTTP2),
			listener.UpdatedAt,
			listener.ID,
			current.UpdatedAt,
		)
		if err != nil {
			return mapResourceWriteError(
				err,
				fmt.Sprintf(
					"listener address %s already exists",
					domain.FormatListenAddress(listener.BindAddress, listener.Port),
				),
			)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read listener update count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: listener %q", ErrPreconditionFailed, listener.ID)
		}
		return nil
	})
	if err != nil {
		return Listener{}, err
	}
	return listener, nil
}

// DeleteListener removes one listener when its updated_at still matches.
// Callers must reject deletion while an active site still binds it.
func (s *Store) DeleteListener(
	ctx context.Context,
	id string,
	expectedUpdatedAt string,
) error {
	return s.DeleteListenerWithApply(ctx, id, expectedUpdatedAt, nil)
}

// DeleteListenerWithApply deletes a listener and optionally records the
// successful runtime apply in the same transaction.
func (s *Store) DeleteListenerWithApply(
	ctx context.Context,
	id string,
	expectedUpdatedAt string,
	apply *ApplyRecord,
) error {
	return s.withTx(ctx, "listener delete", apply, func(tx *sql.Tx) error {
		current, err := getListener(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := checkExpectedUpdatedAt(current.UpdatedAt, expectedUpdatedAt); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx,
			"DELETE FROM listeners WHERE id = ? AND updated_at = ?",
			id,
			current.UpdatedAt,
		)
		if err != nil {
			return mapResourceWriteError(err, "listener is in use")
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read listener delete count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: listener %q", ErrPreconditionFailed, id)
		}
		return nil
	})
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func getListener(ctx context.Context, queryer queryer, id string) (Listener, error) {
	listener, err := scanListener(queryer.QueryRowContext(ctx, `
		SELECT `+listenerColumns+`
		FROM listeners
		WHERE id = ?
	`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Listener{}, fmt.Errorf("%w: listener %q", ErrNotFound, id)
	}
	if err != nil {
		return Listener{}, fmt.Errorf("get listener: %w", err)
	}
	return listener, nil
}

func scanListener(scanner rowScanner) (Listener, error) {
	var (
		listener Listener
		http2    int
	)
	if err := scanner.Scan(
		&listener.ID,
		&listener.BindAddress,
		&listener.Port,
		&listener.Protocol,
		&http2,
		&listener.CreatedAt,
		&listener.UpdatedAt,
	); err != nil {
		return Listener{}, err
	}
	listener.HTTP2 = http2 != 0
	return listener, nil
}

func checkListenerAddressConflict(
	ctx context.Context,
	queryer queryer,
	bindAddress string,
	port int,
	protocol string,
	excludeID string,
) error {
	var (
		id               string
		existingProtocol string
	)
	err := queryer.QueryRowContext(ctx, `
		SELECT id, protocol
		FROM listeners
		WHERE bind_address = ? AND port = ?
	`, bindAddress, port).Scan(&id, &existingProtocol)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check listener address: %w", err)
	}
	if id == excludeID {
		return nil
	}
	address := domain.FormatListenAddress(bindAddress, port)
	if existingProtocol != protocol {
		return fmt.Errorf(
			"%w: HTTP and HTTPS cannot share %s",
			ErrConflict,
			address,
		)
	}
	return fmt.Errorf(
		"%w: listener address %s already exists",
		ErrConflict,
		address,
	)
}

func normalizeListener(listener Listener) (Listener, error) {
	normalized, err := domain.NormalizeListener(listener)
	if err != nil {
		return Listener{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return normalized, nil
}

func setCreateTimestamps(createdAt, updatedAt *string) error {
	if *createdAt == "" {
		*createdAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(*createdAt)
		if err != nil {
			return err
		}
		*createdAt = normalized
	}
	if *updatedAt == "" {
		*updatedAt = *createdAt
	} else {
		normalized, err := normalizeStoredTime(*updatedAt)
		if err != nil {
			return err
		}
		*updatedAt = normalized
	}
	return nil
}

func checkExpectedUpdatedAt(current, expected string) error {
	if expected != "" && current != expected {
		return fmt.Errorf(
			"%w: resource was modified (current updated_at %q)",
			ErrPreconditionFailed,
			current,
		)
	}
	return nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func mapResourceWriteError(err error, conflictMessage string) error {
	if isUniqueViolation(err) {
		return fmt.Errorf("%w: %s", ErrConflict, conflictMessage)
	}
	if isForeignKeyViolation(err) {
		return fmt.Errorf("%w: referenced resource is missing or still in use", ErrConflict)
	}
	if isCheckViolation(err) {
		return fmt.Errorf("%w: resource violates a stored constraint", ErrInvalidInput)
	}
	return err
}

func isForeignKeyViolation(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "foreign key constraint failed")
}

func isCheckViolation(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "check constraint failed")
}
