package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrSessionInvalid reports a session that exists but is expired or
	// revoked.
	ErrSessionInvalid = errors.New("admin session is expired or revoked")
)

// AdminSession is one server-side admin session. Only the SHA-256 hash of the
// random session token is persisted.
type AdminSession struct {
	TokenHash  string
	Actor      string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	LastSeenAt time.Time
}

// LoginFailureState is the persisted failed-login/lockout state for one
// client key after recording a failed attempt.
type LoginFailureState struct {
	FailedAttempts int
	LockedUntil    time.Time
}

// CreateAdminSession inserts a new session keyed by the token hash.
func (s *Store) CreateAdminSession(
	ctx context.Context,
	tokenHash string,
	actor string,
	createdAt time.Time,
	expiresAt time.Time,
) error {
	if !validTokenHash(tokenHash) {
		return fmt.Errorf("%w: session token hash must be 64 lowercase hex characters", ErrInvalidInput)
	}
	actor = strings.TrimSpace(actor)
	if actor == "" || len(actor) > 128 {
		return fmt.Errorf("%w: session actor must be 1-128 bytes", ErrInvalidInput)
	}
	if createdAt.IsZero() || expiresAt.IsZero() || !expiresAt.After(createdAt) {
		return fmt.Errorf("%w: session expiry must be after creation", ErrInvalidInput)
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_sessions (
			token_hash, actor, created_at, expires_at, revoked_at, last_seen_at
		)
		VALUES (?, ?, ?, ?, NULL, ?)
	`,
		tokenHash,
		actor,
		formatStoredTime(createdAt),
		formatStoredTime(expiresAt),
		formatStoredTime(createdAt),
	); err != nil {
		return mapResourceWriteError(err, "admin session already exists")
	}
	return nil
}

// GetAdminSession returns one session by token hash, including revoked or
// expired sessions. Callers that authenticate requests should use
// GetActiveAdminSession.
func (s *Store) GetAdminSession(ctx context.Context, tokenHash string) (AdminSession, error) {
	if tokenHash == "" {
		return AdminSession{}, fmt.Errorf("%w: session token hash is required", ErrInvalidInput)
	}
	return getAdminSession(ctx, s.db, tokenHash)
}

// GetActiveAdminSession returns a session only when it is neither revoked nor
// expired at now. Expired and revoked sessions return ErrSessionInvalid.
func (s *Store) GetActiveAdminSession(
	ctx context.Context,
	tokenHash string,
	now time.Time,
) (AdminSession, error) {
	session, err := s.GetAdminSession(ctx, tokenHash)
	if err != nil {
		return AdminSession{}, err
	}
	if session.RevokedAt != nil {
		return AdminSession{}, fmt.Errorf("%w: session was revoked", ErrSessionInvalid)
	}
	if !now.Before(session.ExpiresAt) {
		return AdminSession{}, fmt.Errorf("%w: session expired at %s", ErrSessionInvalid, formatStoredTime(session.ExpiresAt))
	}
	return session, nil
}

// RevokeAdminSession marks a session revoked. It is idempotent and reports
// whether this call changed the row.
func (s *Store) RevokeAdminSession(
	ctx context.Context,
	tokenHash string,
	revokedAt time.Time,
) (bool, error) {
	if tokenHash == "" {
		return false, fmt.Errorf("%w: session token hash is required", ErrInvalidInput)
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE admin_sessions
		SET revoked_at = ?
		WHERE token_hash = ? AND revoked_at IS NULL
	`, formatStoredTime(revokedAt), tokenHash)
	if err != nil {
		return false, fmt.Errorf("revoke admin session: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("read admin session revoke count: %w", err)
	}
	return affected > 0, nil
}

// TouchAdminSession updates last_seen_at for an active session.
func (s *Store) TouchAdminSession(
	ctx context.Context,
	tokenHash string,
	lastSeenAt time.Time,
) error {
	if tokenHash == "" {
		return fmt.Errorf("%w: session token hash is required", ErrInvalidInput)
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE admin_sessions
		SET last_seen_at = ?
		WHERE token_hash = ? AND revoked_at IS NULL
	`, formatStoredTime(lastSeenAt), tokenHash); err != nil {
		return fmt.Errorf("touch admin session: %w", err)
	}
	return nil
}

// LoginLockStatus reports whether clientKey is currently locked out at now.
func (s *Store) LoginLockStatus(
	ctx context.Context,
	clientKey string,
	now time.Time,
) (time.Time, bool, error) {
	if err := validateClientKey(clientKey); err != nil {
		return time.Time{}, false, err
	}
	var lockedUntilText sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT locked_until
		FROM login_rate_limits
		WHERE client_key = ?
	`, clientKey).Scan(&lockedUntilText)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("read login lockout: %w", err)
	}
	if !lockedUntilText.Valid || lockedUntilText.String == "" {
		return time.Time{}, false, nil
	}
	lockedUntil, err := parseStoredTime(lockedUntilText.String)
	if err != nil {
		return time.Time{}, false, err
	}
	if lockedUntil.After(now) {
		return lockedUntil, true, nil
	}
	return time.Time{}, false, nil
}

// RecordLoginFailure increments the failed attempt counter for clientKey and
// sets locked_until once maxAttempts is reached. State is persisted in SQLite
// so lockouts survive restarts.
func (s *Store) RecordLoginFailure(
	ctx context.Context,
	clientKey string,
	now time.Time,
	maxAttempts int,
	lockout time.Duration,
) (LoginFailureState, error) {
	if err := validateClientKey(clientKey); err != nil {
		return LoginFailureState{}, err
	}
	if maxAttempts < 1 || maxAttempts > 100 {
		return LoginFailureState{}, fmt.Errorf("%w: max failed attempts must be between 1 and 100", ErrInvalidInput)
	}
	if lockout <= 0 {
		return LoginFailureState{}, fmt.Errorf("%w: lockout duration must be positive", ErrInvalidInput)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginFailureState{}, fmt.Errorf("begin login failure record: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var (
		attempts       int
		lockedUntilStr sql.NullString
	)
	err = tx.QueryRowContext(ctx, `
		SELECT failed_attempts, locked_until
		FROM login_rate_limits
		WHERE client_key = ?
	`, clientKey).Scan(&attempts, &lockedUntilStr)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		attempts = 0
	case err != nil:
		return LoginFailureState{}, fmt.Errorf("read login rate limit: %w", err)
	}

	var lockedUntil time.Time
	if lockedUntilStr.Valid && lockedUntilStr.String != "" {
		parsed, err := parseStoredTime(lockedUntilStr.String)
		if err != nil {
			return LoginFailureState{}, err
		}
		if parsed.After(now) {
			// Already locked; do not extend or increment while locked.
			state := LoginFailureState{
				FailedAttempts: attempts,
				LockedUntil:    parsed,
			}
			if err := tx.Commit(); err != nil {
				return LoginFailureState{}, fmt.Errorf("commit login lockout read: %w", err)
			}
			return state, nil
		}
		// A finished lockout starts a fresh attempt window.
		attempts = 0
	}

	attempts++
	if attempts >= maxAttempts {
		lockedUntil = now.Add(lockout)
	}

	var lockedValue any
	if !lockedUntil.IsZero() {
		lockedValue = formatStoredTime(lockedUntil)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO login_rate_limits (client_key, failed_attempts, locked_until, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(client_key) DO UPDATE SET
			failed_attempts = excluded.failed_attempts,
			locked_until = excluded.locked_until,
			updated_at = excluded.updated_at
	`,
		clientKey,
		attempts,
		lockedValue,
		formatStoredTime(now),
	); err != nil {
		return LoginFailureState{}, fmt.Errorf("write login rate limit: %w", err)
	}

	// Bound table growth by pruning stale rows that are not locked. The cutoff
	// is twice the maximum supported lockout window.
	cutoff := formatStoredTime(now.Add(-48 * time.Hour))
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM login_rate_limits
		WHERE client_key <> ? AND updated_at < ? AND (locked_until IS NULL OR locked_until <= ?)
	`, clientKey, cutoff, formatStoredTime(now)); err != nil {
		return LoginFailureState{}, fmt.Errorf("prune login rate limits: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return LoginFailureState{}, fmt.Errorf("commit login failure record: %w", err)
	}
	state := LoginFailureState{FailedAttempts: attempts}
	if !lockedUntil.IsZero() {
		state.LockedUntil = lockedUntil
	}
	return state, nil
}

// ResetLoginFailures clears failed-attempt state after a successful login.
func (s *Store) ResetLoginFailures(ctx context.Context, clientKey string) error {
	if err := validateClientKey(clientKey); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx,
		"DELETE FROM login_rate_limits WHERE client_key = ?",
		clientKey,
	); err != nil {
		return fmt.Errorf("reset login failures: %w", err)
	}
	return nil
}

func getAdminSession(
	ctx context.Context,
	queryer queryer,
	tokenHash string,
) (AdminSession, error) {
	var (
		session  AdminSession
		created  string
		expires  string
		revoked  sql.NullString
		lastSeen string
	)
	err := queryer.QueryRowContext(ctx, `
		SELECT token_hash, actor, created_at, expires_at, revoked_at, last_seen_at
		FROM admin_sessions
		WHERE token_hash = ?
	`, tokenHash).Scan(
		&session.TokenHash,
		&session.Actor,
		&created,
		&expires,
		&revoked,
		&lastSeen,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AdminSession{}, fmt.Errorf("%w: admin session", ErrNotFound)
	}
	if err != nil {
		return AdminSession{}, fmt.Errorf("get admin session: %w", err)
	}
	if session.CreatedAt, err = parseStoredTime(created); err != nil {
		return AdminSession{}, err
	}
	if session.ExpiresAt, err = parseStoredTime(expires); err != nil {
		return AdminSession{}, err
	}
	if session.LastSeenAt, err = parseStoredTime(lastSeen); err != nil {
		return AdminSession{}, err
	}
	if revoked.Valid && revoked.String != "" {
		parsed, err := parseStoredTime(revoked.String)
		if err != nil {
			return AdminSession{}, err
		}
		session.RevokedAt = &parsed
	}
	return session, nil
}

func validTokenHash(tokenHash string) bool {
	if len(tokenHash) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(tokenHash)
	return err == nil && len(decoded) == 32 && strings.ToLower(tokenHash) == tokenHash
}

func validateClientKey(clientKey string) error {
	if clientKey == "" || len(clientKey) > 128 {
		return fmt.Errorf("%w: login client key must be 1-128 bytes", ErrInvalidInput)
	}
	return nil
}
