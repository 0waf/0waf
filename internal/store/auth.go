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
	// ErrLoginLocked reports that a client key is currently locked out.
	ErrLoginLocked = errors.New("login is locked")
	// ErrLoginBusy reports that all failed-attempt budget slots for a client
	// key are already held by attempts that are still in flight.
	ErrLoginBusy = errors.New("login attempt budget is exhausted")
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
	FailedAttempts  int
	PendingAttempts int
	LockedUntil     time.Time
}

type loginRateLimitRow struct {
	failedAttempts  int
	pendingAttempts int
	lockedUntil     time.Time
	hasLock         bool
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

// ReserveLoginAttempt atomically checks for an active lockout and reserves one
// unit of the failed-attempt budget before an Argon2id verification is started.
// Finalized failures and in-flight reservations share the maxAttempts budget so
// a burst of concurrent requests cannot all pass the lock check and run the KDF
// after the threshold has been reached.
//
// On success the returned state reflects the incremented pending reservation.
// ErrLoginLocked means the client key is locked out (the returned state carries
// LockedUntil); ErrLoginBusy means every remaining budget slot is already held
// by in-flight attempts.
func (s *Store) ReserveLoginAttempt(
	ctx context.Context,
	clientKey string,
	now time.Time,
	maxAttempts int,
	lockout time.Duration,
) (LoginFailureState, error) {
	if err := validateLoginRateLimitArgs(clientKey, maxAttempts, lockout); err != nil {
		return LoginFailureState{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginFailureState{}, fmt.Errorf("begin login attempt reservation: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	row, found, err := loadLoginRateLimitTx(ctx, tx, clientKey)
	if err != nil {
		return LoginFailureState{}, err
	}
	if !found {
		if err := upsertLoginRateLimitTx(ctx, tx, clientKey, 0, 1, time.Time{}, now); err != nil {
			return LoginFailureState{}, err
		}
		if err := tx.Commit(); err != nil {
			return LoginFailureState{}, fmt.Errorf("commit login attempt reservation: %w", err)
		}
		return LoginFailureState{PendingAttempts: 1}, nil
	}

	failed := row.failedAttempts
	pending := row.pendingAttempts
	if row.hasLock {
		if row.lockedUntil.After(now) {
			return LoginFailureState{
					FailedAttempts:  failed,
					PendingAttempts: pending,
					LockedUntil:     row.lockedUntil,
				},
				fmt.Errorf("%w until %s", ErrLoginLocked, formatStoredTime(row.lockedUntil))
		}
		// A finished lockout opens a fresh attempt window.
		failed = 0
		pending = 0
	}

	if failed >= maxAttempts {
		// Fail closed if a legacy row reached the threshold without a lock.
		lockedUntil := now.Add(lockout)
		if err := upsertLoginRateLimitTx(ctx, tx, clientKey, failed, pending, lockedUntil, now); err != nil {
			return LoginFailureState{}, err
		}
		if err := tx.Commit(); err != nil {
			return LoginFailureState{}, fmt.Errorf("commit login lockout: %w", err)
		}
		return LoginFailureState{
				FailedAttempts:  failed,
				PendingAttempts: pending,
				LockedUntil:     lockedUntil,
			},
			fmt.Errorf("%w until %s", ErrLoginLocked, formatStoredTime(lockedUntil))
	}

	if failed+pending >= maxAttempts {
		return LoginFailureState{
				FailedAttempts:  failed,
				PendingAttempts: pending,
			},
			fmt.Errorf("%w: %d of %d attempts already reserved", ErrLoginBusy, failed+pending, maxAttempts)
	}

	pending++
	if err := upsertLoginRateLimitTx(ctx, tx, clientKey, failed, pending, time.Time{}, now); err != nil {
		return LoginFailureState{}, err
	}
	if err := tx.Commit(); err != nil {
		return LoginFailureState{}, fmt.Errorf("commit login attempt reservation: %w", err)
	}
	return LoginFailureState{
		FailedAttempts:  failed,
		PendingAttempts: pending,
	}, nil
}

// FinalizeLoginFailure converts one reserved in-flight attempt into a recorded
// failure, setting locked_until atomically when maxAttempts is reached.
func (s *Store) FinalizeLoginFailure(
	ctx context.Context,
	clientKey string,
	now time.Time,
	maxAttempts int,
	lockout time.Duration,
) (LoginFailureState, error) {
	if err := validateLoginRateLimitArgs(clientKey, maxAttempts, lockout); err != nil {
		return LoginFailureState{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginFailureState{}, fmt.Errorf("begin login failure finalize: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	row, found, err := loadLoginRateLimitTx(ctx, tx, clientKey)
	if err != nil {
		return LoginFailureState{}, err
	}
	if !found {
		failed := 1
		var lockedUntil time.Time
		if failed >= maxAttempts {
			lockedUntil = now.Add(lockout)
		}
		if err := upsertLoginRateLimitTx(ctx, tx, clientKey, failed, 0, lockedUntil, now); err != nil {
			return LoginFailureState{}, err
		}
		if err := pruneStaleLoginRateLimitsTx(ctx, tx, clientKey, now); err != nil {
			return LoginFailureState{}, err
		}
		if err := tx.Commit(); err != nil {
			return LoginFailureState{}, fmt.Errorf("commit login failure record: %w", err)
		}
		return LoginFailureState{
			FailedAttempts: failed,
			LockedUntil:    lockedUntil,
		}, nil
	}

	if row.hasLock && row.lockedUntil.After(now) {
		// Already locked: release the in-flight reservation without extending
		// or incrementing the persisted failure count.
		pending := row.pendingAttempts
		if pending > 0 {
			pending--
		}
		if err := upsertLoginRateLimitTx(
			ctx, tx, clientKey, row.failedAttempts, pending, row.lockedUntil, now,
		); err != nil {
			return LoginFailureState{}, err
		}
		if err := tx.Commit(); err != nil {
			return LoginFailureState{}, fmt.Errorf("commit login lockout read: %w", err)
		}
		return LoginFailureState{
			FailedAttempts:  row.failedAttempts,
			PendingAttempts: pending,
			LockedUntil:     row.lockedUntil,
		}, nil
	}

	failed := row.failedAttempts
	pending := row.pendingAttempts
	if row.hasLock && !row.lockedUntil.After(now) {
		// A finished lockout starts a fresh attempt window.
		failed = 0
		pending = 0
	}
	if pending > 0 {
		pending--
	}
	failed++
	var lockedUntil time.Time
	if failed >= maxAttempts {
		lockedUntil = now.Add(lockout)
	}
	if err := upsertLoginRateLimitTx(ctx, tx, clientKey, failed, pending, lockedUntil, now); err != nil {
		return LoginFailureState{}, err
	}
	if err := pruneStaleLoginRateLimitsTx(ctx, tx, clientKey, now); err != nil {
		return LoginFailureState{}, err
	}
	if err := tx.Commit(); err != nil {
		return LoginFailureState{}, fmt.Errorf("commit login failure record: %w", err)
	}
	return LoginFailureState{
		FailedAttempts:  failed,
		PendingAttempts: pending,
		LockedUntil:     lockedUntil,
	}, nil
}

// FinalizeLoginSuccess clears persisted failure state and all pending
// reservations for clientKey after valid credentials are verified.
func (s *Store) FinalizeLoginSuccess(ctx context.Context, clientKey string) error {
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

// CancelLoginAttempt releases one reserved in-flight attempt slot without
// recording a failure (for example after a KDF error or canceled request).
func (s *Store) CancelLoginAttempt(
	ctx context.Context,
	clientKey string,
	now time.Time,
) error {
	if err := validateClientKey(clientKey); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin login attempt cancel: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	row, found, err := loadLoginRateLimitTx(ctx, tx, clientKey)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	pending := row.pendingAttempts
	if pending > 0 {
		pending--
	}
	if pending == 0 && row.failedAttempts == 0 &&
		(!row.hasLock || !row.lockedUntil.After(now)) {
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM login_rate_limits WHERE client_key = ?", clientKey,
		); err != nil {
			return fmt.Errorf("delete idle login rate limit: %w", err)
		}
	} else if err := upsertLoginRateLimitTx(
		ctx, tx, clientKey, row.failedAttempts, pending, row.lockedUntil, now,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit login attempt cancel: %w", err)
	}
	return nil
}

func validateLoginRateLimitArgs(clientKey string, maxAttempts int, lockout time.Duration) error {
	if err := validateClientKey(clientKey); err != nil {
		return err
	}
	if maxAttempts < 1 || maxAttempts > 100 {
		return fmt.Errorf("%w: max failed attempts must be between 1 and 100", ErrInvalidInput)
	}
	if lockout <= 0 {
		return fmt.Errorf("%w: lockout duration must be positive", ErrInvalidInput)
	}
	return nil
}

func loadLoginRateLimitTx(
	ctx context.Context,
	tx *sql.Tx,
	clientKey string,
) (loginRateLimitRow, bool, error) {
	var (
		row         loginRateLimitRow
		lockedUntil sql.NullString
	)
	err := tx.QueryRowContext(ctx, `
		SELECT failed_attempts, pending_attempts, locked_until
		FROM login_rate_limits
		WHERE client_key = ?
	`, clientKey).Scan(&row.failedAttempts, &row.pendingAttempts, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return loginRateLimitRow{}, false, nil
	}
	if err != nil {
		return loginRateLimitRow{}, false, fmt.Errorf("read login rate limit: %w", err)
	}
	if lockedUntil.Valid && lockedUntil.String != "" {
		parsed, err := parseStoredTime(lockedUntil.String)
		if err != nil {
			return loginRateLimitRow{}, false, err
		}
		row.lockedUntil = parsed
		row.hasLock = true
	}
	return row, true, nil
}

func upsertLoginRateLimitTx(
	ctx context.Context,
	tx *sql.Tx,
	clientKey string,
	failedAttempts int,
	pendingAttempts int,
	lockedUntil time.Time,
	now time.Time,
) error {
	var lockedValue any
	if !lockedUntil.IsZero() {
		lockedValue = formatStoredTime(lockedUntil)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO login_rate_limits (
			client_key, failed_attempts, pending_attempts, locked_until, updated_at
		)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(client_key) DO UPDATE SET
			failed_attempts = excluded.failed_attempts,
			pending_attempts = excluded.pending_attempts,
			locked_until = excluded.locked_until,
			updated_at = excluded.updated_at
	`,
		clientKey,
		failedAttempts,
		pendingAttempts,
		lockedValue,
		formatStoredTime(now),
	); err != nil {
		return fmt.Errorf("write login rate limit: %w", err)
	}
	return nil
}

func pruneStaleLoginRateLimitsTx(
	ctx context.Context,
	tx *sql.Tx,
	clientKey string,
	now time.Time,
) error {
	cutoff := formatStoredTime(now.Add(-48 * time.Hour))
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM login_rate_limits
		WHERE client_key <> ? AND updated_at < ?
		  AND (locked_until IS NULL OR locked_until <= ?)
	`, clientKey, cutoff, formatStoredTime(now)); err != nil {
		return fmt.Errorf("prune login rate limits: %w", err)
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
