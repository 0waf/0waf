package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/auth"
)

func TestAdminSessionLifecycleAndPersistence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	token, tokenHash, err := auth.NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken: %v", err)
	}
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	expires := base.Add(2 * time.Hour)
	if err := st.CreateAdminSession(ctx, tokenHash, "admin", base, expires); err != nil {
		t.Fatalf("CreateAdminSession: %v", err)
	}

	session, err := st.GetActiveAdminSession(ctx, tokenHash, base.Add(time.Minute))
	if err != nil {
		t.Fatalf("GetActiveAdminSession: %v", err)
	}
	if session.Actor != "admin" || !session.ExpiresAt.Equal(expires) ||
		session.RevokedAt != nil {
		t.Fatalf("unexpected session: %+v", session)
	}

	var storedHash string
	if err := st.db.QueryRowContext(ctx,
		"SELECT token_hash FROM admin_sessions WHERE token_hash = ?",
		tokenHash,
	).Scan(&storedHash); err != nil {
		t.Fatalf("query stored session: %v", err)
	}
	if storedHash != tokenHash || storedHash == token {
		t.Fatalf("stored token hash = %q", storedHash)
	}
	if strings.Contains(storedHash, token) {
		t.Fatal("raw session token was persisted")
	}

	if err := st.TouchAdminSession(ctx, tokenHash, base.Add(30*time.Minute)); err != nil {
		t.Fatalf("TouchAdminSession: %v", err)
	}
	session, err = st.GetAdminSession(ctx, tokenHash)
	if err != nil {
		t.Fatalf("GetAdminSession after touch: %v", err)
	}
	if !session.LastSeenAt.Equal(base.Add(30 * time.Minute)) {
		t.Fatalf("last_seen_at = %s", session.LastSeenAt)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st, err = Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()

	if _, err := st.GetActiveAdminSession(ctx, tokenHash, base.Add(time.Hour)); err != nil {
		t.Fatalf("session did not persist across restart: %v", err)
	}

	if _, err := st.GetActiveAdminSession(ctx, tokenHash, expires); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expired session error = %v, want ErrSessionInvalid", err)
	}

	changed, err := st.RevokeAdminSession(ctx, tokenHash, base.Add(90*time.Minute))
	if err != nil {
		t.Fatalf("RevokeAdminSession: %v", err)
	}
	if !changed {
		t.Fatal("RevokeAdminSession reported no change")
	}
	if _, err := st.GetActiveAdminSession(ctx, tokenHash, base.Add(2*time.Minute)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("revoked session error = %v, want ErrSessionInvalid", err)
	}
	changed, err = st.RevokeAdminSession(ctx, tokenHash, base.Add(91*time.Minute))
	if err != nil {
		t.Fatalf("second RevokeAdminSession: %v", err)
	}
	if changed {
		t.Fatal("second RevokeAdminSession changed an already revoked row")
	}

	if _, err := st.GetAdminSession(ctx, strings.Repeat("0", 64)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing session error = %v, want ErrNotFound", err)
	}
	if err := st.CreateAdminSession(ctx, "not-a-hash", "admin", base, expires); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid token hash error = %v, want ErrInvalidInput", err)
	}
}

func TestLoginRateLimitPersistsAcrossRestart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	clientKey := "203.0.113.10"

	lockedUntil, locked, err := st.LoginLockStatus(ctx, clientKey, base)
	if err != nil || locked || !lockedUntil.IsZero() {
		t.Fatalf("initial lock status = %v, %v, %v", lockedUntil, locked, err)
	}

	for attempt := 1; attempt <= 2; attempt++ {
		state, err := st.RecordLoginFailure(ctx, clientKey, base, 3, 5*time.Minute)
		if err != nil {
			t.Fatalf("RecordLoginFailure %d: %v", attempt, err)
		}
		if !state.LockedUntil.IsZero() {
			t.Fatalf("attempt %d unexpectedly locked until %s", attempt, state.LockedUntil)
		}
		if state.FailedAttempts != attempt {
			t.Fatalf("attempt %d failed_attempts = %d", attempt, state.FailedAttempts)
		}
	}

	state, err := st.RecordLoginFailure(ctx, clientKey, base, 3, 5*time.Minute)
	if err != nil {
		t.Fatalf("RecordLoginFailure threshold: %v", err)
	}
	if !state.LockedUntil.Equal(base.Add(5 * time.Minute)) {
		t.Fatalf("locked until = %s, want %s", state.LockedUntil, base.Add(5*time.Minute))
	}

	lockedUntil, locked, err = st.LoginLockStatus(ctx, clientKey, base.Add(time.Minute))
	if err != nil || !locked || !lockedUntil.Equal(base.Add(5*time.Minute)) {
		t.Fatalf("lock status = %v, %v, %v", lockedUntil, locked, err)
	}

	// Attempts while locked do not extend the lockout or increment attempts.
	state, err = st.RecordLoginFailure(ctx, clientKey, base.Add(time.Minute), 3, 5*time.Minute)
	if err != nil {
		t.Fatalf("RecordLoginFailure while locked: %v", err)
	}
	if !state.LockedUntil.Equal(base.Add(5*time.Minute)) || state.FailedAttempts != 3 {
		t.Fatalf("state while locked = %+v", state)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st, err = Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()

	lockedUntil, locked, err = st.LoginLockStatus(ctx, clientKey, base.Add(2*time.Minute))
	if err != nil || !locked || !lockedUntil.Equal(base.Add(5*time.Minute)) {
		t.Fatalf("lock after restart = %v, %v, %v", lockedUntil, locked, err)
	}

	lockedUntil, locked, err = st.LoginLockStatus(ctx, clientKey, base.Add(5*time.Minute))
	if err != nil || locked || !lockedUntil.IsZero() {
		t.Fatalf("expired lock status = %v, %v, %v", lockedUntil, locked, err)
	}

	state, err = st.RecordLoginFailure(ctx, clientKey, base.Add(5*time.Minute), 3, 5*time.Minute)
	if err != nil {
		t.Fatalf("RecordLoginFailure after expiry: %v", err)
	}
	if state.FailedAttempts != 1 || !state.LockedUntil.IsZero() {
		t.Fatalf("state after lock expiry = %+v", state)
	}

	if err := st.ResetLoginFailures(ctx, clientKey); err != nil {
		t.Fatalf("ResetLoginFailures: %v", err)
	}
	state, err = st.RecordLoginFailure(ctx, clientKey, base.Add(6*time.Minute), 3, 5*time.Minute)
	if err != nil {
		t.Fatalf("RecordLoginFailure after reset: %v", err)
	}
	if state.FailedAttempts != 1 {
		t.Fatalf("failed_attempts after reset = %d, want 1", state.FailedAttempts)
	}
}
