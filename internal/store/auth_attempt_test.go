package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openAttemptTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st, path
}

func TestReserveLoginAttemptConsumesFailureBudgetAndLocksAtomically(t *testing.T) {
	t.Parallel()

	st, _ := openAttemptTestStore(t)
	ctx := t.Context()
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clientKey := "203.0.113.20"
	lockout := 5 * time.Minute

	for want := 1; want <= 3; want++ {
		state, err := st.ReserveLoginAttempt(ctx, clientKey, base, 3, lockout)
		if err != nil {
			t.Fatalf("ReserveLoginAttempt %d: %v", want, err)
		}
		if state.PendingAttempts != want || state.FailedAttempts != 0 || !state.LockedUntil.IsZero() {
			t.Fatalf("reservation %d state = %+v", want, state)
		}
	}

	state, err := st.ReserveLoginAttempt(ctx, clientKey, base, 3, lockout)
	if !errors.Is(err, ErrLoginBusy) {
		t.Fatalf("over-budget reserve error = %v, want ErrLoginBusy", err)
	}
	if state.PendingAttempts != 3 || state.FailedAttempts != 0 {
		t.Fatalf("over-budget state = %+v", state)
	}

	for attempt := 1; attempt <= 3; attempt++ {
		state, err = st.FinalizeLoginFailure(ctx, clientKey, base, 3, lockout)
		if err != nil {
			t.Fatalf("FinalizeLoginFailure %d: %v", attempt, err)
		}
		if state.FailedAttempts != attempt {
			t.Fatalf("failed attempts = %d, want %d", state.FailedAttempts, attempt)
		}
		if attempt < 3 {
			if !state.LockedUntil.IsZero() {
				t.Fatalf("locked early at attempt %d: %s", attempt, state.LockedUntil)
			}
		} else if !state.LockedUntil.Equal(base.Add(lockout)) {
			t.Fatalf("locked until = %s, want %s", state.LockedUntil, base.Add(lockout))
		}
	}

	state, err = st.ReserveLoginAttempt(ctx, clientKey, base.Add(time.Minute), 3, lockout)
	if !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("locked reserve error = %v, want ErrLoginLocked", err)
	}
	if !state.LockedUntil.Equal(base.Add(lockout)) {
		t.Fatalf("locked reserve state = %+v", state)
	}

	state, err = st.ReserveLoginAttempt(ctx, clientKey, base.Add(lockout), 3, lockout)
	if err != nil {
		t.Fatalf("reserve after lock expiry: %v", err)
	}
	if state.FailedAttempts != 0 || state.PendingAttempts != 1 {
		t.Fatalf("state after lock expiry = %+v", state)
	}
}

func TestCancelLoginAttemptReleasesReservedBudget(t *testing.T) {
	t.Parallel()

	st, _ := openAttemptTestStore(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clientKey := "203.0.113.21"

	if _, err := st.ReserveLoginAttempt(ctx, clientKey, now, 2, time.Minute); err != nil {
		t.Fatalf("first reserve: %v", err)
	}
	if _, err := st.ReserveLoginAttempt(ctx, clientKey, now, 2, time.Minute); err != nil {
		t.Fatalf("second reserve: %v", err)
	}
	if _, err := st.ReserveLoginAttempt(ctx, clientKey, now, 2, time.Minute); !errors.Is(err, ErrLoginBusy) {
		t.Fatalf("third reserve error = %v, want ErrLoginBusy", err)
	}
	if err := st.CancelLoginAttempt(ctx, clientKey, now); err != nil {
		t.Fatalf("CancelLoginAttempt: %v", err)
	}
	state, err := st.ReserveLoginAttempt(ctx, clientKey, now, 2, time.Minute)
	if err != nil {
		t.Fatalf("reserve after cancel: %v", err)
	}
	if state.PendingAttempts != 2 {
		t.Fatalf("pending attempts after cancel+reserve = %d, want 2", state.PendingAttempts)
	}
}

func TestFinalizeLoginSuccessClearsFailuresAndReservations(t *testing.T) {
	t.Parallel()

	st, _ := openAttemptTestStore(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clientKey := "203.0.113.22"

	if _, err := st.ReserveLoginAttempt(ctx, clientKey, now, 3, time.Minute); err != nil {
		t.Fatalf("reserve before failure: %v", err)
	}
	if state, err := st.FinalizeLoginFailure(ctx, clientKey, now, 3, time.Minute); err != nil || state.FailedAttempts != 1 {
		t.Fatalf("FinalizeLoginFailure = %+v, %v", state, err)
	}
	if _, err := st.ReserveLoginAttempt(ctx, clientKey, now, 3, time.Minute); err != nil {
		t.Fatalf("reserve before success: %v", err)
	}
	if err := st.FinalizeLoginSuccess(ctx, clientKey); err != nil {
		t.Fatalf("FinalizeLoginSuccess: %v", err)
	}
	if _, err := st.ReserveLoginAttempt(ctx, clientKey, now, 3, time.Minute); err != nil {
		t.Fatalf("reserve after success: %v", err)
	}
	state, err := st.FinalizeLoginFailure(ctx, clientKey, now, 3, time.Minute)
	if err != nil {
		t.Fatalf("FinalizeLoginFailure after success: %v", err)
	}
	if state.FailedAttempts != 1 || !state.LockedUntil.IsZero() {
		t.Fatalf("state after success reset = %+v", state)
	}
}

func TestConcurrentLoginReservationsRespectFailureBudget(t *testing.T) {
	t.Parallel()

	st, _ := openAttemptTestStore(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clientKey := "203.0.113.23"
	lockout := 5 * time.Minute

	const attempts = 20
	const maxAttempts = 5
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allowed int
		busy    int
		other   []error
	)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := st.ReserveLoginAttempt(ctx, clientKey, now, maxAttempts, lockout)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				allowed++
			case errors.Is(err, ErrLoginBusy), errors.Is(err, ErrLoginLocked):
				busy++
			default:
				other = append(other, err)
			}
		}()
	}
	wg.Wait()
	if len(other) != 0 {
		t.Fatalf("unexpected reservation errors: %v", other)
	}
	if allowed != maxAttempts || busy != attempts-maxAttempts {
		t.Fatalf("allowed=%d busy=%d, want %d/%d", allowed, busy, maxAttempts, attempts-maxAttempts)
	}

	var finalizeWG sync.WaitGroup
	for i := 0; i < allowed; i++ {
		finalizeWG.Add(1)
		go func() {
			defer finalizeWG.Done()
			if _, err := st.FinalizeLoginFailure(ctx, clientKey, now, maxAttempts, lockout); err != nil {
				t.Errorf("FinalizeLoginFailure: %v", err)
			}
		}()
	}
	finalizeWG.Wait()

	lockedUntil, locked, err := st.LoginLockStatus(ctx, clientKey, now)
	if err != nil {
		t.Fatalf("LoginLockStatus: %v", err)
	}
	if !locked || !lockedUntil.Equal(now.Add(lockout)) {
		t.Fatalf("lock status = %s, %v, want locked until %s", lockedUntil, locked, now.Add(lockout))
	}
	if _, err := st.ReserveLoginAttempt(ctx, clientKey, now, maxAttempts, lockout); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("reserve after concurrent burst error = %v, want ErrLoginLocked", err)
	}
}

func TestOpenResetsStalePendingLoginReservations(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clientKey := "203.0.113.24"
	if _, err := st.ReserveLoginAttempt(t.Context(), clientKey, now, 2, time.Minute); err != nil {
		t.Fatalf("first reserve: %v", err)
	}
	if _, err := st.ReserveLoginAttempt(t.Context(), clientKey, now, 2, time.Minute); err != nil {
		t.Fatalf("second reserve: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	st, err = Open(t.Context(), path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()
	state, err := st.ReserveLoginAttempt(t.Context(), clientKey, now, 2, time.Minute)
	if err != nil {
		t.Fatalf("reserve after reopen: %v", err)
	}
	if state.PendingAttempts != 1 || state.FailedAttempts != 0 {
		t.Fatalf("state after reopen = %+v", state)
	}
}

func TestMigrationAddsPendingAttemptsToExistingRateLimitTable(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "control.db")
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	for _, statement := range []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (1, '` + formatStoredTime(base) + `')`,
		`CREATE TABLE audit_logs (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE login_rate_limits (
			client_key TEXT PRIMARY KEY CHECK (length(client_key) BETWEEN 1 AND 128),
			failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
			locked_until TEXT,
			updated_at TEXT NOT NULL
		)`,
		`INSERT INTO login_rate_limits (client_key, failed_attempts, locked_until, updated_at)
		 VALUES ('203.0.113.25', 2, NULL, '` + formatStoredTime(base) + `')`,
	} {
		if _, err := db.Exec(statement); err != nil {
			_ = db.Close()
			t.Fatalf("prepare legacy schema: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close legacy db: %v", err)
	}

	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open legacy database: %v", err)
	}
	defer st.Close()

	state, err := st.ReserveLoginAttempt(t.Context(), "203.0.113.25", base, 3, time.Minute)
	if err != nil {
		t.Fatalf("ReserveLoginAttempt on migrated database: %v", err)
	}
	if state.FailedAttempts != 2 || state.PendingAttempts != 1 {
		t.Fatalf("reserved state = %+v, want failed=2 pending=1", state)
	}
	if _, err := st.ReserveLoginAttempt(t.Context(), "203.0.113.25", base, 3, time.Minute); !errors.Is(err, ErrLoginBusy) {
		t.Fatalf("second reserve error = %v, want ErrLoginBusy", err)
	}
}
