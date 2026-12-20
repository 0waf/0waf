package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testAdminSessionHash(index int) string {
	return fmt.Sprintf("%064x", index)
}

func seedAdminSession(
	t *testing.T,
	st *Store,
	index int,
	actor string,
	createdAt, expiresAt time.Time,
) string {
	t.Helper()
	hash := testAdminSessionHash(index)
	if err := st.CreateAdminSession(
		context.Background(),
		hash,
		actor,
		createdAt,
		expiresAt,
	); err != nil {
		t.Fatalf("CreateAdminSession(%d): %v", index, err)
	}
	return hash
}

func TestPruneAdminSessionsSemantics(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	nowUTC := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	now := nowUTC.In(time.FixedZone("CST", 8*60*60))

	expiredActive := seedAdminSession(
		t, st, 1, "expired-active",
		nowUTC.Add(-3*time.Hour), nowUTC.Add(-time.Hour),
	)
	expiredRevoked := seedAdminSession(
		t, st, 2, "expired-revoked",
		nowUTC.Add(-4*time.Hour), nowUTC.Add(-2*time.Hour),
	)
	boundaryExpired := seedAdminSession(
		t, st, 3, "boundary-expired",
		nowUTC.Add(-2*time.Hour), nowUTC,
	)
	activeRevoked := seedAdminSession(
		t, st, 4, "active-revoked",
		nowUTC.Add(-time.Hour), nowUTC.Add(2*time.Hour),
	)
	active := seedAdminSession(
		t, st, 5, "active",
		nowUTC.Add(-time.Hour), nowUTC.Add(2*time.Hour),
	)
	boundaryActive := seedAdminSession(
		t, st, 6, "boundary-active",
		nowUTC.Add(-2*time.Hour), nowUTC.Add(time.Nanosecond),
	)

	if changed, err := st.RevokeAdminSession(
		ctx,
		expiredRevoked,
		nowUTC.Add(-3*time.Hour),
	); err != nil || !changed {
		t.Fatalf("RevokeAdminSession(expiredRevoked) = %v, %v; want true, nil", changed, err)
	}
	if changed, err := st.RevokeAdminSession(
		ctx,
		activeRevoked,
		nowUTC.Add(-30*time.Minute),
	); err != nil || !changed {
		t.Fatalf("RevokeAdminSession(activeRevoked) = %v, %v; want true, nil", changed, err)
	}

	// Dry-run must report expired rows without deleting anything.
	count, err := st.CountAdminSessionsToPrune(ctx, now, false)
	if err != nil {
		t.Fatalf("CountAdminSessionsToPrune(false): %v", err)
	}
	if count != 3 {
		t.Fatalf("CountAdminSessionsToPrune(false) = %d, want 3", count)
	}
	for _, hash := range []string{
		expiredActive,
		expiredRevoked,
		boundaryExpired,
		activeRevoked,
		active,
		boundaryActive,
	} {
		if _, err := st.GetAdminSession(ctx, hash); err != nil {
			t.Fatalf("dry-run pruned session %s: %v", hash, err)
		}
	}

	pruned, err := st.PruneAdminSessions(ctx, now, false)
	if err != nil {
		t.Fatalf("PruneAdminSessions(false): %v", err)
	}
	if pruned != 3 {
		t.Fatalf("PruneAdminSessions(false) = %d, want 3", pruned)
	}
	for _, gone := range []string{expiredActive, expiredRevoked, boundaryExpired} {
		if _, err := st.GetAdminSession(ctx, gone); !errors.Is(err, ErrNotFound) {
			t.Fatalf("pruned session %s error = %v, want ErrNotFound", gone, err)
		}
	}
	for _, kept := range []string{activeRevoked, active, boundaryActive} {
		if _, err := st.GetAdminSession(ctx, kept); err != nil {
			t.Fatalf("active session %s was pruned: %v", kept, err)
		}
	}

	pruned, err = st.PruneAdminSessions(ctx, now, false)
	if err != nil {
		t.Fatalf("second PruneAdminSessions(false): %v", err)
	}
	if pruned != 0 {
		t.Fatalf("second PruneAdminSessions(false) = %d, want 0", pruned)
	}

	count, err = st.CountAdminSessionsToPrune(ctx, now, true)
	if err != nil {
		t.Fatalf("CountAdminSessionsToPrune(true): %v", err)
	}
	if count != 1 {
		t.Fatalf("CountAdminSessionsToPrune(true) = %d, want 1", count)
	}
	if _, err := st.GetAdminSession(ctx, activeRevoked); err != nil {
		t.Fatalf("dry-run includeRevoked removed session: %v", err)
	}

	pruned, err = st.PruneAdminSessions(ctx, now, true)
	if err != nil {
		t.Fatalf("PruneAdminSessions(true): %v", err)
	}
	if pruned != 1 {
		t.Fatalf("PruneAdminSessions(true) = %d, want 1", pruned)
	}
	if _, err := st.GetAdminSession(ctx, activeRevoked); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked session error = %v, want ErrNotFound", err)
	}
	for _, kept := range []string{active, boundaryActive} {
		if _, err := st.GetAdminSession(ctx, kept); err != nil {
			t.Fatalf("active session %s was pruned: %v", kept, err)
		}
	}

	pruned, err = st.PruneAdminSessions(ctx, now, true)
	if err != nil {
		t.Fatalf("second PruneAdminSessions(true): %v", err)
	}
	if pruned != 0 {
		t.Fatalf("second PruneAdminSessions(true) = %d, want 0", pruned)
	}
}

func TestRevokeAllAdminSessionsSemantics(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	site := seedTestSite(t, st, "site_01jauthmaint", "auth-maint.example")
	audit, err := st.RecordAudit(ctx, AuditEntry{
		TS:           "2026-12-15T10:00:00Z",
		Actor:        "admin",
		Action:       "auth.login",
		ResourceType: "session",
		Result:       AuditResultSuccess,
	})
	if err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}

	activeA := seedAdminSession(
		t, st, 1, "active-a",
		base.Add(-time.Hour), base.Add(2*time.Hour),
	)
	activeB := seedAdminSession(
		t, st, 2, "active-b",
		base.Add(-2*time.Hour), base.Add(2*time.Hour),
	)
	expiredNotRevoked := seedAdminSession(
		t, st, 3, "expired-c",
		base.Add(-3*time.Hour), base.Add(-time.Hour),
	)
	alreadyRevoked := seedAdminSession(
		t, st, 4, "already-revoked",
		base.Add(-2*time.Hour), base.Add(2*time.Hour),
	)
	originalRevokedAt := base.Add(-30 * time.Minute)
	if changed, err := st.RevokeAdminSession(
		ctx,
		alreadyRevoked,
		originalRevokedAt,
	); err != nil || !changed {
		t.Fatalf("RevokeAdminSession(alreadyRevoked) = %v, %v; want true, nil", changed, err)
	}

	now := base.Add(time.Hour).Add(123456789 * time.Nanosecond).
		In(time.FixedZone("CST", 8*60*60))
	wantRevokedAt := now.UTC()

	count, err := st.CountAdminSessionsToRevoke(ctx)
	if err != nil {
		t.Fatalf("CountAdminSessionsToRevoke: %v", err)
	}
	if count != 3 {
		t.Fatalf("CountAdminSessionsToRevoke = %d, want 3", count)
	}
	for _, hash := range []string{activeA, activeB, expiredNotRevoked} {
		session, err := st.GetAdminSession(ctx, hash)
		if err != nil {
			t.Fatalf("GetAdminSession(%s) after dry-run: %v", hash, err)
		}
		if session.RevokedAt != nil {
			t.Fatalf("dry-run revoked session %s at %s", hash, session.RevokedAt)
		}
	}

	affected, err := st.RevokeAllAdminSessions(ctx, now)
	if err != nil {
		t.Fatalf("RevokeAllAdminSessions: %v", err)
	}
	if affected != 3 {
		t.Fatalf("RevokeAllAdminSessions = %d, want 3", affected)
	}
	for _, hash := range []string{activeA, activeB, expiredNotRevoked} {
		session, err := st.GetAdminSession(ctx, hash)
		if err != nil {
			t.Fatalf("GetAdminSession(%s): %v", hash, err)
		}
		if session.RevokedAt == nil || !session.RevokedAt.Equal(wantRevokedAt) {
			t.Fatalf(
				"session %s revoked_at = %v, want %s",
				hash,
				session.RevokedAt,
				wantRevokedAt,
			)
		}
		var rawRevokedAt string
		if err := st.db.QueryRowContext(
			ctx,
			"SELECT revoked_at FROM admin_sessions WHERE token_hash = ?",
			hash,
		).Scan(&rawRevokedAt); err != nil {
			t.Fatalf("query revoked_at for %s: %v", hash, err)
		}
		if rawRevokedAt != "2026-12-15T13:00:00.123456789Z" {
			t.Fatalf("stored revoked_at for %s = %q, want UTC stored layout", hash, rawRevokedAt)
		}
	}
	if _, err := st.GetActiveAdminSession(ctx, activeA, base); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("revoked active session error = %v, want ErrSessionInvalid", err)
	}
	already, err := st.GetAdminSession(ctx, alreadyRevoked)
	if err != nil {
		t.Fatalf("GetAdminSession(alreadyRevoked): %v", err)
	}
	if already.RevokedAt == nil || !already.RevokedAt.Equal(originalRevokedAt) {
		t.Fatalf(
			"already-revoked timestamp = %v, want %s",
			already.RevokedAt,
			originalRevokedAt,
		)
	}

	affected, err = st.RevokeAllAdminSessions(ctx, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("second RevokeAllAdminSessions: %v", err)
	}
	if affected != 0 {
		t.Fatalf("second RevokeAllAdminSessions = %d, want 0", affected)
	}
	for _, hash := range []string{activeA, activeB, expiredNotRevoked} {
		session, err := st.GetAdminSession(ctx, hash)
		if err != nil {
			t.Fatalf("GetAdminSession(%s) after second revoke: %v", hash, err)
		}
		if session.RevokedAt == nil || !session.RevokedAt.Equal(wantRevokedAt) {
			t.Fatalf("second revoke changed %s revoked_at to %v", hash, session.RevokedAt)
		}
	}

	sites, err := st.ListSites(ctx)
	if err != nil {
		t.Fatalf("ListSites: %v", err)
	}
	if len(sites) != 1 || sites[0] != site {
		t.Fatalf("sites changed by revoke: %+v", sites)
	}
	audits, err := st.QueryAuditLogs(ctx, AuditQuery{Limit: 10})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	if len(audits.AuditLogs) != 1 || audits.AuditLogs[0].ID != audit.ID {
		t.Fatalf("audit logs changed by revoke: %+v", audits.AuditLogs)
	}
}

func TestPruneAdminSessionsRollsBackOnDatabaseFailure(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	first := seedAdminSession(
		t, st, 1, "expired-1",
		base.Add(-3*time.Hour), base.Add(-time.Hour),
	)
	second := seedAdminSession(
		t, st, 2, "expired-2",
		base.Add(-3*time.Hour), base.Add(-time.Hour),
	)
	active := seedAdminSession(
		t, st, 3, "active",
		base.Add(-time.Hour), base.Add(time.Hour),
	)

	if _, err := st.db.ExecContext(ctx, `
		CREATE TRIGGER reject_admin_session_prune
		BEFORE DELETE ON admin_sessions
		WHEN OLD.actor = 'expired-2'
		BEGIN
			SELECT RAISE(ABORT, 'injected admin session prune failure');
		END
	`); err != nil {
		t.Fatalf("create prune failure trigger: %v", err)
	}

	affected, err := st.PruneAdminSessions(ctx, base, false)
	if err == nil || !strings.Contains(err.Error(), "injected admin session prune failure") {
		t.Fatalf("PruneAdminSessions error = %v, want injected failure", err)
	}
	if affected != 0 {
		t.Fatalf("PruneAdminSessions affected = %d, want 0 on failure", affected)
	}
	for _, hash := range []string{first, second, active} {
		if _, err := st.GetAdminSession(ctx, hash); err != nil {
			t.Fatalf("session %s missing after rollback: %v", hash, err)
		}
	}
}

func TestRevokeAllAdminSessionsRollsBackOnDatabaseFailure(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	first := seedAdminSession(
		t, st, 1, "active-1",
		base.Add(-time.Hour), base.Add(time.Hour),
	)
	second := seedAdminSession(
		t, st, 2, "active-2",
		base.Add(-time.Hour), base.Add(time.Hour),
	)

	if _, err := st.db.ExecContext(ctx, `
		CREATE TRIGGER reject_admin_session_revoke
		BEFORE UPDATE ON admin_sessions
		WHEN OLD.actor = 'active-2' AND NEW.revoked_at IS NOT NULL
		BEGIN
			SELECT RAISE(ABORT, 'injected admin session revoke failure');
		END
	`); err != nil {
		t.Fatalf("create revoke failure trigger: %v", err)
	}

	affected, err := st.RevokeAllAdminSessions(ctx, base)
	if err == nil || !strings.Contains(err.Error(), "injected admin session revoke failure") {
		t.Fatalf("RevokeAllAdminSessions error = %v, want injected failure", err)
	}
	if affected != 0 {
		t.Fatalf("RevokeAllAdminSessions affected = %d, want 0 on failure", affected)
	}
	for _, hash := range []string{first, second} {
		session, err := st.GetAdminSession(ctx, hash)
		if err != nil {
			t.Fatalf("GetAdminSession(%s) after rollback: %v", hash, err)
		}
		if session.RevokedAt != nil {
			t.Fatalf("session %s was revoked despite rollback: %s", hash, session.RevokedAt)
		}
	}
	count, err := st.CountAdminSessionsToRevoke(ctx)
	if err != nil {
		t.Fatalf("CountAdminSessionsToRevoke after rollback: %v", err)
	}
	if count != 2 {
		t.Fatalf("CountAdminSessionsToRevoke after rollback = %d, want 2", count)
	}
}
