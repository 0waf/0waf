package store

import (
	"context"
	"fmt"
	"time"
)

const (
	adminSessionExpiredPredicate    = "expires_at <= ?"
	adminSessionRevokedPredicate    = "revoked_at IS NOT NULL"
	countNonRevokedAdminSessionsSQL = `
		SELECT COUNT(*)
		FROM admin_sessions
		WHERE revoked_at IS NULL`
	revokeAllAdminSessionsSQL = `
		UPDATE admin_sessions
		SET revoked_at = ?
		WHERE revoked_at IS NULL`
)

// adminSessionPruneSQL returns the count and delete variants for pruning.
func adminSessionPruneSQL(includeRevoked bool) (string, string) {
	where := adminSessionExpiredPredicate
	if includeRevoked {
		where += " OR " + adminSessionRevokedPredicate
	}
	return "SELECT COUNT(*) FROM admin_sessions WHERE " + where,
		"DELETE FROM admin_sessions WHERE " + where
}

// PruneAdminSessions deletes expired sessions (expires_at <= now) in one
// transaction and returns the number of deleted rows. When includeRevoked is
// true, already-revoked sessions are deleted as well.
func (s *Store) PruneAdminSessions(
	ctx context.Context,
	now time.Time,
	includeRevoked bool,
) (int64, error) {
	_, deleteSQL := adminSessionPruneSQL(includeRevoked)
	result, err := s.db.ExecContext(ctx, deleteSQL, formatStoredTime(now))
	if err != nil {
		return 0, fmt.Errorf("prune admin sessions: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("read pruned admin session count: %w", err)
	}
	return affected, nil
}

// CountAdminSessionsToPrune returns the number of rows PruneAdminSessions
// would delete at now without modifying the database.
func (s *Store) CountAdminSessionsToPrune(
	ctx context.Context,
	now time.Time,
	includeRevoked bool,
) (int64, error) {
	countSQL, _ := adminSessionPruneSQL(includeRevoked)
	var count int64
	if err := s.db.QueryRowContext(ctx, countSQL, formatStoredTime(now)).Scan(&count); err != nil {
		return 0, fmt.Errorf("count admin sessions to prune: %w", err)
	}
	return count, nil
}

// RevokeAllAdminSessions marks every non-revoked session revoked at now in one
// transaction and returns the number of changed rows. Already-revoked rows are
// left unchanged, making the operation idempotent.
func (s *Store) RevokeAllAdminSessions(
	ctx context.Context,
	now time.Time,
) (int64, error) {
	result, err := s.db.ExecContext(ctx, revokeAllAdminSessionsSQL, formatStoredTime(now))
	if err != nil {
		return 0, fmt.Errorf("revoke all admin sessions: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("read revoked admin session count: %w", err)
	}
	return affected, nil
}

// CountAdminSessionsToRevoke returns the number of rows RevokeAllAdminSessions
// would change without modifying the database.
func (s *Store) CountAdminSessionsToRevoke(ctx context.Context) (int64, error) {
	var count int64
	if err := s.db.QueryRowContext(ctx, countNonRevokedAdminSessionsSQL).Scan(&count); err != nil {
		return 0, fmt.Errorf("count admin sessions to revoke: %w", err)
	}
	return count, nil
}
