package api

import (
	"context"
	"time"

	"github.com/0waf/0waf/internal/store"
)

const (
	auditMaintenanceInterval = time.Minute
	auditAlertInterval       = 10 * time.Minute
)

// MaintainAuditLogs applies the configured retention window and row cap. It is
// safe to call concurrently with normal audit inserts: pruning runs in a
// single SQLite transaction and restores the delete immutability trigger guard
// before commit.
func (a *API) MaintainAuditLogs(ctx context.Context) (store.AuditPruneResult, error) {
	now := a.now().UTC()
	cutoff := now.AddDate(0, 0, -a.audit.retentionDays)
	result, err := a.store.PruneAuditLogs(ctx, cutoff, a.audit.maxRows)
	if err != nil {
		a.logger.Error("audit log retention maintenance failed", "error", err)
		return store.AuditPruneResult{}, err
	}
	if result.DeletedExpired > 0 || result.DeletedOverflow > 0 {
		a.warnAuditRetention(now, "audit log retention pruned rows",
			"deleted_expired", result.DeletedExpired,
			"deleted_overflow", result.DeletedOverflow,
			"remaining", result.Remaining,
			"max_rows", a.audit.maxRows,
			"retention_days", a.audit.retentionDays,
		)
	} else if result.Remaining >= int64(a.audit.maxRows) {
		a.warnAuditRetention(now, "audit log row cap reached",
			"remaining", result.Remaining,
			"max_rows", a.audit.maxRows,
		)
	}
	return result, nil
}

func (a *API) warnAuditRetention(now time.Time, message string, args ...any) {
	a.audit.mu.Lock()
	if !a.audit.lastAlert.IsZero() && now.Sub(a.audit.lastAlert) < auditAlertInterval {
		a.audit.mu.Unlock()
		return
	}
	a.audit.lastAlert = now
	a.audit.mu.Unlock()
	a.logger.Warn(message, args...)
}

// RunAuditMaintenance prunes audit rows immediately and then periodically
// until ctx is canceled.
func (a *API) RunAuditMaintenance(ctx context.Context) {
	_, _ = a.MaintainAuditLogs(ctx)
	ticker := time.NewTicker(auditMaintenanceInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = a.MaintainAuditLogs(ctx)
		}
	}
}
