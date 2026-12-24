package banadmin

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/ban"
)

const (
	defaultSyncInterval = time.Second
	snapshotPageLimit   = 500
	maxSnapshotPages    = 1000
)

// Options configures the control-plane ban sync service.
type Options struct {
	Store      *store.Store
	SocketPath string
	StatePath  string
	Interval   time.Duration
	Logger     *slog.Logger
	Now        func() time.Time
	// AllowedServerUIDs and MasterPIDFile configure server identity
	// verification for the ban admin socket client.
	AllowedServerUIDs []uint32
	MasterPIDFile     string
}

// Service coordinates control-plane persistence with the NGINX ban shared
// memory through the local admin socket.
type Service struct {
	store       *store.Store
	client      *Client
	statePath   string
	interval    time.Duration
	logger      *slog.Logger
	now         func() time.Time
	mu          sync.Mutex
	lastManual  [32]byte
	lastPolicy  [32]byte
	hasManual   bool
	hasPolicy   bool
	lastRev     uint64
	lastEpoch   uint64
	lastPullRev uint64
}

func New(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("banadmin: store is required")
	}
	if opts.Interval <= 0 {
		opts.Interval = defaultSyncInterval
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(discardWriter{}, nil))
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Service{
		store:     opts.Store,
		statePath: opts.StatePath,
		interval:  opts.Interval,
		logger:    opts.Logger,
		now:       opts.Now,
	}
	if opts.SocketPath != "" {
		s.client = NewClientWithOptions(opts.SocketPath, ClientOptions{
			AllowedServerUIDs: opts.AllowedServerUIDs,
			MasterPIDFile:     opts.MasterPIDFile,
		})
	}
	return s, nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// Configured reports whether a data-plane admin socket is configured.
func (s *Service) Configured() bool {
	return s != nil && s.client != nil
}

// Run reconciles with the data plane periodically until ctx is cancelled.
func (s *Service) Run(ctx context.Context) {
	if !s.Configured() {
		return
	}
	s.mu.Lock()
	if err := s.reconcileLocked(ctx); err != nil {
		s.logger.Warn("ban initial reconcile failed", "error", err)
	}
	s.mu.Unlock()

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			err := s.syncLocked(ctx)
			if err == nil {
				ticks++
				if ticks%60 == 0 {
					err = s.purgeLocked(ctx)
				}
			}
			s.mu.Unlock()
			if err != nil {
				s.logger.Warn("ban sync failed", "error", err)
			}
		}
	}
}

func (s *Service) purgeLocked(ctx context.Context) error {
	today := s.now().UTC().Add(time.Duration(dayOffsetSeconds) * time.Second).Format("2006-01-02")
	keepFrom, err := time.Parse("2006-01-02", today)
	if err != nil {
		return err
	}
	cutoff := keepFrom.AddDate(0, 0, -2).Format("2006-01-02")
	_, err = s.store.PurgeBanRuntimeStatesBefore(ctx, cutoff)
	return err
}

func filterActiveRules(rules []ban.Rule, now time.Time) []ban.Rule {
	out := make([]ban.Rule, 0, len(rules))
	for _, rule := range rules {
		if rule.Enabled && !rule.IsExpired(now) {
			out = append(out, rule)
		}
	}
	return out
}

func hashBytes(data []byte) [32]byte {
	return sha256.Sum256(data)
}

func (s *Service) loadState(ctx context.Context) ([]ban.Rule, ban.Policy, []ban.RuntimeState, error) {
	allRules, err := s.store.ListBanRules(ctx)
	if err != nil {
		return nil, ban.Policy{}, nil, err
	}
	policy, err := s.store.GetBanPolicy(ctx)
	if err != nil {
		return nil, ban.Policy{}, nil, err
	}
	states, err := s.store.ListBanRuntimeStates(ctx)
	if err != nil {
		return nil, ban.Policy{}, nil, err
	}
	rules := filterActiveRules(allRules, s.now())
	return rules, policy, states, nil
}

func (s *Service) pushManualLocked(ctx context.Context, rules []ban.Rule) error {
	body, err := EncodeManualSection(rules)
	if err != nil {
		return err
	}
	revision, _, err := s.client.Call(ctx, OpReplaceManualRules, body)
	if err != nil {
		return err
	}
	s.lastManual = hashBytes(body)
	s.hasManual = true
	s.lastRev = revision
	return nil
}

func (s *Service) pushPolicyLocked(ctx context.Context, policy ban.Policy) error {
	body, err := EncodePolicy(policy)
	if err != nil {
		return err
	}
	revision, _, err := s.client.Call(ctx, OpReplaceAutoPolicy, body)
	if err != nil {
		return err
	}
	s.lastPolicy = hashBytes(body)
	s.hasPolicy = true
	s.lastRev = revision
	return nil
}

// PushManualRules sends the supplied manual snapshot without persisting it.
func (s *Service) PushManualRules(ctx context.Context, rules []ban.Rule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Configured() {
		return errors.New("ban admin socket is not configured")
	}
	filtered := filterActiveRules(rules, s.now())
	return s.pushManualLocked(ctx, filtered)
}

// PushPolicy sends the global policy without persisting it.
func (s *Service) PushPolicy(ctx context.Context, policy ban.Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Configured() {
		return errors.New("ban admin socket is not configured")
	}
	return s.pushPolicyLocked(ctx, policy)
}

func (s *Service) pushRuntimeStatesLocked(ctx context.Context, states []ban.RuntimeState) error {
	body, err := EncodeStateSection(states)
	if err != nil {
		return err
	}
	revision, _, err := s.client.Call(ctx, OpRestoreRuntimeState, body)
	if err != nil {
		return err
	}
	s.lastRev = revision
	s.lastPullRev = 0
	return nil
}

func (s *Service) siteMapLocked(ctx context.Context) (map[uint64]string, error) {
	sites, err := s.store.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[uint64]string, len(sites))
	for _, site := range sites {
		out[SiteHash(site.ID)] = site.ID
	}
	return out, nil
}

func (s *Service) pullStatesLocked(ctx context.Context, revision uint64) ([]ban.RuntimeState, error) {
	sites, err := s.siteMapLocked(ctx)
	if err != nil {
		return nil, err
	}
	states := make([]ban.RuntimeState, 0)
	var cursor uint32
	for page := 0; page < maxSnapshotPages; page++ {
		result, _, err := s.client.SnapshotState(ctx, cursor, snapshotPageLimit)
		if err != nil {
			return nil, err
		}
		for _, entry := range result.Entries {
			state := ban.RuntimeState{
				Scope:                 entry.Scope,
				IP:                    entry.IP,
				Family:                int(entry.Family),
				DayKey:                ban.DayKeyFromUnixDays(int64(entry.DayKeyDays)),
				DailyBanCount:         int(entry.DailyBanCount),
				TierIndex:             int(entry.TierIndex),
				BanUntilSec:           int64(entry.BanUntilSec),
				OffenseWindowStartSec: int64(entry.OffenseWindowStartSec),
				OffenseCount:          int(entry.OffenseCount),
				LastTriggerSec:        int64(entry.LastTriggerSec),
			}
			if entry.Scope == ban.ScopeGlobal {
				state.SiteID = ""
			} else {
				siteID, ok := sites[entry.SiteHash]
				if !ok {
					// Site was deleted; drop the stale runtime entry.
					continue
				}
				state.SiteID = siteID
			}
			states = append(states, state)
		}
		if result.Next == 0 || result.Next <= cursor {
			break
		}
		cursor = result.Next
	}
	s.lastPullRev = revision
	return states, nil
}

func (s *Service) writeStateFileLocked(ctx context.Context) error {
	rules, policy, states, err := s.loadState(ctx)
	if err != nil {
		return err
	}
	data, err := EncodeSnapshotFile(rules, policy, states)
	if err != nil {
		return err
	}
	return WriteStateFile(s.statePath, data)
}

// WriteStateFile materializes the current SQLite state for cold starts.
func (s *Service) WriteStateFile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeStateFileLocked(ctx)
}

func (s *Service) syncLocked(ctx context.Context) error {
	if !s.Configured() {
		return nil
	}
	rules, policy, persisted, err := s.loadState(ctx)
	if err != nil {
		return err
	}
	stats, err := s.client.Hello(ctx)
	if err != nil {
		return err
	}
	if s.lastEpoch != 0 && stats.ZoneEpoch != s.lastEpoch {
		if err := s.pushManualLocked(ctx, rules); err != nil {
			return err
		}
		if err := s.pushPolicyLocked(ctx, policy); err != nil {
			return err
		}
		if policy.Enabled {
			if err := s.pushRuntimeStatesLocked(ctx, persisted); err != nil {
				return err
			}
		}
		s.lastEpoch = stats.ZoneEpoch
		s.lastPullRev = 0
		return s.writeStateFileLocked(ctx)
	}
	s.lastEpoch = stats.ZoneEpoch
	dirty := false
	manualBody, err := EncodeManualSection(rules)
	if err != nil {
		return err
	}
	manualHash := hashBytes(manualBody)
	if !s.hasManual || manualHash != s.lastManual {
		if err := s.pushManualLocked(ctx, rules); err != nil {
			return err
		}
		dirty = true
	}
	policyBody, err := EncodePolicy(policy)
	if err != nil {
		return err
	}
	policyHash := hashBytes(policyBody)
	if !s.hasPolicy || policyHash != s.lastPolicy {
		if err := s.pushPolicyLocked(ctx, policy); err != nil {
			return err
		}
		dirty = true
	}
	if dirty || stats.Revision != s.lastPullRev {
		states, err := s.pullStatesLocked(ctx, stats.Revision)
		if err != nil {
			return err
		}
		if err := s.store.ReplaceBanRuntimeStates(ctx, states); err != nil {
			return err
		}
		s.lastRev = stats.Revision
		if err := s.writeStateFileLocked(ctx); err != nil {
			return err
		}
	} else if s.statePath != "" {
		if _, err := os.Stat(s.statePath); err != nil {
			if err := s.writeStateFileLocked(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) reconcileLocked(ctx context.Context) error {
	if !s.Configured() {
		return nil
	}
	rules, policy, states, err := s.loadState(ctx)
	if err != nil {
		return err
	}
	if !policy.Enabled {
		if err := s.store.ClearBanRuntimeStates(ctx); err != nil {
			return err
		}
		states = nil
	}
	if err := s.pushManualLocked(ctx, rules); err != nil {
		return err
	}
	if err := s.pushPolicyLocked(ctx, policy); err != nil {
		return err
	}
	if policy.Enabled {
		if err := s.pushRuntimeStatesLocked(ctx, states); err != nil {
			return err
		}
	}
	if err := s.writeStateFileLocked(ctx); err != nil {
		return err
	}
	stats, err := s.client.Hello(ctx)
	if err == nil {
		s.lastEpoch = stats.ZoneEpoch
		s.lastPullRev = 0
	}
	return nil
}

// Reconcile pushes the complete control-plane state to the module.
func (s *Service) Reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reconcileLocked(ctx)
}

// SnapshotAndPersist pulls the runtime snapshot, updates SQLite, and writes
// the durable state file.
func (s *Service) SnapshotAndPersist(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Configured() {
		return nil
	}
	stats, err := s.client.Hello(ctx)
	if err != nil {
		return err
	}
	states, err := s.pullStatesLocked(ctx, stats.Revision)
	if err != nil {
		return err
	}
	if err := s.store.ReplaceBanRuntimeStates(ctx, states); err != nil {
		return err
	}
	s.lastEpoch = stats.ZoneEpoch
	return s.writeStateFileLocked(ctx)
}

// SnapshotForReload flushes runtime state before an NGINX reload.
func (s *Service) SnapshotForReload(ctx context.Context) error {
	return s.SnapshotAndPersist(ctx)
}

// ReconcileAfterReload pushes configuration again if the shared zone was
// recreated, without clobbering runtime bans already seeded from the file.
func (s *Service) ReconcileAfterReload(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Configured() {
		return nil
	}
	stats, err := s.client.Hello(ctx)
	if err != nil {
		return err
	}
	if s.lastEpoch != 0 && stats.ZoneEpoch != s.lastEpoch {
		rules, policy, _, err := s.loadState(ctx)
		if err != nil {
			return err
		}
		if err := s.pushManualLocked(ctx, rules); err != nil {
			return err
		}
		if err := s.pushPolicyLocked(ctx, policy); err != nil {
			return err
		}
		s.lastPullRev = 0
	}
	s.lastEpoch = stats.ZoneEpoch
	return nil
}

// SiteDeleted pushes the updated manual snapshot and removes site runtime
// bans after a site has been deleted.
func (s *Service) SiteDeleted(ctx context.Context, siteID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Configured() {
		return nil
	}
	rules, _, _, err := s.loadState(ctx)
	if err != nil {
		return err
	}
	if err := s.pushManualLocked(ctx, rules); err != nil {
		return err
	}
	if err := s.client.ClearSiteBans(ctx, siteID); err != nil && !isNotFound(err) {
		return err
	}
	return s.writeStateFileLocked(ctx)
}

// UnbanAuto removes one automatic ban from the data plane and SQLite.
func (s *Service) UnbanAuto(ctx context.Context, scope ban.Scope, siteID, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Configured() {
		return errors.New("ban admin socket is not configured")
	}
	if err := s.client.RemoveAutoBan(ctx, scope, siteID, ip); err != nil && !isNotFound(err) {
		return err
	}
	normalized, family, err := ban.NormalizeIP(ip)
	if err != nil {
		return err
	}
	if scope == ban.ScopeGlobal {
		siteID = ""
	}
	if err := s.store.DeleteBanRuntimeState(ctx, scope, siteID, normalized, family); err != nil {
		return err
	}
	return s.writeStateFileLocked(ctx)
}

// ListActive returns one page of active runtime entries.
func (s *Service) ListActive(
	ctx context.Context,
	scope ban.Scope,
	siteHash uint64,
	cursor, limit uint32,
	activeOnly bool,
) (SnapshotPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Configured() {
		return SnapshotPage{}, errors.New("ban admin socket is not configured")
	}
	page, revision, err := s.client.List(ctx, activeOnly, scope, siteHash, cursor, limit)
	if err != nil {
		return SnapshotPage{}, err
	}
	if revision != s.lastPullRev && revision != 0 {
		s.lastRev = revision
	}
	return page, nil
}

// Status returns the current data-plane ban stats.
func (s *Service) Status(ctx context.Context) (Stats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Configured() {
		return Stats{}, errors.New("ban admin socket is not configured")
	}
	return s.client.Hello(ctx)
}

func isNotFound(err error) bool {
	var statusErr *StatusError
	return errors.As(err, &statusErr) && statusErr.Status == StatusNotFound
}
