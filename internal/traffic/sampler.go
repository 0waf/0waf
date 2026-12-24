package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

const (
	maxTrafficErrorBytes = 240
	failureLogInterval   = 5 * time.Minute
)

// SamplerStore is the storage subset used by Sampler.
type SamplerStore interface {
	GetTrafficSamplerState(context.Context) (store.TrafficSamplerState, error)
	SaveTrafficSamplerState(context.Context, store.TrafficSamplerState) error
	AddTrafficBucket(context.Context, int64, int64, int64, int64, int64, int64) error
	PruneTrafficBuckets(context.Context, int64) (int64, error)
}

// SamplerOptions configures the loopback metrics sampler.
type SamplerOptions struct {
	MetricsURL string
	Store      SamplerStore
	Interval   time.Duration
	Retention  time.Duration
	PruneEvery time.Duration
	HTTPClient *http.Client
	MaxBytes   int64
	Now        func() time.Time
	Logger     *slog.Logger
}

// Sampler periodically reads waf_requests_total from the loopback NGINX
// metrics endpoint, converts monotonic counter deltas into UTC minute
// buckets, and persists bounded sampling health state.
type Sampler struct {
	metricsURL string
	store      SamplerStore
	interval   time.Duration
	retention  time.Duration
	pruneEvery time.Duration
	client     *http.Client
	maxBytes   int64
	now        func() time.Time
	logger     *slog.Logger

	mu             sync.Mutex
	initialized    bool
	baseline       map[string]RequestSeries
	lastPrune      time.Time
	lastFailureLog time.Time
	wasFailing     bool
}

// NewSampler validates the loopback metrics URL and builds a sampler.
func NewSampler(options SamplerOptions) (*Sampler, error) {
	if options.Store == nil {
		return nil, errors.New("traffic sampler store is required")
	}
	if err := deployer.ValidateStatusURL(options.MetricsURL); err != nil {
		return nil, fmt.Errorf("traffic metrics URL: %w", err)
	}
	parsed, err := url.Parse(options.MetricsURL)
	if err != nil {
		return nil, fmt.Errorf("parse traffic metrics URL: %w", err)
	}
	if options.Interval <= 0 {
		options.Interval = DefaultSampleInterval
	}
	if options.Retention <= 0 {
		options.Retention = DefaultRetention
	}
	if options.PruneEvery <= 0 {
		options.PruneEvery = DefaultPruneInterval
	}
	if options.MaxBytes <= 0 {
		options.MaxBytes = DefaultMaxMetricsBytes
	}
	if options.HTTPClient == nil {
		options.HTTPClient = deployer.NewStatusHTTPClient()
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Sampler{
		metricsURL: parsed.String(),
		store:      options.Store,
		interval:   options.Interval,
		retention:  options.Retention,
		pruneEvery: options.PruneEvery,
		client:     options.HTTPClient,
		maxBytes:   options.MaxBytes,
		now:        options.Now,
		logger:     options.Logger,
	}, nil
}

// Run samples immediately and then once per configured interval until ctx is
// canceled.
func (s *Sampler) Run(ctx context.Context) {
	s.sampleOnceLogged(ctx)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sampleOnceLogged(ctx)
		}
	}
}

func (s *Sampler) sampleOnceLogged(ctx context.Context) {
	now := s.now().UTC()
	err := s.SampleOnce(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if s.lastFailureLog.IsZero() || now.Sub(s.lastFailureLog) >= failureLogInterval {
			s.lastFailureLog = now
			s.logger.Warn("traffic metrics sample failed", "error", sanitizeTrafficError(err))
		}
		s.wasFailing = true
		return
	}
	if s.wasFailing {
		s.logger.Info("traffic metrics sample recovered")
		s.wasFailing = false
	}
}

// SampleOnce performs one scrape and updates sampler state/buckets. It is
// safe for direct use in tests and never fabricates missing metrics.
func (s *Sampler) SampleOnce(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	state, err := s.store.GetTrafficSamplerState(ctx)
	if errors.Is(err, store.ErrNotFound) {
		state = store.TrafficSamplerState{}
	} else if err != nil {
		return fmt.Errorf("load traffic sampler state: %w", err)
	}
	state.LastSampleAt = formatSampleTime(now)
	state.UpdatedAt = formatSampleTime(now)

	current, err := s.fetch(ctx)
	if err != nil {
		return s.saveFailure(ctx, state, err)
	}
	if !s.initialized {
		s.baseline = current
		s.initialized = true
		if state.FirstSuccessAt == "" {
			state.FirstSuccessAt = formatSampleTime(now)
		}
		state.LastSuccessAt = formatSampleTime(now)
		state.LastError = ""
		state.ConsecutiveFailures = 0
		if err := s.store.SaveTrafficSamplerState(ctx, state); err != nil {
			return fmt.Errorf("save traffic sampler state: %w", err)
		}
		s.pruneIfDue(ctx, now)
		return nil
	}

	requests, blocked, observed, allowed := counterDeltas(s.baseline, current)
	bucketStart := now.Unix() - (now.Unix() % 60)
	if err := s.store.AddTrafficBucket(
		ctx, bucketStart, requests, blocked, observed, allowed, 1,
	); err != nil {
		return s.saveFailure(ctx, state, fmt.Errorf("persist traffic bucket: %w", err))
	}
	s.baseline = current
	if state.FirstSuccessAt == "" {
		state.FirstSuccessAt = formatSampleTime(now)
	}
	state.LastSuccessAt = formatSampleTime(now)
	state.LastError = ""
	state.ConsecutiveFailures = 0
	if err := s.store.SaveTrafficSamplerState(ctx, state); err != nil {
		return fmt.Errorf("save traffic sampler state: %w", err)
	}
	s.pruneIfDue(ctx, now)
	return nil
}

func (s *Sampler) saveFailure(
	ctx context.Context,
	state store.TrafficSamplerState,
	cause error,
) error {
	state.ConsecutiveFailures++
	state.LastError = sanitizeTrafficError(cause)
	if err := s.store.SaveTrafficSamplerState(ctx, state); err != nil {
		return fmt.Errorf("%v; save traffic sampler failure state: %w", cause, err)
	}
	return cause
}

func (s *Sampler) fetch(ctx context.Context) (map[string]RequestSeries, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.metricsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create traffic metrics request: %w", err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read traffic metrics: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("traffic metrics returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, s.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read traffic metrics body: %w", err)
	}
	if int64(len(body)) > s.maxBytes {
		return nil, fmt.Errorf("traffic metrics body exceeds %d bytes", s.maxBytes)
	}
	return ParseRequestMetrics(body)
}

func (s *Sampler) pruneIfDue(ctx context.Context, now time.Time) {
	if !s.lastPrune.IsZero() && now.Sub(s.lastPrune) < s.pruneEvery {
		return
	}
	s.lastPrune = now
	before := now.Add(-s.retention).Unix()
	if before <= 0 {
		return
	}
	if _, err := s.store.PruneTrafficBuckets(ctx, before); err != nil {
		s.logger.Warn("prune traffic buckets failed", "error", sanitizeTrafficError(err))
	}
}

func counterDeltas(
	previous map[string]RequestSeries,
	current map[string]RequestSeries,
) (requests, blocked, observed, allowed int64) {
	for key, cur := range current {
		var delta int64
		prev, exists := previous[key]
		if !exists || cur.Value < prev.Value {
			// A new series or a counter reset contributes its full current
			// value; the latter can occur after an NGINX/container restart.
			delta = cur.Value
		} else {
			delta = cur.Value - prev.Value
		}
		switch cur.Action {
		case actionBlock:
			blocked = addSaturating(blocked, delta)
			requests = addSaturating(requests, delta)
		case actionObserve:
			observed = addSaturating(observed, delta)
			requests = addSaturating(requests, delta)
		case actionAllow:
			allowed = addSaturating(allowed, delta)
			requests = addSaturating(requests, delta)
		}
	}
	return requests, blocked, observed, allowed
}

func addSaturating(left, right int64) int64 {
	if right <= 0 {
		return left
	}
	const maxInt64 = int64(^uint64(0) >> 1)
	if left > maxInt64-right {
		return maxInt64
	}
	return left + right
}

func formatSampleTime(at time.Time) string {
	return at.UTC().Format(time.RFC3339Nano)
}

func sanitizeTrafficError(err error) string {
	if err == nil {
		return ""
	}
	text := strings.TrimSpace(syslogfwd.SanitizeText(err.Error(), maxTrafficErrorBytes))
	if text == "" {
		return "traffic sample failed"
	}
	return text
}
