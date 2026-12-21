package api

import (
	"sync"
	"time"
)

const (
	certificateAPIKeyMaxFailures       = 5
	certificateAPIKeyFailureWindow     = time.Minute
	certificateAPIKeyLockout           = 5 * time.Minute
	certificateAPIKeyGlobalMaxFailures = 300
	certificateAPIKeyMaxTrackedClients = 2048
)

type certificateAPIKeyClientState struct {
	windowStart  time.Time
	failures     int
	blockedUntil time.Time
}

// certificateAPIKeyLimiter is an in-memory brute-force guard for external
// certificate API keys. Lockout expires automatically, so a lost caller key or
// spoofed source address cannot permanently lock the administrator out.
type certificateAPIKeyLimiter struct {
	mu sync.Mutex

	maxFailures    int
	failureWindow  time.Duration
	lockout        time.Duration
	globalMax      int
	maxClients     int
	globalWindow   time.Time
	globalFailures int
	clients        map[string]*certificateAPIKeyClientState
}

func newCertificateAPIKeyLimiter() *certificateAPIKeyLimiter {
	return newCertificateAPIKeyLimiterWithLimits(
		certificateAPIKeyMaxFailures,
		certificateAPIKeyFailureWindow,
		certificateAPIKeyLockout,
		certificateAPIKeyGlobalMaxFailures,
		certificateAPIKeyMaxTrackedClients,
	)
}

func newCertificateAPIKeyLimiterWithLimits(
	maxFailures int,
	failureWindow time.Duration,
	lockout time.Duration,
	globalMax int,
	maxClients int,
) *certificateAPIKeyLimiter {
	if maxFailures <= 0 {
		maxFailures = certificateAPIKeyMaxFailures
	}
	if failureWindow <= 0 {
		failureWindow = certificateAPIKeyFailureWindow
	}
	if lockout <= 0 {
		lockout = certificateAPIKeyLockout
	}
	if globalMax <= 0 {
		globalMax = certificateAPIKeyGlobalMaxFailures
	}
	if maxClients <= 0 {
		maxClients = certificateAPIKeyMaxTrackedClients
	}
	return &certificateAPIKeyLimiter{
		maxFailures:   maxFailures,
		failureWindow: failureWindow,
		lockout:       lockout,
		globalMax:     globalMax,
		maxClients:    maxClients,
		clients:       make(map[string]*certificateAPIKeyClientState),
	}
}

func (l *certificateAPIKeyLimiter) allow(
	client string,
	now time.Time,
) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	if client == "" {
		client = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	l.resetGlobalLocked(now)
	if l.globalFailures >= l.globalMax {
		retry := l.failureWindow - now.Sub(l.globalWindow)
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	state := l.clients[client]
	if state == nil {
		if len(l.clients) >= l.maxClients {
			l.pruneClientsLocked(now)
		}
		return true, 0
	}
	if state.blockedUntil.After(now) {
		return false, state.blockedUntil.Sub(now)
	}
	if !state.blockedUntil.IsZero() {
		delete(l.clients, client)
		return true, 0
	}
	if now.Sub(state.windowStart) >= l.failureWindow {
		delete(l.clients, client)
	}
	return true, 0
}

func (l *certificateAPIKeyLimiter) recordFailure(
	client string,
	now time.Time,
) (locked bool, retryAfter time.Duration) {
	if l == nil {
		return false, 0
	}
	if client == "" {
		client = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	l.resetGlobalLocked(now)
	l.globalFailures++
	state := l.clients[client]
	if state == nil {
		if len(l.clients) >= l.maxClients {
			l.pruneClientsLocked(now)
		}
		state = &certificateAPIKeyClientState{windowStart: now}
		l.clients[client] = state
	}
	if now.Sub(state.windowStart) >= l.failureWindow {
		state.windowStart = now
		state.failures = 0
	}
	state.failures++
	if state.failures >= l.maxFailures {
		state.failures = 0
		state.windowStart = now
		state.blockedUntil = now.Add(l.lockout)
		return true, l.lockout
	}
	return false, 0
}

func (l *certificateAPIKeyLimiter) recordSuccess(client string) {
	if l == nil {
		return
	}
	if client == "" {
		client = "unknown"
	}
	l.mu.Lock()
	delete(l.clients, client)
	l.mu.Unlock()
}

func (l *certificateAPIKeyLimiter) resetGlobalLocked(now time.Time) {
	if l.globalWindow.IsZero() || now.Sub(l.globalWindow) >= l.failureWindow {
		l.globalWindow = now
		l.globalFailures = 0
	}
}

func (l *certificateAPIKeyLimiter) pruneClientsLocked(now time.Time) {
	for client, state := range l.clients {
		if !state.blockedUntil.After(now) &&
			now.Sub(state.windowStart) >= l.failureWindow {
			delete(l.clients, client)
		}
	}
	if len(l.clients) < l.maxClients {
		return
	}
	var oldestClient string
	var oldest time.Time
	for client, state := range l.clients {
		if oldestClient == "" || state.windowStart.Before(oldest) {
			oldestClient = client
			oldest = state.windowStart
		}
	}
	if oldestClient != "" {
		delete(l.clients, oldestClient)
	}
}
