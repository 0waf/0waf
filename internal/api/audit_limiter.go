package api

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

const (
	defaultAuditNoiseGlobalInterval = 15 * time.Minute
	defaultAuditNoiseClientInterval = time.Minute
	defaultAuditNoiseGlobalBurst    = 1
	defaultAuditNoiseClientBurst    = 1
	maxAuditNoiseClientBuckets      = 2048
)

type auditNoiseBucket struct {
	tokens     int
	last       time.Time
	lastSeen   time.Time
	suppressed uint64
}

// auditNoiseLimiter coalesces unauthenticated login/logout noise into at most
// one audit row per global category interval, plus a client cap. Authenticated
// admin mutations and successful authentication bypass this limiter.
type auditNoiseLimiter struct {
	mu sync.Mutex

	globalInterval time.Duration
	clientInterval time.Duration
	globalBurst    int
	clientBurst    int
	maxClients     int

	global  map[string]*auditNoiseBucket
	clients map[string]*auditNoiseBucket
}

func newAuditNoiseLimiter() *auditNoiseLimiter {
	return newAuditNoiseLimiterWithLimits(
		defaultAuditNoiseGlobalInterval,
		defaultAuditNoiseClientInterval,
		defaultAuditNoiseGlobalBurst,
		defaultAuditNoiseClientBurst,
		maxAuditNoiseClientBuckets,
	)
}

func newAuditNoiseLimiterWithLimits(
	globalInterval, clientInterval time.Duration,
	globalBurst, clientBurst, maxClients int,
) *auditNoiseLimiter {
	if globalInterval <= 0 {
		globalInterval = defaultAuditNoiseGlobalInterval
	}
	if clientInterval <= 0 {
		clientInterval = defaultAuditNoiseClientInterval
	}
	if globalBurst <= 0 {
		globalBurst = defaultAuditNoiseGlobalBurst
	}
	if clientBurst <= 0 {
		clientBurst = defaultAuditNoiseClientBurst
	}
	if maxClients <= 0 {
		maxClients = maxAuditNoiseClientBuckets
	}
	return &auditNoiseLimiter{
		globalInterval: globalInterval,
		clientInterval: clientInterval,
		globalBurst:    globalBurst,
		clientBurst:    clientBurst,
		maxClients:     maxClients,
		global:         make(map[string]*auditNoiseBucket),
		clients:        make(map[string]*auditNoiseBucket),
	}
}

func (l *auditNoiseLimiter) allow(
	category string,
	client string,
	now time.Time,
) (bool, uint64) {
	if l == nil {
		return true, 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	if client == "" {
		client = "unknown"
	}
	if len(client) > 128 {
		sum := sha256.Sum256([]byte(client))
		client = hex.EncodeToString(sum[:16])
	}
	clientKey := category + "\x00" + client

	l.mu.Lock()
	defer l.mu.Unlock()

	global := l.global[category]
	if global == nil {
		global = newAuditNoiseBucket(l.globalBurst, now)
		l.global[category] = global
	}
	clientBucket, exists := l.clients[clientKey]
	if !exists {
		if len(l.clients) >= l.maxClients {
			l.pruneClientsLocked(now)
		}
		clientBucket = newAuditNoiseBucket(l.clientBurst, now)
		l.clients[clientKey] = clientBucket
	}

	if !takeAuditNoiseToken(global, now, l.globalInterval, l.globalBurst) {
		clientBucket.suppressed = saturatingAdd(clientBucket.suppressed, 1)
		clientBucket.lastSeen = now
		return false, 0
	}
	if !takeAuditNoiseToken(clientBucket, now, l.clientInterval, l.clientBurst) {
		clientBucket.suppressed = saturatingAdd(clientBucket.suppressed, 1)
		clientBucket.lastSeen = now
		return false, 0
	}
	suppressed := clientBucket.suppressed
	clientBucket.suppressed = 0
	return true, suppressed
}

func newAuditNoiseBucket(tokens int, now time.Time) *auditNoiseBucket {
	return &auditNoiseBucket{
		tokens:   tokens,
		last:     now,
		lastSeen: now,
	}
}

func takeAuditNoiseToken(
	bucket *auditNoiseBucket,
	now time.Time,
	interval time.Duration,
	maxTokens int,
) bool {
	if now.Before(bucket.last) {
		bucket.last = now
	}
	if elapsed := now.Sub(bucket.last); elapsed >= interval {
		refill := int(elapsed / interval)
		if refill > maxTokens {
			refill = maxTokens
		}
		bucket.tokens += refill
		if bucket.tokens > maxTokens {
			bucket.tokens = maxTokens
		}
		bucket.last = bucket.last.Add(time.Duration(refill) * interval)
	}
	bucket.lastSeen = now
	if bucket.tokens <= 0 {
		return false
	}
	bucket.tokens--
	return true
}

func (l *auditNoiseLimiter) pruneClientsLocked(now time.Time) {
	cutoff := now.Add(-2 * l.clientInterval)
	for key, bucket := range l.clients {
		if !bucket.lastSeen.After(cutoff) {
			delete(l.clients, key)
		}
	}
	if len(l.clients) < l.maxClients {
		return
	}
	var oldestKey string
	var oldest time.Time
	for key, bucket := range l.clients {
		if oldestKey == "" || bucket.lastSeen.Before(oldest) {
			oldestKey = key
			oldest = bucket.lastSeen
		}
	}
	if oldestKey != "" {
		delete(l.clients, oldestKey)
	}
}

func saturatingAdd(value, delta uint64) uint64 {
	const max = ^uint64(0)
	if value > max-delta {
		return max
	}
	return value + delta
}
