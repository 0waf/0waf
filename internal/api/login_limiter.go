package api

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
)

const (
	defaultMaxConcurrentKDF           = 2
	defaultMaxConcurrentKDFPerClient  = 1
	defaultMaxConcurrentKDFPerAccount = 1
)

// passwordVerifier is the Argon2id verification boundary. Tests replace it to
// observe concurrency without allocating production-sized Argon2id buffers.
type passwordVerifier func(encoded, password string) (bool, error)

// loginKDFLimiter bounds concurrent password KDF executions globally and per
// client/account. Acquisition is non-blocking: callers that cannot obtain a
// permit return a fast 503 instead of piling up waiting goroutines.
type loginKDFLimiter struct {
	mu sync.Mutex

	maxGlobal     int
	maxPerClient  int
	maxPerAccount int

	global    int
	byClient  map[string]int
	byAccount map[string]int
}

func newLoginKDFLimiter(maxGlobal, maxPerClient, maxPerAccount int) *loginKDFLimiter {
	if maxGlobal <= 0 {
		maxGlobal = defaultMaxConcurrentKDF
	}
	if maxPerClient <= 0 {
		maxPerClient = defaultMaxConcurrentKDFPerClient
	}
	if maxPerAccount <= 0 {
		maxPerAccount = defaultMaxConcurrentKDFPerAccount
	}
	return &loginKDFLimiter{
		maxGlobal:     maxGlobal,
		maxPerClient:  maxPerClient,
		maxPerAccount: maxPerAccount,
		byClient:      make(map[string]int),
		byAccount:     make(map[string]int),
	}
}

type loginKDFPermit struct {
	limiter    *loginKDFLimiter
	clientKey  string
	accountKey string
	released   bool
}

func (l *loginKDFLimiter) tryAcquire(clientKey, accountKey string) (*loginKDFPermit, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.global >= l.maxGlobal {
		return nil, false
	}
	if l.byClient[clientKey] >= l.maxPerClient {
		return nil, false
	}
	if l.byAccount[accountKey] >= l.maxPerAccount {
		return nil, false
	}

	l.global++
	l.byClient[clientKey]++
	l.byAccount[accountKey]++
	return &loginKDFPermit{
		limiter:    l,
		clientKey:  clientKey,
		accountKey: accountKey,
	}, true
}

func (p *loginKDFPermit) release() {
	if p == nil || p.limiter == nil {
		return
	}
	l := p.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	if p.released {
		return
	}
	p.released = true

	if l.global > 0 {
		l.global--
	}
	if count := l.byClient[p.clientKey]; count <= 1 {
		delete(l.byClient, p.clientKey)
	} else {
		l.byClient[p.clientKey] = count - 1
	}
	if count := l.byAccount[p.accountKey]; count <= 1 {
		delete(l.byAccount, p.accountKey)
	} else {
		l.byAccount[p.accountKey] = count - 1
	}
}

// loginAccountKey bounds limiter map key size and avoids retaining raw
// usernames in memory.
func loginAccountKey(username string) string {
	normalized := strings.ToLower(strings.TrimSpace(username))
	if normalized == "" {
		return "empty"
	}
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}
