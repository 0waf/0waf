package syslogfwd

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	initialReconnectBackoff = time.Second
	maxReconnectBackoff     = 30 * time.Second
)

type counters struct {
	sent                [laneCount]atomic.Uint64
	failed              [laneCount]atomic.Uint64
	queueDropped        [laneCount]atomic.Uint64
	oversized           [laneCount]atomic.Uint64
	reconnects          atomic.Uint64
	ingestRejected      atomic.Uint64
	configChangeDropped atomic.Uint64
}

type laneQueue struct {
	items [][]byte
	head  int
	bytes int64
}

func (q *laneQueue) count() int {
	return len(q.items) - q.head
}

func (q *laneQueue) pop() []byte {
	item := q.items[q.head]
	q.items[q.head] = nil
	q.head++
	q.bytes -= int64(len(item))
	if q.head == len(q.items) {
		q.items = nil
		q.head = 0
	} else if q.head > 64 && q.head > len(q.items)/2 {
		q.items = append([][]byte(nil), q.items[q.head:]...)
		q.head = 0
	}
	return item
}

func (q *laneQueue) push(item []byte, capacity int, maxBytes int64) (dropped uint64) {
	for q.count() >= capacity || (q.bytes+int64(len(item)) > maxBytes && q.count() > 0) {
		if q.count() == 0 {
			break
		}
		q.pop()
		dropped++
	}
	q.items = append(q.items, item)
	q.bytes += int64(len(item))
	return dropped
}

func (q *laneQueue) clear() (dropped uint64) {
	dropped = uint64(q.count())
	q.items = nil
	q.head = 0
	q.bytes = 0
	return dropped
}

type forwarder struct {
	rt       transportRuntime
	counters *counters
	logger   *slog.Logger
	onError  func(string)

	initialBackoff time.Duration
	maxBackoff     time.Duration

	ctx    context.Context
	cancel context.CancelFunc

	mu            sync.Mutex
	lanes         [laneCount]laneQueue
	rr            laneIndex
	conn          net.Conn
	stopping      bool
	drainDeadline time.Time

	connected atomic.Bool
	wakeCh    chan struct{}
	stopCh    chan struct{}
	doneCh    chan struct{}
	stopOnce  sync.Once
}

func newForwarder(
	rt transportRuntime,
	counters *counters,
	logger *slog.Logger,
	onError func(string),
) *forwarder {
	return newForwarderWithBackoff(
		rt,
		counters,
		logger,
		onError,
		initialReconnectBackoff,
		maxReconnectBackoff,
	)
}

func newForwarderWithBackoff(
	rt transportRuntime,
	counters *counters,
	logger *slog.Logger,
	onError func(string),
	initialBackoff time.Duration,
	maxBackoff time.Duration,
) *forwarder {
	ctx, cancel := context.WithCancel(context.Background())
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if initialBackoff <= 0 {
		initialBackoff = initialReconnectBackoff
	}
	if maxBackoff < initialBackoff {
		maxBackoff = initialBackoff
	}
	f := &forwarder{
		rt:             rt,
		counters:       counters,
		logger:         logger,
		onError:        onError,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		ctx:            ctx,
		cancel:         cancel,
		wakeCh:         make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
	}
	go f.run()
	return f
}

func (f *forwarder) signal() {
	select {
	case f.wakeCh <- struct{}{}:
	default:
	}
}

func (f *forwarder) enqueue(idx laneIndex, payload []byte) bool {
	f.mu.Lock()
	if f.stopping {
		f.mu.Unlock()
		return false
	}
	dropped := f.lanes[idx].push(
		payload,
		f.rt.cfg.QueueCapacity,
		f.rt.cfg.QueueMaxBytes,
	)
	f.mu.Unlock()
	if dropped > 0 {
		f.counters.queueDropped[idx].Add(dropped)
	}
	f.signal()
	return true
}

func (f *forwarder) popNext() (laneIndex, []byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for offset := 0; offset < int(laneCount); offset++ {
		idx := laneIndex((int(f.rr) + offset) % int(laneCount))
		if f.lanes[idx].count() == 0 {
			continue
		}
		payload := f.lanes[idx].pop()
		f.rr = laneIndex((int(idx) + 1) % int(laneCount))
		return idx, payload, true
	}
	return 0, nil, false
}

func (f *forwarder) hasPending() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.lanes {
		if f.lanes[i].count() > 0 {
			return true
		}
	}
	return false
}

func (f *forwarder) stopState() (stopping bool, deadline time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopping, f.drainDeadline
}

func (f *forwarder) setConn(conn net.Conn) {
	f.mu.Lock()
	f.conn = conn
	f.mu.Unlock()
}

func (f *forwarder) closeConn() {
	f.mu.Lock()
	conn := f.conn
	f.conn = nil
	f.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	f.connected.Store(false)
}

func (f *forwarder) dropRemaining() uint64 {
	f.mu.Lock()
	var dropped uint64
	for i := range f.lanes {
		dropped += f.lanes[i].clear()
	}
	f.mu.Unlock()
	if dropped > 0 {
		f.counters.configChangeDropped.Add(dropped)
	}
	return dropped
}

func (f *forwarder) stop(drain time.Duration) {
	f.stopOnce.Do(func() {
		if drain < 0 {
			drain = 0
		}
		f.mu.Lock()
		f.stopping = true
		f.drainDeadline = time.Now().Add(drain)
		f.mu.Unlock()
		close(f.stopCh)
		f.signal()
		var timer *time.Timer
		if drain > 0 {
			timer = time.AfterFunc(drain, func() {
				f.cancel()
				f.closeConn()
			})
		} else {
			f.cancel()
			f.closeConn()
		}
		<-f.doneCh
		if timer != nil {
			timer.Stop()
		}
	})
	<-f.doneCh
}

func (f *forwarder) run() {
	defer close(f.doneCh)
	defer f.closeConn()

	var conn net.Conn
	var nextAttempt time.Time
	backoff := f.initialBackoff
	everConnected := false

	closeCurrent := func() {
		if conn != nil {
			_ = conn.Close()
			conn = nil
		}
		f.setConn(nil)
		f.connected.Store(false)
	}

	for {
		stopping, deadline := f.stopState()
		if stopping {
			if f.ctx.Err() != nil || time.Now().After(deadline) || conn == nil {
				f.dropRemaining()
				return
			}
			if !f.hasPending() {
				return
			}
		}

		if conn == nil {
			now := time.Now()
			if !nextAttempt.IsZero() && now.Before(nextAttempt) {
				wait := time.Until(nextAttempt)
				if stopping {
					if remaining := time.Until(deadline); remaining < wait {
						wait = remaining
					}
					if wait <= 0 {
						f.dropRemaining()
						return
					}
				}
				if !f.waitForBackoff(wait) {
					f.dropRemaining()
					return
				}
				continue
			}

			dialTimeout := f.rt.timeout
			if stopping {
				if remaining := time.Until(deadline); remaining < dialTimeout {
					dialTimeout = remaining
				}
				if dialTimeout <= 0 {
					f.dropRemaining()
					return
				}
			}
			dialCtx, cancel := context.WithTimeout(f.ctx, dialTimeout)
			connAttempt, err := dialSyslog(dialCtx, f.rt)
			cancel()
			if err != nil {
				if stopping {
					f.dropRemaining()
					return
				}
				f.reportError(err)
				nextAttempt = time.Now().Add(withJitter(backoff))
				backoff = nextBackoff(backoff, f.maxBackoff)
				continue
			}
			conn = connAttempt
			f.setConn(conn)
			f.connected.Store(true)
			if everConnected {
				f.counters.reconnects.Add(1)
			}
			everConnected = true
			backoff = f.initialBackoff
			nextAttempt = time.Time{}
		}

		idx, payload, ok := f.popNext()
		if !ok {
			if stopping {
				return
			}
			select {
			case <-f.wakeCh:
			case <-f.stopCh:
			case <-f.ctx.Done():
			}
			continue
		}

		timeout := f.rt.timeout
		if stopping {
			if remaining := time.Until(deadline); remaining < timeout {
				timeout = remaining
			}
			if timeout <= 0 {
				f.dropRemaining()
				return
			}
		}
		if err := writeSyslogMessage(
			conn,
			f.rt.cfg.Transport,
			payload,
			timeout,
		); err != nil {
			f.counters.failed[idx].Add(1)
			f.reportError(err)
			closeCurrent()
			if stopping {
				f.dropRemaining()
				return
			}
			nextAttempt = time.Now().Add(withJitter(backoff))
			backoff = nextBackoff(backoff, f.maxBackoff)
			continue
		}
		f.counters.sent[idx].Add(1)
	}
}

func (f *forwarder) waitForBackoff(wait time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-f.ctx.Done():
		return false
	case <-f.stopCh:
		return false
	}
}

func (f *forwarder) reportError(err error) {
	if err == nil {
		return
	}
	detail := SanitizeText(err.Error(), 512)
	if f.onError != nil {
		f.onError(detail)
	}
}

func (f *forwarder) snapshot() (connected bool, lanes [laneCount]LaneStatus) {
	f.mu.Lock()
	connected = f.connected.Load()
	for i := range f.lanes {
		lanes[i] = LaneStatus{
			QueueDepth:       f.lanes[i].count(),
			QueueCapacity:    f.rt.cfg.QueueCapacity,
			QueueBytes:       f.lanes[i].bytes,
			QueueMaxBytes:    f.rt.cfg.QueueMaxBytes,
			QueueDropped:     0,
			OversizedDropped: 0,
		}
	}
	f.mu.Unlock()
	return connected, lanes
}

func withJitter(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	span := int64(base / 5)
	if span <= 0 {
		return base
	}
	// A deterministic-enough per-call jitter avoids synchronized reconnects
	// without adding another package-level RNG.
	jitter := time.Duration(time.Now().UnixNano() % span)
	return base + jitter
}

func nextBackoff(current, max time.Duration) time.Duration {
	if current <= 0 {
		return initialReconnectBackoff
	}
	next := current * 2
	if max <= 0 {
		max = maxReconnectBackoff
	}
	if next > max {
		return max
	}
	return next
}
