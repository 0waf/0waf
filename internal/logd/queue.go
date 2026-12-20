package logd

import "sync"

// eventQueue is a fixed-capacity ring buffer. When full it evicts the oldest
// event so a burst of untrusted datagrams cannot grow memory without bound.
type eventQueue struct {
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []Event
	head     int
	size     int
	capacity int
	closed   bool
}

func newEventQueue(capacity int) *eventQueue {
	if capacity < 1 {
		capacity = 1
	}
	q := &eventQueue{
		buf:      make([]Event, capacity),
		capacity: capacity,
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// push appends one event. It reports whether an older event was evicted to
// make room. A closed queue refuses the event and returns false.
func (q *eventQueue) push(event Event) (evicted bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed {
		return false
	}
	if q.size == q.capacity {
		q.buf[q.head] = Event{}
		q.head = (q.head + 1) % q.capacity
		q.size--
		evicted = true
	}
	tail := (q.head + q.size) % q.capacity
	q.buf[tail] = event
	q.size++
	q.cond.Signal()
	return evicted
}

// pop blocks until an event is available or the queue is closed and drained.
func (q *eventQueue) pop() (Event, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	for q.size == 0 && !q.closed {
		q.cond.Wait()
	}
	if q.size == 0 {
		return Event{}, false
	}
	event := q.buf[q.head]
	q.buf[q.head] = Event{}
	q.head = (q.head + 1) % q.capacity
	q.size--
	return event, true
}

// close stops new pushes and wakes blocked consumers. Already queued events
// remain available so a clean shutdown can drain them.
func (q *eventQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *eventQueue) snapshot() (depth, capacity int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.size, q.capacity
}
