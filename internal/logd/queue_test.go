package logd

import "testing"

func TestEventQueueDropsOldestAtCapacity(t *testing.T) {
	queue := newEventQueue(2)
	e1 := testEvent("evt_queue_1")
	e2 := testEvent("evt_queue_2")
	e3 := testEvent("evt_queue_3")

	if queue.push(e1) {
		t.Fatal("first push reported an eviction")
	}
	if queue.push(e2) {
		t.Fatal("second push reported an eviction")
	}
	if !queue.push(e3) {
		t.Fatal("third push did not report eviction")
	}

	depth, capacity := queue.snapshot()
	if depth != 2 || capacity != 2 {
		t.Fatalf("snapshot = depth %d capacity %d", depth, capacity)
	}

	first, ok := queue.pop()
	if !ok || first.EventID != e2.EventID {
		t.Fatalf("first pop = %q, %v; want %q", first.EventID, ok, e2.EventID)
	}
	second, ok := queue.pop()
	if !ok || second.EventID != e3.EventID {
		t.Fatalf("second pop = %q, %v; want %q", second.EventID, ok, e3.EventID)
	}
	queue.close()
	if _, ok := queue.pop(); ok {
		t.Fatal("closed drained queue returned an event")
	}
	if queue.push(e1) {
		t.Fatal("closed queue accepted an event")
	}
}
