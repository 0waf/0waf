package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/logd"
)

func TestEventQueryAPILazyDatabaseAppearsAfterStart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "events.db")
	ts := newEventTestServer(t, dbPath)

	assertEventEndpointsUnavailable(t, ts)
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("missing event database was created by API startup/queries: %v", err)
	}

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	seedAPIEventStoreAt(
		t,
		dbPath,
		apiTestEvent("evt_lazy_01", "site_a", base, "block", "r1", "attack"),
	)
	before := hashAPITestFile(t, dbPath)

	status, page, raw := getEventPage(t, ts, "/api/v1/events")
	if status != http.StatusOK {
		t.Fatalf("GET events after DB creation status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_lazy_01")

	status, raw = getAPIResponse(t, ts, "/api/v1/events/evt_lazy_01")
	if status != http.StatusOK {
		t.Fatalf("GET event detail after DB creation status = %d, body = %s", status, raw)
	}
	var event logd.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatalf("decode event detail: %v", err)
	}
	if event.EventID != "evt_lazy_01" {
		t.Fatalf("event detail = %+v", event)
	}

	status, page, raw = getEventPage(t, ts, "/api/v1/sites/site_a/events")
	if status != http.StatusOK {
		t.Fatalf("GET site events after DB creation status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_lazy_01")

	status, raw = getAPIResponse(t, ts, "/api/v1/events/evt_missing")
	if status != http.StatusNotFound {
		t.Fatalf("unknown event status = %d, body = %s", status, raw)
	}

	statusBody := fetchSystemStatus(t, ts)
	if statusBody.Events.Status != "ok" {
		t.Fatalf("events status = %+v", statusBody.Events)
	}
	if after := hashAPITestFile(t, dbPath); after != before {
		t.Fatal("lazy read-only event queries changed the event database file")
	}
}

func TestEventQueryAPILazyDatabaseDeleteCorruptAndRecover(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "events.db")
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	seedAPIEventStoreAt(
		t,
		dbPath,
		apiTestEvent("evt_live_01", "site_a", base, "block", "r1", "attack"),
	)
	ts := newEventTestServer(t, dbPath)

	status, page, raw := getEventPage(t, ts, "/api/v1/events")
	if status != http.StatusOK {
		t.Fatalf("initial events status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_live_01")

	if err := removeAPIEventDBFiles(dbPath); err != nil {
		t.Fatalf("remove event database: %v", err)
	}
	status, raw = getAPIResponse(t, ts, "/api/v1/events")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("events after delete status = %d, body = %s", status, raw)
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("API recreated a deleted event database: %v", err)
	}

	seedAPIEventStoreAt(
		t,
		dbPath,
		apiTestEvent("evt_live_02", "site_a", base.Add(time.Minute), "block", "r1", "attack"),
	)
	status, page, raw = getEventPage(t, ts, "/api/v1/events")
	if status != http.StatusOK {
		t.Fatalf("events after recreate status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_live_02")

	// Corrupt the file in place after the reader has been opened.
	if err := removeSidecars(dbPath); err != nil {
		t.Fatalf("remove sidecars: %v", err)
	}
	if err := os.WriteFile(dbPath, []byte("corrupt event database"), 0o600); err != nil {
		t.Fatalf("corrupt event database: %v", err)
	}
	corruptHash := hashAPITestFile(t, dbPath)
	status, raw = getAPIResponse(t, ts, "/api/v1/events")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("events on corrupt database status = %d, body = %s", status, raw)
	}
	if status, raw = getAPIResponse(t, ts, "/api/v1/events/evt_live_02"); status != http.StatusServiceUnavailable {
		t.Fatalf("event detail on corrupt database status = %d, body = %s", status, raw)
	}
	if after := hashAPITestFile(t, dbPath); after != corruptHash {
		t.Fatal("read-only API changed a corrupt event database file")
	}

	if err := removeAPIEventDBFiles(dbPath); err != nil {
		t.Fatalf("remove corrupt event database: %v", err)
	}
	seedAPIEventStoreAt(
		t,
		dbPath,
		apiTestEvent("evt_live_03", "site_a", base.Add(2*time.Minute), "block", "r1", "attack"),
	)
	before := hashAPITestFile(t, dbPath)
	status, page, raw = getEventPage(t, ts, "/api/v1/events")
	if status != http.StatusOK {
		t.Fatalf("events after corrupt recovery status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_live_03")
	if after := hashAPITestFile(t, dbPath); after != before {
		t.Fatal("event database changed after recovered read-only queries")
	}
}

func TestEventQueryAPICorruptDatabaseAtStartup(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "events.db")
	if err := os.WriteFile(dbPath, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatalf("write corrupt database: %v", err)
	}
	before := hashAPITestFile(t, dbPath)
	ts := newEventTestServer(t, dbPath)

	assertEventEndpointsUnavailable(t, ts)
	if after := hashAPITestFile(t, dbPath); after != before {
		t.Fatal("API modified a corrupt event database file")
	}

	if err := removeAPIEventDBFiles(dbPath); err != nil {
		t.Fatalf("remove corrupt database: %v", err)
	}
	seedAPIEventStoreAt(
		t,
		dbPath,
		apiTestEvent(
			"evt_recovered_01",
			"site_a",
			time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
			"block", "r1", "attack",
		),
	)
	status, page, raw := getEventPage(t, ts, "/api/v1/events")
	if status != http.StatusOK {
		t.Fatalf("events after replacing corrupt DB status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_recovered_01")
}

func TestEventQueryAPIReopensReplacedDatabase(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "events.db")
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	seedAPIEventStoreAt(
		t,
		dbPath,
		apiTestEvent("evt_replaced_old", "site_a", base, "block", "r1", "attack"),
	)
	ts := newEventTestServer(t, dbPath)

	status, page, raw := getEventPage(t, ts, "/api/v1/events")
	if status != http.StatusOK {
		t.Fatalf("initial events status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_replaced_old")

	replacementPath := filepath.Join(t.TempDir(), "replacement.db")
	seedAPIEventStoreAt(
		t,
		replacementPath,
		apiTestEvent(
			"evt_replaced_new",
			"site_a",
			base.Add(time.Minute),
			"block", "r1", "attack",
		),
	)
	if err := removeSidecars(dbPath); err != nil {
		t.Fatalf("remove sidecars: %v", err)
	}
	if err := os.Rename(replacementPath, dbPath); err != nil {
		t.Fatalf("replace event database: %v", err)
	}
	before := hashAPITestFile(t, dbPath)

	status, page, raw = getEventPage(t, ts, "/api/v1/events")
	if status != http.StatusOK {
		t.Fatalf("events after replacement status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_replaced_new")
	status, raw = getAPIResponse(t, ts, "/api/v1/events/evt_replaced_old")
	if status != http.StatusNotFound {
		t.Fatalf("old event after replacement status = %d, body = %s", status, raw)
	}
	if after := hashAPITestFile(t, dbPath); after != before {
		t.Fatal("replaced event database changed during read-only queries")
	}
}

func TestEventQueryAPIConcurrentQueriesAndWrites(t *testing.T) {
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "events.db")
	socketPath := filepath.Join(baseDir, "events.sock")
	srv, err := logd.Listen(logd.Options{
		SocketPath:    socketPath,
		EventDBPath:   dbPath,
		QueueCapacity: 128,
	})
	if err != nil {
		t.Fatalf("logd.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx)
	}()
	var stopOnce sync.Once
	stopLogd := func() {
		stopOnce.Do(func() {
			cancel()
			if err := srv.Close(); err != nil {
				t.Errorf("close logd: %v", err)
			}
			if err := <-serveDone; err != nil {
				t.Errorf("serve logd: %v", err)
			}
		})
	}
	t.Cleanup(stopLogd)

	baseTime := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socketPath, Net: "unixgram"})
	if err != nil {
		t.Fatalf("dial logd socket: %v", err)
	}
	writeEvent := func(event logd.Event) error {
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		_, err = conn.Write(data)
		return err
	}
	if err := writeEvent(apiTestEvent(
		"evt_conc_seed", "site_a", baseTime, "block", "r1", "attack",
	)); err != nil {
		t.Fatalf("write seed event: %v", err)
	}
	waitForAPIEventCount(t, srv, 1)

	ts := newEventTestServer(t, dbPath)

	const readers = 8
	const iterations = 12
	const writes = 40
	errCh := make(chan error, readers+1)
	var wg sync.WaitGroup
	for reader := 0; reader < readers; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := &http.Client{Timeout: 5 * time.Second}
			for i := 0; i < iterations; i++ {
				for _, path := range []string{
					"/api/v1/events?limit=200",
					"/api/v1/sites/site_a/events?limit=200",
					"/api/v1/events/evt_conc_seed",
				} {
					resp, err := client.Get(ts.URL + path)
					if err != nil {
						errCh <- err
						return
					}
					body, readErr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if readErr != nil {
						errCh <- readErr
						return
					}
					if resp.StatusCode != http.StatusOK {
						errCh <- &statusError{
							path:   path,
							status: resp.StatusCode,
							body:   string(body),
						}
						return
					}
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer conn.Close()
		for i := 0; i < writes; i++ {
			event := apiTestEvent(
				fmt.Sprintf("evt_conc_%02d", i),
				"site_a",
				baseTime.Add(time.Duration(i+1)*time.Second),
				"block",
				"r1",
				"attack",
			)
			if err := writeEvent(event); err != nil {
				errCh <- err
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent event API error: %v", err)
	}
	waitForAPIEventCount(t, srv, 1+writes)

	status, page, raw := getEventPage(t, ts, "/api/v1/events?limit=200")
	if status != http.StatusOK {
		t.Fatalf("final events status = %d, body = %s", status, raw)
	}
	if len(page.Events) < 1+writes {
		t.Fatalf("final event count = %d, want at least %d", len(page.Events), 1+writes)
	}
	stopLogd()
}

type statusError struct {
	path   string
	status int
	body   string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("GET %s status %d: %s", e.path, e.status, e.body)
}

func removeAPIEventDBFiles(dbPath string) error {
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func removeSidecars(dbPath string) error {
	for _, path := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func waitForAPIEventCount(t *testing.T, srv *logd.Server, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for srv.Stats().Persisted < want {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d persisted events: %+v", want, srv.Stats())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
