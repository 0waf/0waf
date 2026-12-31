// Package logd implements the local, asynchronous WAF event sink. It receives
// schema version 1 events on a Unix datagram socket, validates and redacts
// them, buffers them in a bounded queue, persists them to SQLite, and appends
// per-site/date JSONL.zstd archive frames.
//
// Event ingestion is intentionally independent of the request path: a full
// queue, a failing database, or a full disk only loses observations and
// increments counters, never a request verdict.
package logd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/syslogfwd"
	"github.com/0waf/0waf/internal/unixsock"
)

const (
	defaultSocketReadBuffer = 1 << 20
	maxSocketReadBuffer     = 4 << 20
	operationTimeout        = 5 * time.Second
	shutdownGrace           = 10 * time.Second
	retentionInterval       = time.Hour
	archiveFailureBackoff   = 5 * time.Second
	diskUsageCheckInterval  = 2 * time.Second
	statsLogInterval        = 5 * time.Minute
	dropLogInterval         = time.Second
	sinkErrorLogInterval    = 5 * time.Second
)

// Options configures the local event sink. Empty persistence paths disable
// the corresponding sink; the wafd command always supplies both paths from
// config.
type Options struct {
	SocketPath string
	// ForwardSocket is the internal audit/ops ingestion datagram socket.
	// Empty disables internal ingest.
	ForwardSocket string
	// ControlSocket is the local status/apply control socket. Empty disables
	// runtime control.
	ControlSocket string

	// MaxDatagramLen is the maximum accepted event size. Values above
	// MaxEventBytes or below 1 fall back to MaxEventBytes.
	MaxDatagramLen int
	// SocketReadBuffer bounds the kernel receive buffer in bytes.
	SocketReadBuffer int

	Logger *slog.Logger
	// ForwardLogger receives syslog forwarding subsystem errors. It must not
	// be teed back into syslog forwarding; defaults to Logger when nil.
	ForwardLogger *slog.Logger

	// Syslog is the effective initial syslog configuration. The zero value
	// selects the shared disabled default.
	Syslog config.SyslogConfig
	// SyslogInitError records a persisted-override load failure; when set,
	// forwarding starts disabled and exposes the error in status.
	SyslogInitError string

	EventDBPath   string
	ArchiveDir    string
	QueueCapacity int

	RequestSamples        bool
	MaxRequestSampleBytes int
	RetentionDays         int
	ArchiveRetentionDays  int
	DiskWatermarkPercent  int
	MaxDatabaseBytes      int64
	MaxEventRows          int64

	now       func() time.Time
	diskUsage func(string) (float64, error)
}

// Stats is a snapshot of event sink counters. QueueDepth and QueueCapacity
// make drops attributable to a full queue.
type Stats struct {
	Datagrams    uint64 `json:"datagrams"`
	Bytes        uint64 `json:"bytes"`
	Accepted     uint64 `json:"accepted"`
	EmptyDropped uint64 `json:"empty_dropped"`
	// AllowlistIgnored counts decoded whitelist-bypass events intentionally
	// excluded from attack logs, archives, statistics, and syslog forwarding.
	AllowlistIgnored uint64 `json:"allowlist_ignored"`

	MalformedDropped uint64 `json:"malformed_dropped"`
	OversizedDropped uint64 `json:"oversized_dropped"`
	QueueFullDropped uint64 `json:"queue_full_dropped"`
	QueueDepth       int    `json:"queue_depth"`
	QueueCapacity    int    `json:"queue_capacity"`

	Persisted     uint64 `json:"persisted"`
	Duplicates    uint64 `json:"duplicates"`
	DBErrors      uint64 `json:"db_errors"`
	DatabaseBytes int64  `json:"database_bytes"`
	DatabaseRows  int64  `json:"database_rows"`

	DBWatermarkDropped uint64 `json:"db_watermark_dropped"`
	DBQuotaDropped     uint64 `json:"db_quota_dropped"`
	DBCapacityEvicted  uint64 `json:"db_capacity_evicted"`

	Archived                uint64 `json:"archived"`
	ArchiveErrors           uint64 `json:"archive_errors"`
	ArchiveSkippedWatermark uint64 `json:"archive_skipped_watermark"`
	ArchiveSkippedBackoff   uint64 `json:"archive_skipped_backoff"`

	RetentionDeleted uint64 `json:"retention_deleted"`

	// Syslog reports forwarding runtime status and per-source counters.
	Syslog *syslogfwd.RuntimeStatus `json:"syslog,omitempty"`
}

// Server is the local event sink.
type Server struct {
	opts    Options
	conn    *net.UnixConn
	logger  *slog.Logger
	queue   *eventQueue
	store   *eventStore
	archive *jsonlArchive

	retentionDays        atomic.Int64
	archiveRetentionDays atomic.Int64
	retentionWake        chan struct{}

	forwardConn     *net.UnixConn
	controlListener net.Listener
	syslogManager   *syslogfwd.Manager
	nginxTailer     *nginxTailer
	auxCtx          context.Context
	auxCancel       context.CancelFunc

	done           chan struct{}
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
	closeOnce      sync.Once
	closeErr       error
	serveOnce      sync.Once
	closed         atomic.Bool
	workers        sync.WaitGroup

	datagrams        atomic.Uint64
	bytesReceived    atomic.Uint64
	accepted         atomic.Uint64
	emptyDropped     atomic.Uint64
	allowlistIgnored atomic.Uint64
	malformedDropped atomic.Uint64
	oversizedDropped atomic.Uint64
	queueFullDropped atomic.Uint64

	persisted          atomic.Uint64
	duplicates         atomic.Uint64
	dbErrors           atomic.Uint64
	dbWatermarkDropped atomic.Uint64
	dbQuotaDropped     atomic.Uint64
	dbCapacityEvicted  atomic.Uint64

	archived                atomic.Uint64
	archiveErrors           atomic.Uint64
	archiveSkippedWatermark atomic.Uint64
	archiveSkippedBackoff   atomic.Uint64
	retentionDeleted        atomic.Uint64

	lastMalformedLog atomic.Int64
	lastDBLog        atomic.Int64
	lastArchiveLog   atomic.Int64
	lastSyslogLog    atomic.Int64
	lastIngestLog    atomic.Int64

	// The queue worker is the only writer of the disk cache fields.
	diskCheckedAt      time.Time
	diskBlocked        bool
	archiveBlockedTill time.Time
	dbDiskCheckedAt    time.Time
	dbDiskBlocked      bool
}

// Listen opens persistence, creates the local Unix datagram socket with mode
// 0660, and returns a server ready for Serve. No goroutine or socket reader is
// started until Serve.
func Listen(opts Options) (*Server, error) {
	if err := normalizeOptions(&opts); err != nil {
		return nil, err
	}

	var (
		store   *eventStore
		archive *jsonlArchive
	)
	if opts.EventDBPath != "" {
		var err error
		store, err = openEventStore(opts.EventDBPath)
		if err != nil {
			return nil, err
		}
	}
	if opts.ArchiveDir != "" {
		var err error
		archive, err = openJSONLArchive(opts.ArchiveDir)
		if err != nil {
			_ = store.close()
			return nil, err
		}
	}
	closeSinks := func() {
		_ = store.close()
	}

	if err := os.MkdirAll(filepath.Dir(opts.SocketPath), 0o750); err != nil {
		closeSinks()
		return nil, fmt.Errorf("create logd socket directory: %w", err)
	}
	if err := unixsock.RemoveStale(opts.SocketPath, "logd"); err != nil {
		closeSinks()
		return nil, err
	}

	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: opts.SocketPath, Net: "unixgram"})
	if err != nil {
		closeSinks()
		return nil, fmt.Errorf("listen on logd socket: %w", err)
	}
	if err := os.Chmod(opts.SocketPath, 0o660); err != nil {
		_ = conn.Close()
		_ = os.Remove(opts.SocketPath)
		closeSinks()
		return nil, fmt.Errorf("chmod logd socket: %w", err)
	}
	if err := conn.SetReadBuffer(opts.SocketReadBuffer); err != nil {
		// The kernel still provides a bounded default; keep serving and make
		// the reduced buffering visible in diagnostics.
		opts.Logger.Warn("set logd socket receive buffer", "error", err)
	}

	manager, err := syslogfwd.NewManager(
		opts.ForwardLogger,
		opts.Syslog,
		opts.SyslogInitError,
	)
	if err != nil {
		_ = conn.Close()
		_ = os.Remove(opts.SocketPath)
		closeSinks()
		return nil, fmt.Errorf("configure syslog forwarding: %w", err)
	}
	forwardConn, err := openForwardIngestSocket(opts.ForwardSocket)
	if err != nil {
		manager.Close(0)
		_ = conn.Close()
		_ = os.Remove(opts.SocketPath)
		closeSinks()
		return nil, err
	}
	controlListener, err := openSyslogControlSocket(opts.ControlSocket)
	if err != nil {
		if forwardConn != nil {
			_ = forwardConn.Close()
			_ = os.Remove(opts.ForwardSocket)
		}
		manager.Close(0)
		_ = conn.Close()
		_ = os.Remove(opts.SocketPath)
		closeSinks()
		return nil, err
	}
	var tailer *nginxTailer
	if opts.ForwardSocket != "" {
		tailer = newNginxTailer(
			opts.ForwardLogger,
			manager,
			opts.Syslog.Sources.Ops.NginxLogFile,
			opts.now,
		)
	}

	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	auxCtx, auxCancel := context.WithCancel(context.Background())
	server := &Server{
		opts:            opts,
		conn:            conn,
		logger:          opts.Logger,
		queue:           newEventQueue(opts.QueueCapacity),
		store:           store,
		archive:         archive,
		forwardConn:     forwardConn,
		controlListener: controlListener,
		syslogManager:   manager,
		nginxTailer:     tailer,
		auxCtx:          auxCtx,
		auxCancel:       auxCancel,
		done:            make(chan struct{}),
		shutdownCtx:     shutdownCtx,
		shutdownCancel:  shutdownCancel,
		retentionWake:   make(chan struct{}, 1),
	}
	server.retentionDays.Store(int64(opts.RetentionDays))
	server.archiveRetentionDays.Store(int64(opts.ArchiveRetentionDays))
	return server, nil
}

func normalizeOptions(opts *Options) error {
	if opts.SocketPath == "" {
		return errors.New("logd socket path is required")
	}
	if opts.MaxDatagramLen <= 0 || opts.MaxDatagramLen > MaxEventBytes {
		opts.MaxDatagramLen = MaxEventBytes
	}
	if opts.SocketReadBuffer <= 0 {
		opts.SocketReadBuffer = defaultSocketReadBuffer
	}
	if opts.SocketReadBuffer > maxSocketReadBuffer {
		opts.SocketReadBuffer = maxSocketReadBuffer
	}
	if opts.QueueCapacity < domain.MinLogdQueueCapacity {
		opts.QueueCapacity = domain.DefaultLogdQueueCapacity
	}
	if opts.QueueCapacity > domain.MaxLogdQueueCapacity {
		return fmt.Errorf(
			"logd queue capacity %d exceeds %d",
			opts.QueueCapacity,
			domain.MaxLogdQueueCapacity,
		)
	}
	if opts.MaxRequestSampleBytes <= domain.MinLogdRequestSampleBytes {
		opts.MaxRequestSampleBytes = domain.DefaultLogdRequestSampleBytes
	}
	if opts.MaxRequestSampleBytes > domain.MaxLogdRequestSampleBytes {
		return fmt.Errorf(
			"logd request sample limit %d exceeds %d",
			opts.MaxRequestSampleBytes, domain.MaxLogdRequestSampleBytes,
		)
	}
	if opts.RetentionDays < domain.MinLogdRetentionDays ||
		opts.RetentionDays > domain.MaxLogdRetentionDays {
		return fmt.Errorf(
			"logd retention days must be between %d and %d",
			domain.MinLogdRetentionDays,
			domain.MaxLogdRetentionDays,
		)
	}
	if opts.ArchiveRetentionDays < domain.MinLogdRetentionDays ||
		opts.ArchiveRetentionDays > domain.MaxLogdRetentionDays {
		return fmt.Errorf(
			"logd archive retention days must be between %d and %d",
			domain.MinLogdRetentionDays,
			domain.MaxLogdRetentionDays,
		)
	}
	// A zero percent means "unset"; negative values remain invalid.
	if opts.DiskWatermarkPercent == 0 {
		opts.DiskWatermarkPercent = domain.DefaultLogdDiskWatermarkPercent
	}
	if opts.DiskWatermarkPercent < domain.MinLogdDiskWatermarkPercent ||
		opts.DiskWatermarkPercent > domain.MaxLogdDiskWatermarkPercent {
		return fmt.Errorf(
			"logd disk watermark percent must be between %d and %d",
			domain.MinLogdDiskWatermarkPercent,
			domain.MaxLogdDiskWatermarkPercent,
		)
	}
	if opts.MaxDatabaseBytes <= 0 {
		opts.MaxDatabaseBytes = domain.DefaultLogdMaxDatabaseBytes
	}
	if opts.MaxDatabaseBytes > domain.MaxLogdMaxDatabaseBytes {
		return fmt.Errorf(
			"logd max database bytes %d exceeds %d",
			opts.MaxDatabaseBytes,
			domain.MaxLogdMaxDatabaseBytes,
		)
	}
	if opts.MaxEventRows <= 0 {
		opts.MaxEventRows = domain.DefaultLogdMaxEventRows
	}
	if opts.MaxEventRows > domain.MaxLogdMaxEventRows {
		return fmt.Errorf(
			"logd max event rows %d exceeds %d",
			opts.MaxEventRows,
			domain.MaxLogdMaxEventRows,
		)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.ForwardLogger == nil {
		opts.ForwardLogger = opts.Logger
	}
	if opts.Syslog == (config.SyslogConfig{}) {
		opts.Syslog = config.DefaultSyslogConfig()
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	if opts.diskUsage == nil {
		opts.diskUsage = DiskUsagePercent
	}
	return nil
}

// SocketPath returns the configured event socket path.
func (s *Server) SocketPath() string {
	return s.opts.SocketPath
}

// Stats returns a race-safe snapshot of sink counters.
func (s *Server) Stats() Stats {
	depth, capacity := s.queue.snapshot()
	var databaseBytes, databaseRows int64
	if s.store != nil {
		_ = s.store.refreshDiskStats()
		databaseBytes = s.store.bytes.Load()
		databaseRows = s.store.rows.Load()
	}
	stats := Stats{
		Datagrams:               s.datagrams.Load(),
		Bytes:                   s.bytesReceived.Load(),
		Accepted:                s.accepted.Load(),
		EmptyDropped:            s.emptyDropped.Load(),
		AllowlistIgnored:        s.allowlistIgnored.Load(),
		MalformedDropped:        s.malformedDropped.Load(),
		OversizedDropped:        s.oversizedDropped.Load(),
		QueueFullDropped:        s.queueFullDropped.Load(),
		QueueDepth:              depth,
		QueueCapacity:           capacity,
		Persisted:               s.persisted.Load(),
		Duplicates:              s.duplicates.Load(),
		DBErrors:                s.dbErrors.Load(),
		DatabaseBytes:           databaseBytes,
		DatabaseRows:            databaseRows,
		DBWatermarkDropped:      s.dbWatermarkDropped.Load(),
		DBQuotaDropped:          s.dbQuotaDropped.Load(),
		DBCapacityEvicted:       s.dbCapacityEvicted.Load(),
		Archived:                s.archived.Load(),
		ArchiveErrors:           s.archiveErrors.Load(),
		ArchiveSkippedWatermark: s.archiveSkippedWatermark.Load(),
		ArchiveSkippedBackoff:   s.archiveSkippedBackoff.Load(),
		RetentionDeleted:        s.retentionDeleted.Load(),
	}
	if s.syslogManager != nil {
		status := s.syslogManager.Status()
		stats.Syslog = &status
	}
	return stats
}

// Serve reads event datagrams until ctx is canceled or Close is called. It
// starts one queue worker and one retention worker. Read errors caused by
// shutdown are not reported as failures.
func (s *Server) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	started := false
	s.serveOnce.Do(func() {
		started = true
		s.workers.Add(2)
		go func() {
			defer s.workers.Done()
			s.queueWorker()
		}()
		go func() {
			defer s.workers.Done()
			s.maintenanceWorker()
		}()
		if s.forwardConn != nil {
			s.workers.Add(1)
			go func() {
				defer s.workers.Done()
				if err := s.forwardIngressLoop(s.auxCtx); err != nil {
					s.opts.ForwardLogger.Error(
						"internal log ingress stopped",
						"error", syslogfwd.SanitizeText(err.Error(), 256),
					)
				}
			}()
		}
		if s.controlListener != nil {
			s.workers.Add(1)
			go func() {
				defer s.workers.Done()
				if err := s.syslogAdminLoop(s.auxCtx); err != nil {
					s.opts.ForwardLogger.Error(
						"syslog control socket stopped",
						"error", syslogfwd.SanitizeText(err.Error(), 256),
					)
				}
			}()
		}
		if s.nginxTailer != nil {
			s.workers.Add(1)
			go func() {
				defer s.workers.Done()
				s.nginxTailer.run(s.auxCtx)
			}()
		}
	})
	if !started {
		return errors.New("logd server is already serving")
	}

	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.done:
		}
	}()

	readErr := s.readLoop(ctx)
	closeErr := s.Close()
	if readErr != nil {
		return readErr
	}
	return closeErr
}

func (s *Server) readLoop(ctx context.Context) error {
	// One extra byte lets the reader classify a datagram larger than the
	// configured maximum instead of silently accepting a truncated prefix.
	buf := make([]byte, s.opts.MaxDatagramLen+1)
	decodeOpts := DecodeOptions{
		StoreRequestSamples:   s.opts.RequestSamples,
		MaxRequestSampleBytes: s.opts.MaxRequestSampleBytes,
	}
	for {
		n, _, err := s.conn.ReadFromUnix(buf)
		if err != nil {
			if s.closed.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("read logd datagram: %w", err)
		}
		if n == 0 {
			s.emptyDropped.Add(1)
			continue
		}

		s.datagrams.Add(1)
		s.bytesReceived.Add(uint64(n))
		if n > s.opts.MaxDatagramLen {
			s.oversizedDropped.Add(1)
			s.logDrop(&s.lastMalformedLog, "oversized datagram", n)
			continue
		}

		event, err := DecodeEvent(buf[:n], decodeOpts)
		if err != nil {
			s.malformedDropped.Add(1)
			s.logDrop(&s.lastMalformedLog, "malformed datagram", err)
			continue
		}
		if event.IsAllowlistBypass() {
			s.accepted.Add(1)
			s.allowlistIgnored.Add(1)
			continue
		}

		s.accepted.Add(1)
		s.forwardWAFEvent(event)
		if s.queue.push(event) {
			s.queueFullDropped.Add(1)
		}
	}
}

func (s *Server) queueWorker() {
	for {
		event, ok := s.queue.pop()
		if !ok {
			return
		}
		s.processEvent(event)
	}
}

func (s *Server) processEvent(event Event) {
	ctx, cancel := context.WithTimeout(s.shutdownCtx, operationTimeout)
	defer cancel()

	if s.store != nil {
		if !s.databaseDiskAllowed() {
			s.dbWatermarkDropped.Add(1)
			s.throttledWarn(
				&s.lastDBLog,
				sinkErrorLogInterval,
				"event database write skipped at disk watermark",
				"event_database", s.opts.EventDBPath,
				"disk_watermark_percent", s.opts.DiskWatermarkPercent,
			)
		} else {
			payload, marshalErr := json.Marshal(event)
			if marshalErr != nil {
				s.dbErrors.Add(1)
				s.logSinkError(&s.lastDBLog, "marshal event", marshalErr)
			} else {
				incomingBytes := int64(len(payload)) + 512
				evicted, allowed, quotaErr := s.store.enforceQuota(
					ctx,
					s.opts.MaxEventRows,
					s.opts.MaxDatabaseBytes,
					incomingBytes,
				)
				if evicted > 0 {
					s.dbCapacityEvicted.Add(uint64(evicted))
				}
				switch {
				case quotaErr != nil:
					s.dbErrors.Add(1)
					s.logSinkError(&s.lastDBLog, "enforce event database quota", quotaErr)
				case !allowed:
					s.dbQuotaDropped.Add(1)
					s.throttledWarn(
						&s.lastDBLog,
						sinkErrorLogInterval,
						"event database quota exceeded; event persisted to archive only",
						"max_database_bytes", s.opts.MaxDatabaseBytes,
						"max_event_rows", s.opts.MaxEventRows,
					)
				default:
					inserted, err := s.store.insertEncoded(ctx, event, payload)
					if err != nil {
						s.dbErrors.Add(1)
						s.logSinkError(&s.lastDBLog, "persist event", err)
					} else if !inserted {
						// The event ID is already present; do not append a
						// second archive line for a replay.
						s.duplicates.Add(1)
						return
					} else {
						s.persisted.Add(1)
					}
				}
			}
		}
	}

	if s.archive == nil {
		return
	}
	if !s.archiveAllowed(ctx) {
		return
	}
	if _, err := s.archive.append(event); err != nil {
		s.archiveErrors.Add(1)
		s.archiveBlockedTill = s.opts.now().Add(archiveFailureBackoff)
		s.logSinkError(&s.lastArchiveLog, "archive event", err)
		return
	}
	s.archived.Add(1)
}

func (s *Server) databaseDiskAllowed() bool {
	if isMemoryDatabasePath(s.opts.EventDBPath) {
		return true
	}
	now := s.opts.now()
	if now.Sub(s.dbDiskCheckedAt) >= diskUsageCheckInterval {
		s.dbDiskCheckedAt = now
		usage, err := s.opts.diskUsage(filepath.Dir(s.opts.EventDBPath))
		if err != nil {
			// A stat failure must not stop SQLite persistence or crash logd.
			s.dbDiskBlocked = false
			s.logSinkError(&s.lastDBLog, "inspect event database disk", err)
		} else {
			s.dbDiskBlocked = diskWatermarkExceeded(usage, s.opts.DiskWatermarkPercent)
		}
	}
	return !s.dbDiskBlocked
}

func (s *Server) archiveAllowed(ctx context.Context) bool {
	if err := ctx.Err(); err != nil {
		return false
	}
	now := s.opts.now()
	if now.Before(s.archiveBlockedTill) {
		s.archiveSkippedBackoff.Add(1)
		return false
	}

	if now.Sub(s.diskCheckedAt) >= diskUsageCheckInterval {
		s.diskCheckedAt = now
		usage, err := s.opts.diskUsage(s.opts.ArchiveDir)
		if err != nil {
			// A stat failure must not stop SQLite persistence or crash logd.
			s.diskBlocked = false
			s.logSinkError(&s.lastArchiveLog, "inspect archive disk", err)
		} else {
			s.diskBlocked = diskWatermarkExceeded(usage, s.opts.DiskWatermarkPercent)
		}
	}
	if s.diskBlocked {
		s.archiveSkippedWatermark.Add(1)
		return false
	}
	return true
}

func (s *Server) maintenanceWorker() {
	s.runRetention()
	ticker := time.NewTicker(retentionInterval)
	defer ticker.Stop()
	statsTicker := time.NewTicker(statsLogInterval)
	defer statsTicker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			s.runRetention()
		case <-s.retentionWake:
			s.runRetention()
		case <-statsTicker.C:
			s.logger.Info("logd stats", "stats", s.Stats())
		}
	}
}

func (s *Server) runRetention() {
	now := s.opts.now()
	retentionDays := int(s.retentionDays.Load())
	archiveRetentionDays := int(s.archiveRetentionDays.Load())
	ctx, cancel := context.WithTimeout(s.shutdownCtx, operationTimeout)
	defer cancel()

	if s.store != nil {
		if retentionDays > 0 {
			cutoff := now.AddDate(0, 0, -retentionDays)
			removed, err := s.store.deleteOlderThan(ctx, cutoff)
			if err != nil {
				s.logSinkError(&s.lastDBLog, "prune event database", err)
			} else {
				s.retentionDeleted.Add(uint64(removed))
			}
		}
		evicted, allowed, err := s.store.enforceQuota(
			ctx,
			s.opts.MaxEventRows,
			s.opts.MaxDatabaseBytes,
			0,
		)
		if evicted > 0 {
			s.dbCapacityEvicted.Add(uint64(evicted))
		}
		if err != nil {
			s.logSinkError(&s.lastDBLog, "enforce event database quota", err)
		} else if !allowed {
			s.throttledWarn(
				&s.lastDBLog,
				sinkErrorLogInterval,
				"event database remains above configured quota",
				"max_database_bytes", s.opts.MaxDatabaseBytes,
				"max_event_rows", s.opts.MaxEventRows,
			)
		}
		if err := s.store.refreshDiskStats(); err != nil {
			s.logSinkError(&s.lastDBLog, "inspect event database files", err)
		}
	}
	if s.archive != nil && archiveRetentionDays > 0 {
		cutoff := now.AddDate(0, 0, -archiveRetentionDays)
		removed, err := s.archive.pruneBefore(cutoff)
		if err != nil {
			s.logSinkError(&s.lastArchiveLog, "prune archive", err)
		} else {
			s.retentionDeleted.Add(uint64(removed))
		}
	}
}

// Close stops accepting datagrams, drains the bounded queue with a timeout,
// closes SQLite, and removes the socket path. It is safe to call more than
// once and concurrently with Serve.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		var errs []error

		if s.auxCancel != nil {
			s.auxCancel()
		}
		if s.conn != nil {
			if err := s.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, fmt.Errorf("close logd socket: %w", err))
			}
		}
		if err := os.Remove(s.opts.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove logd socket: %w", err))
		}
		if s.forwardConn != nil {
			if err := s.forwardConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, fmt.Errorf("close log forward socket: %w", err))
			}
			if s.opts.ForwardSocket != "" {
				if err := os.Remove(s.opts.ForwardSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("remove log forward socket: %w", err))
				}
			}
		}
		if s.controlListener != nil {
			if err := s.controlListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, fmt.Errorf("close syslog control listener: %w", err))
			}
			if s.opts.ControlSocket != "" {
				if err := os.Remove(s.opts.ControlSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("remove syslog control socket: %w", err))
				}
			}
		}
		if s.queue != nil {
			s.queue.close()
		}
		close(s.done)

		waitDone := make(chan struct{})
		go func() {
			s.workers.Wait()
			close(waitDone)
		}()
		select {
		case <-waitDone:
			if s.syslogManager != nil {
				s.syslogManager.Close(time.Second)
			}
		case <-time.After(shutdownGrace):
			s.shutdownCancel()
			if s.syslogManager != nil {
				s.syslogManager.Close(0)
			}
			select {
			case <-waitDone:
			case <-time.After(operationTimeout):
				errs = append(errs, errors.New("timed out draining logd queue"))
			}
		}
		s.shutdownCancel()

		if s.store != nil {
			_ = s.store.refreshDiskStats()
		}
		if err := s.store.close(); err != nil {
			errs = append(errs, fmt.Errorf("close event database: %w", err))
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

func (s *Server) logDrop(last *atomic.Int64, reason string, detail any) {
	s.throttledWarn(
		last,
		dropLogInterval,
		"dropped event datagram",
		"reason",
		reason,
		"detail",
		detail,
	)
}

func (s *Server) logSinkError(last *atomic.Int64, operation string, err error) {
	s.throttledWarn(last, sinkErrorLogInterval, operation, "error", err)
}

// throttledWarn logs at most once per interval, sharing the throttle state
// tracked by last. Callers supply the interval and structured log arguments.
func (s *Server) throttledWarn(
	last *atomic.Int64,
	interval time.Duration,
	msg string,
	args ...any,
) {
	now := s.opts.now().UnixNano()
	previous := last.Load()
	if now-previous < int64(interval) {
		return
	}
	if !last.CompareAndSwap(previous, now) {
		return
	}
	s.logger.Warn(msg, args...)
}
