// Package deployer implements the local Unix-socket deployer. It never listens
// on TCP. Apply transactions validate and stage content-addressed artifacts,
// run NGINX test/reload through a replaceable runner, and verify observed
// state before reporting active.
package deployer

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
	"time"

	"github.com/0waf/0waf/internal/unixsock"
	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	defaultMaxRequestBytes = 64 << 10
	requestDeadline        = 5 * time.Second
	// DefaultApplyTimeout bounds one complete local apply transaction,
	// including nginx -t, reload, and the observed-state wait. It leaves
	// margin above DefaultObserveTimeout and below the control-plane client
	// response timeout.
	DefaultApplyTimeout = 30 * time.Second
)

// Options configures the deployer server.
type Options struct {
	SocketPath                 string
	ArtifactsRoot              string
	InstallRoot                string
	CertificateMaterializeRoot string
	AllowedUIDs                []uint32
	AllowedGIDs                []uint32
	// AuthSecret, when non-empty, must be 32 bytes and signs every deployer
	// response with HMAC-SHA256 so the control-plane client can verify that it
	// is talking to the configured deployer server rather than a forged socket.
	AuthSecret      []byte
	MaxRequestBytes int
	MaxConfigBytes  int64
	MaxPackBytes    int64
	// ObserveTimeout bounds polling /__waf/status after reload. Zero or
	// negative values use DefaultObserveTimeout.
	ObserveTimeout  time.Duration
	ObserveInterval time.Duration
	// ApplyTimeout bounds one complete apply transaction. Zero or negative
	// values use DefaultApplyTimeout.
	ApplyTimeout time.Duration
	// RollbackTimeout bounds restoring active.conf and reloading during
	// rollback. Zero or negative values use DefaultRollbackTimeout.
	RollbackTimeout time.Duration
	Runner          Runner
	Logger          *slog.Logger
}

// StatusSnapshot is the latest deployer transaction state.
type StatusSnapshot struct {
	State                State     `json:"state"`
	Applying             bool      `json:"applying"`
	Detail               string    `json:"detail,omitempty"`
	ApplyID              string    `json:"apply_id,omitempty"`
	Generation           uint64    `json:"generation,omitempty"`
	ErrorCode            string    `json:"error_code,omitempty"`
	DesiredConfigSHA256  string    `json:"desired_config_sha256,omitempty"`
	DesiredPackID        string    `json:"desired_pack_id,omitempty"`
	ObservedConfigSHA256 string    `json:"observed_config_sha256,omitempty"`
	ObservedPackID       string    `json:"observed_pack_id,omitempty"`
	RolledBack           bool      `json:"rolled_back,omitempty"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// Server is a local Unix-socket deployer.
type Server struct {
	opts       Options
	listener   *net.UnixListener
	logger     *slog.Logger
	applier    *Applier
	closeOnce  sync.Once
	closed     atomic.Bool
	handlerWG  sync.WaitGroup
	listenOnce sync.Once
}

// Listen validates options, removes a stale socket, and creates the Unix
// listener. It does not listen on TCP.
func Listen(opts Options) (*Server, error) {
	if opts.SocketPath == "" {
		return nil, errors.New("deployer socket path is required")
	}
	roots, err := normalizeRoots(RequestRoots{
		ArtifactsRoot:              opts.ArtifactsRoot,
		InstallRoot:                opts.InstallRoot,
		CertificateMaterializeRoot: opts.CertificateMaterializeRoot,
	})
	if err != nil {
		return nil, err
	}
	opts.ArtifactsRoot = roots.ArtifactsRoot
	opts.InstallRoot = roots.InstallRoot
	opts.CertificateMaterializeRoot = roots.CertificateMaterializeRoot
	if opts.MaxRequestBytes <= 0 {
		opts.MaxRequestBytes = defaultMaxRequestBytes
	}
	if opts.ObserveTimeout <= 0 {
		opts.ObserveTimeout = DefaultObserveTimeout
	}
	if opts.RollbackTimeout <= 0 {
		opts.RollbackTimeout = DefaultRollbackTimeout
	}
	if opts.ApplyTimeout <= 0 {
		opts.ApplyTimeout = DefaultApplyTimeout
	}
	if len(opts.AllowedUIDs) == 0 {
		opts.AllowedUIDs = []uint32{uint32(os.Geteuid())}
	}
	if len(opts.AuthSecret) != 0 {
		if len(opts.AuthSecret) != AuthSecretBytes {
			return nil, fmt.Errorf(
				"deployer auth secret must be %d bytes", AuthSecretBytes,
			)
		}
		opts.AuthSecret = append([]byte(nil), opts.AuthSecret...)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	if err := os.MkdirAll(filepath.Dir(opts.SocketPath), 0o750); err != nil {
		return nil, fmt.Errorf("create deployer socket directory: %w", err)
	}
	if err := unixsock.RemoveStale(opts.SocketPath, "deployer"); err != nil {
		return nil, err
	}

	addr := &net.UnixAddr{Name: opts.SocketPath, Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on deployer socket: %w", err)
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(opts.SocketPath, 0o660); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("chmod deployer socket: %w", err)
	}

	runner := opts.Runner
	if runner == nil {
		var err error
		runner, err = NewExecRunner(ExecRunnerOptions{
			InstallRoot: opts.InstallRoot,
			NginxRoot:   filepath.Join(opts.InstallRoot, "nginx"),
		})
		if err != nil {
			_ = listener.Close()
			return nil, fmt.Errorf("configure deployer runner: %w", err)
		}
	}
	applier, err := NewApplier(ApplierOptions{
		ArtifactsRoot:              opts.ArtifactsRoot,
		InstallRoot:                opts.InstallRoot,
		CertificateMaterializeRoot: opts.CertificateMaterializeRoot,
		MaxConfigBytes:             opts.MaxConfigBytes,
		MaxPackBytes:               opts.MaxPackBytes,
		ObserveTimeout:             opts.ObserveTimeout,
		ObserveInterval:            opts.ObserveInterval,
		RollbackTimeout:            opts.RollbackTimeout,
		Logger:                     opts.Logger,
	}, runner, opts.Logger)
	if err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("configure deployer applier: %w", err)
	}

	return &Server{
		opts:     opts,
		listener: listener,
		logger:   opts.Logger,
		applier:  applier,
	}, nil
}

// SocketPath returns the configured local socket path.
func (s *Server) SocketPath() string {
	return s.opts.SocketPath
}

// Status returns the latest deployer transaction snapshot.
func (s *Server) Status() StatusSnapshot {
	return s.applier.Status()
}

// Serve accepts local Unix-socket clients until ctx is canceled or Close is
// called. Requests are handled concurrently, one JSON object per connection.
func (s *Server) Serve(ctx context.Context) error {
	s.listenOnce.Do(func() {
		go func() {
			<-ctx.Done()
			_ = s.Close()
		}()
	})

	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			if s.closed.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.handlerWG.Wait()
				return nil
			}
			return fmt.Errorf("accept deployer connection: %w", err)
		}

		s.handlerWG.Add(1)
		go func() {
			defer s.handlerWG.Done()
			s.handle(ctx, conn)
		}()
	}
}

// Close closes the local listener and unlinks its socket.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		err = s.listener.Close()
	})
	return err
}

func (s *Server) handle(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()

	credential, err := peerCredentials(conn)
	if err != nil {
		s.logger.Warn("reject deployer peer: peer credentials unavailable", "error", err)
		_ = s.writeResponse(conn, Response{
			Status:    "rejected",
			ErrorCode: ErrorCodePeerUnauthorized,
			Error:     "peer credentials unavailable",
		})
		return
	}
	uid, gid := credential.UID, credential.GID
	if !s.peerAllowed(uid, gid) {
		s.logger.Warn("reject deployer peer", "uid", uid, "gid", gid)
		_ = s.writeResponse(conn, Response{
			Status:    "rejected",
			ErrorCode: ErrorCodePeerUnauthorized,
			Error:     "peer uid/gid is not allowed",
		})
		return
	}

	_ = conn.SetDeadline(time.Now().Add(requestDeadline))
	req, err := readRequest(conn, s.opts.MaxRequestBytes)
	if err != nil {
		// A local connect-and-close liveness probe carries no request and must
		// not alter deployer status or log a warning.
		if errors.Is(err, io.EOF) {
			return
		}
		s.logger.Warn("reject deployer request", "error", err, "uid", uid, "gid", gid)
		_ = s.writeResponse(conn, Response{Status: "rejected", Error: err.Error()})
		return
	}
	s.logger.Info("deployer applying",
		"apply_id", req.ApplyID,
		"generation", req.Generation,
		"config_sha256", req.ConfigSHA256,
		"pack_id", req.PackID,
	)

	// The request read has its own deadline. Applying may legitimately take
	// longer, so clear the deadline and bound the transaction with a context.
	_ = conn.SetDeadline(time.Time{})
	applyCtx, cancel := context.WithTimeout(ctx, s.opts.ApplyTimeout)
	defer cancel()

	result, applyErr := s.applier.Apply(applyCtx, req)
	if applyErr != nil {
		s.logger.Warn("deployer apply failed",
			"apply_id", req.ApplyID,
			"generation", req.Generation,
			"status", string(result.State),
			"error_code", result.ErrorCode,
			"error", applyErr,
		)
	} else {
		s.logger.Info("deployer apply finished",
			"apply_id", req.ApplyID,
			"generation", req.Generation,
			"status", string(result.State),
			"observed_config_sha256", result.ObservedConfigSHA256,
			"observed_pack_id", result.ObservedPackID,
		)
	}

	resp := result.toResponse(req, applyErr)
	_ = conn.SetWriteDeadline(time.Now().Add(requestDeadline))
	if err := s.writeResponse(conn, resp); err != nil {
		s.logger.Warn("write deployer response", "error", err, "apply_id", req.ApplyID)
	}
}

func (s *Server) writeResponse(w io.Writer, response Response) error {
	if len(s.opts.AuthSecret) > 0 {
		signed, err := signResponse(response, s.opts.AuthSecret)
		if err != nil {
			return err
		}
		response = signed
	}
	return writeResponse(w, response)
}

func (s *Server) peerAllowed(uid, gid uint32) bool {
	if !containsUint32(s.opts.AllowedUIDs, uid) {
		return false
	}
	if len(s.opts.AllowedGIDs) > 0 && !containsUint32(s.opts.AllowedGIDs, gid) {
		return false
	}
	return true
}

func readRequest(r io.Reader, maxBytes int) (Request, error) {
	limited := &limitedReader{r: r, remaining: int64(maxBytes)}
	dec := jsonstrict.NewDecoder(limited)

	var req Request
	if err := dec.Decode(&req); err != nil {
		if errors.Is(err, errRequestTooLarge) {
			return Request{}, fmt.Errorf("request exceeds %d bytes", maxBytes)
		}
		return Request{}, fmt.Errorf("invalid request JSON: %w", err)
	}
	return req, nil
}

func writeResponse(w io.Writer, response Response) error {
	enc := json.NewEncoder(w)
	if err := enc.Encode(response); err != nil {
		return fmt.Errorf("encode response: %w", err)
	}
	return nil
}

func containsUint32(values []uint32, want uint32) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

var errRequestTooLarge = errors.New("request too large")

type limitedReader struct {
	r         io.Reader
	remaining int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		return 0, errRequestTooLarge
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}
