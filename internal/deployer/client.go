package deployer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	defaultClientDialTimeout     = 2 * time.Second
	defaultClientRequestTimeout  = 5 * time.Second
	defaultClientResponseTimeout = 45 * time.Second
	defaultMaxResponseBytes      = 64 << 10
)

var (
	// ErrUnavailable reports that the configured local deployer socket cannot
	// be reached, is missing, or refused the control-plane peer.
	ErrUnavailable = errors.New("deployer unavailable")
	// ErrTimeout reports that a deployer request or response exceeded its
	// bounded deadline.
	ErrTimeout = errors.New("deployer request timed out")
	// ErrProtocol reports a malformed, oversized, or unexpected deployer
	// response that cannot be trusted to confirm an apply outcome.
	ErrProtocol = errors.New("deployer protocol error")
	// ErrInvalidRequest reports a deployer request rejected locally before any
	// socket is opened.
	ErrInvalidRequest = errors.New("invalid deployer request")
)

// IsUnavailable reports whether err means the local deployer did not return a
// usable apply outcome. Callers must not claim active state when this is true.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrUnavailable) ||
		errors.Is(err, ErrTimeout) ||
		errors.Is(err, ErrProtocol)
}

// ClientOptions configures the bounded local Unix-socket deployer client. The
// socket path and artifacts root come from control configuration and are never
// supplied by an HTTP request.
type ClientOptions struct {
	SocketPath                 string
	ArtifactsRoot              string
	InstallRoot                string
	CertificateMaterializeRoot string
	DialTimeout                time.Duration
	RequestTimeout             time.Duration
	ResponseTimeout            time.Duration
	MaxRequestBytes            int
	MaxResponseBytes           int
}

// Client speaks the local deployer JSON protocol over one Unix socket
// connection per apply request. It never uses TCP, shells out, or accepts a
// per-request socket, command, or artifact root.
type Client struct {
	socketPath                 string
	artifactsRoot              string
	installRoot                string
	certificateMaterializeRoot string
	dialTimeout                time.Duration
	requestTimeout             time.Duration
	responseTimeout            time.Duration
	maxRequestBytes            int
	maxResponseBytes           int
}

// NewClient validates the configured local socket and artifact root and
// returns a bounded deployer client.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.SocketPath == "" {
		return nil, errors.New("deployer socket path is required")
	}
	if !filepath.IsAbs(opts.SocketPath) {
		return nil, errors.New("deployer socket path must be absolute")
	}
	if filepath.Clean(opts.SocketPath) != opts.SocketPath {
		return nil, errors.New("deployer socket path must be clean")
	}
	if opts.SocketPath == string(os.PathSeparator) {
		return nil, errors.New("deployer socket path must not be the filesystem root")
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
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultClientDialTimeout
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = defaultClientRequestTimeout
	}
	if opts.ResponseTimeout <= 0 {
		opts.ResponseTimeout = defaultClientResponseTimeout
	}
	if opts.MaxRequestBytes <= 0 {
		opts.MaxRequestBytes = defaultMaxRequestBytes
	}
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = defaultMaxResponseBytes
	}

	return &Client{
		socketPath:                 opts.SocketPath,
		artifactsRoot:              opts.ArtifactsRoot,
		installRoot:                opts.InstallRoot,
		certificateMaterializeRoot: opts.CertificateMaterializeRoot,
		dialTimeout:                opts.DialTimeout,
		requestTimeout:             opts.RequestTimeout,
		responseTimeout:            opts.ResponseTimeout,
		maxRequestBytes:            opts.MaxRequestBytes,
		maxResponseBytes:           opts.MaxResponseBytes,
	}, nil
}

// SocketPath returns the configured local socket path.
func (c *Client) SocketPath() string {
	return c.socketPath
}

// Available checks whether the configured socket exists, is a Unix socket, and
// accepts a local connection. It sends no apply request and does not probe
// NGINX or claim active state.
func (c *Client) Available(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	info, err := os.Lstat(c.socketPath)
	if err != nil {
		return classifySocketPathError(c.socketPath, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: %s is not a unix socket", ErrUnavailable, c.socketPath)
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// Apply sends exactly one JSON deployer.Request over a local Unix socket
// connection and waits for one bounded deployer.Response. A response with
// status failed, rejected, or mismatch is still returned as a protocol
// response; transport and protocol failures return an error classified by
// IsUnavailable.
func (c *Client) Apply(ctx context.Context, req Request) (Response, error) {
	if err := ValidateRequestWithRoots(req, RequestRoots{
		ArtifactsRoot:              c.artifactsRoot,
		InstallRoot:                c.installRoot,
		CertificateMaterializeRoot: c.certificateMaterializeRoot,
	}); err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return Response{}, fmt.Errorf("%w: encode request: %v", ErrInvalidRequest, err)
	}
	payload = append(payload, '\n')
	if len(payload) > c.maxRequestBytes {
		return Response{}, fmt.Errorf(
			"%w: request size %d exceeds %d bytes",
			ErrInvalidRequest,
			len(payload),
			c.maxRequestBytes,
		)
	}
	if err := ctx.Err(); err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	conn, err := c.dial(ctx)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	writeDeadline := time.Now().Add(c.requestTimeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(writeDeadline) {
		writeDeadline = deadline
	}
	if err := conn.SetWriteDeadline(writeDeadline); err != nil {
		return Response{}, fmt.Errorf("%w: set request deadline: %v", ErrUnavailable, err)
	}
	if err := writeFull(conn, payload); err != nil {
		return Response{}, classifyClientIOError(ctx, "write request", err)
	}

	readDeadline := time.Now().Add(c.responseTimeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(readDeadline) {
		readDeadline = deadline
	}
	if err := conn.SetReadDeadline(readDeadline); err != nil {
		return Response{}, fmt.Errorf("%w: set response deadline: %v", ErrUnavailable, err)
	}
	resp, err := readClientResponse(conn, c.maxResponseBytes)
	if err != nil {
		if errors.Is(err, ErrProtocol) {
			return Response{}, err
		}
		return Response{}, classifyClientIOError(ctx, "read response", err)
	}
	if resp.Status == string(StateRejected) && resp.ErrorCode == ErrorCodePeerUnauthorized {
		return Response{}, fmt.Errorf(
			"%w: deployer rejected control peer credentials: %s",
			ErrUnavailable,
			resp.Error,
		)
	}
	return resp, nil
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: c.dialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return nil, classifyDialError(c.socketPath, err)
	}
	return conn, nil
}

func readClientResponse(r io.Reader, maxBytes int) (Response, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return Response{}, err
	}
	if len(data) > maxBytes {
		return Response{}, fmt.Errorf("%w: response exceeds %d bytes", ErrProtocol, maxBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return Response{}, fmt.Errorf("%w: empty response", ErrProtocol)
	}

	var resp Response
	if err := jsonstrict.Decode(data, &resp); err != nil {
		if errors.Is(err, jsonstrict.ErrMultipleValues) || jsonstrict.IsTrailing(err) {
			return Response{}, fmt.Errorf("%w: response must contain exactly one JSON object", ErrProtocol)
		}
		return Response{}, fmt.Errorf("%w: decode response: %v", ErrProtocol, err)
	}
	return resp, nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func classifySocketPathError(socket string, err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%w: deployer socket %s does not exist", ErrUnavailable, socket)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%w: permission denied inspecting deployer socket %s", ErrUnavailable, socket)
	default:
		return fmt.Errorf("%w: inspect deployer socket %s: %v", ErrUnavailable, socket, err)
	}
}

func classifyDialError(socket string, err error) error {
	detail := fmt.Sprintf("dial deployer socket %s: %v", socket, err)
	switch {
	case isTimeoutError(err):
		return fmt.Errorf("%w: %w: %s", ErrUnavailable, ErrTimeout, detail)
	case errors.Is(err, os.ErrPermission),
		errors.Is(err, syscall.EACCES),
		errors.Is(err, syscall.EPERM):
		return fmt.Errorf("%w: permission denied: %s", ErrUnavailable, detail)
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOENT):
		return fmt.Errorf("%w: socket does not exist: %s", ErrUnavailable, detail)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%w: connection refused: %s", ErrUnavailable, detail)
	default:
		return fmt.Errorf("%w: %s", ErrUnavailable, detail)
	}
}

func classifyClientIOError(ctx context.Context, operation string, err error) error {
	if errors.Is(err, ErrProtocol) {
		return err
	}
	if isTimeoutError(err) {
		return fmt.Errorf("%w: %w: %s: %v", ErrUnavailable, ErrTimeout, operation, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnavailable, operation, ctxErr)
	}
	return fmt.Errorf("%w: %s: %v", ErrUnavailable, operation, err)
}

func isTimeoutError(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
