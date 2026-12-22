package syslogfwd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	adminClientTimeout  = 8 * time.Second
	adminServerTimeout  = 35 * time.Second
	adminReadBufferSize = MaxAdminResponseBytes + 1
)

// AdminClient talks to the local logd syslog control socket.
type AdminClient struct {
	socketPath string
	timeout    time.Duration
}

// NewAdminClient creates a local control-socket client.
func NewAdminClient(socketPath string) *AdminClient {
	return &AdminClient{
		socketPath: socketPath,
		timeout:    adminClientTimeout,
	}
}

// Status requests the current runtime status.
func (c *AdminClient) Status(ctx context.Context) (RuntimeStatus, error) {
	resp, err := c.do(ctx, AdminRequest{Op: "status"})
	if err != nil {
		return RuntimeStatus{}, err
	}
	if !resp.OK {
		return RuntimeStatus{}, &AdminError{Detail: resp.Error}
	}
	return resp.Status, nil
}

// Apply asks logd to validate and activate a complete syslog configuration.
func (c *AdminClient) Apply(
	ctx context.Context,
	cfg config.SyslogConfig,
) (RuntimeStatus, error) {
	resp, err := c.do(ctx, AdminRequest{Op: "apply", Config: &cfg})
	if err != nil {
		return RuntimeStatus{}, err
	}
	if !resp.OK {
		return RuntimeStatus{}, &AdminError{Detail: resp.Error}
	}
	return resp.Status, nil
}

// Test asks logd to send one synthetic test message using the active config.
func (c *AdminClient) Test(ctx context.Context) (time.Time, error) {
	resp, err := c.do(ctx, AdminRequest{Op: "test"})
	if err != nil {
		return time.Time{}, err
	}
	if !resp.OK {
		return time.Time{}, &AdminError{Detail: resp.Error}
	}
	testedAt, err := time.Parse(time.RFC3339Nano, resp.TestedAt)
	if err != nil {
		return time.Time{}, errors.New("invalid test timestamp from logd")
	}
	return testedAt, nil
}

// RetentionStatus requests the active attack-log retention settings.
func (c *AdminClient) RetentionStatus(
	ctx context.Context,
) (config.EventRetentionConfig, error) {
	resp, err := c.do(ctx, AdminRequest{Op: "retention_status"})
	if err != nil {
		return config.EventRetentionConfig{}, err
	}
	if !resp.OK {
		return config.EventRetentionConfig{}, &AdminError{Detail: resp.Error}
	}
	if resp.Retention == nil {
		return config.EventRetentionConfig{},
			errors.New("missing retention status from logd")
	}
	return *resp.Retention, nil
}

// ApplyRetention asks logd to validate and activate attack-log retention
// settings.
func (c *AdminClient) ApplyRetention(
	ctx context.Context,
	cfg config.EventRetentionConfig,
) (config.EventRetentionConfig, error) {
	resp, err := c.do(ctx, AdminRequest{
		Op:        "retention_apply",
		Retention: &cfg,
	})
	if err != nil {
		return config.EventRetentionConfig{}, err
	}
	if !resp.OK {
		return config.EventRetentionConfig{}, &AdminError{Detail: resp.Error}
	}
	if resp.Retention == nil {
		return config.EventRetentionConfig{},
			errors.New("missing retention status from logd")
	}
	return *resp.Retention, nil
}

func (c *AdminClient) do(
	ctx context.Context,
	req AdminRequest,
) (AdminResponse, error) {
	if c == nil || c.socketPath == "" {
		return AdminResponse{}, ErrAdminUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = adminClientTimeout
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(requestCtx, "unix", c.socketPath)
	if err != nil {
		return AdminResponse{}, fmt.Errorf("%w: %v", ErrAdminUnavailable, err)
	}
	defer conn.Close()
	if deadline, ok := requestCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return AdminResponse{}, err
	}
	if len(payload) > MaxAdminRequestBytes {
		return AdminResponse{}, errors.New("syslog admin request exceeds size limit")
	}
	payload = append(payload, '\n')
	if err := writeAll(conn, payload); err != nil {
		return AdminResponse{}, fmt.Errorf("%w: %v", ErrAdminUnavailable, err)
	}

	line, err := readLimitedLine(conn, MaxAdminResponseBytes)
	if err != nil {
		return AdminResponse{}, fmt.Errorf("%w: %v", ErrAdminUnavailable, err)
	}
	var resp AdminResponse
	if err := jsonstrict.Decode(line, &resp); err != nil {
		return AdminResponse{}, fmt.Errorf("%w: invalid response: %v", ErrAdminUnavailable, err)
	}
	if !resp.OK {
		resp.Error = SanitizeText(resp.Error, 512)
	}
	return resp, nil
}

// AdminHandler handles one decoded control request.
type AdminHandler func(context.Context, AdminRequest) AdminResponse

// ServeAdmin accepts local control-socket connections until the listener is
// closed or ctx is canceled.
func ServeAdmin(
	ctx context.Context,
	listener net.Listener,
	allowedUIDs []uint32,
	handler AdminHandler,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	allowed := make(map[uint32]struct{}, len(allowedUIDs))
	for _, uid := range allowedUIDs {
		allowed[uid] = struct{}{}
	}
	var wg sync.WaitGroup
	var connsMu sync.Mutex
	active := make(map[net.Conn]struct{})
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			connsMu.Lock()
			for conn := range active {
				_ = conn.Close()
			}
			connsMu.Unlock()
		case <-done:
		}
	}()
	defer wg.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept syslog admin connection: %w", err)
		}
		connsMu.Lock()
		active[conn] = struct{}{}
		connsMu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				connsMu.Lock()
				delete(active, conn)
				connsMu.Unlock()
			}()
			serveAdminConn(ctx, conn, allowed, handler)
		}()
	}
}

func serveAdminConn(
	parent context.Context,
	conn net.Conn,
	allowed map[uint32]struct{},
	handler AdminHandler,
) {
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil {
		return
	}
	if _, ok := allowed[uid]; !ok {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(adminServerTimeout))
	line, err := readLimitedLine(conn, MaxAdminRequestBytes)
	if err != nil {
		return
	}
	var req AdminRequest
	if err := jsonstrict.Decode(line, &req); err != nil {
		writeAdminResponse(conn, AdminResponse{
			OK:    false,
			Error: "invalid syslog admin request",
		})
		return
	}
	if handler == nil {
		writeAdminResponse(conn, AdminResponse{
			OK:    false,
			Error: "syslog admin handler is unavailable",
		})
		return
	}
	ctx, cancel := context.WithTimeout(parent, adminServerTimeout)
	defer cancel()
	writeAdminResponse(conn, handler(ctx, req))
}

func writeAdminResponse(conn net.Conn, resp AdminResponse) {
	payload, err := json.Marshal(resp)
	if err != nil {
		return
	}
	if len(payload) > MaxAdminResponseBytes {
		payload, _ = json.Marshal(AdminResponse{
			OK:    false,
			Error: "syslog admin response exceeds size limit",
		})
	}
	payload = append(payload, '\n')
	_ = writeAll(conn, payload)
}

func readLimitedLine(conn net.Conn, maxBytes int) ([]byte, error) {
	reader := bufio.NewReaderSize(conn, maxBytes+1)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, fmt.Errorf("line exceeds %d bytes", maxBytes)
		}
		return nil, err
	}
	if len(line) > maxBytes+1 {
		return nil, fmt.Errorf("line exceeds %d bytes", maxBytes)
	}
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	if len(line) > maxBytes {
		return nil, fmt.Errorf("line exceeds %d bytes", maxBytes)
	}
	return line, nil
}

func writeAll(conn net.Conn, payload []byte) error {
	written := 0
	for written < len(payload) {
		n, err := conn.Write(payload[written:])
		if err != nil {
			return err
		}
		if n <= 0 {
			return errors.New("short write")
		}
		written += n
	}
	return nil
}
