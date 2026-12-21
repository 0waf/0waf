package banadmin

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0waf/0waf/pkg/ban"
)

const (
	defaultDialTimeout = 2 * time.Second
	defaultIOTimeout   = 5 * time.Second
)

var (
	// ErrServerIdentity reports that the ban admin server peer could not be
	// verified as the expected NGINX worker.
	ErrServerIdentity = errors.New("ban admin server identity rejected")
)

// ClientOptions configures optional server identity verification for the ban
// admin Unix socket client.
type ClientOptions struct {
	// AllowedServerUIDs restricts the peer UID returned by SO_PEERCRED.
	AllowedServerUIDs []uint32
	// MasterPIDFile points to a root-owned file containing the trusted NGINX
	// master PID. When set, the server peer process must be a direct child of
	// that master (the ban admin socket is bound by NGINX worker 0).
	MasterPIDFile string
}

// Client speaks the versioned binary protocol over the module's Unix socket.
type Client struct {
	socketPath        string
	allowedServerUIDs []uint32
	masterPIDFile     string
	nextID            atomic.Uint32
}

func NewClient(socketPath string) *Client {
	return NewClientWithOptions(socketPath, ClientOptions{})
}

func NewClientWithOptions(socketPath string, opts ClientOptions) *Client {
	return &Client{
		socketPath:        socketPath,
		allowedServerUIDs: append([]uint32(nil), opts.AllowedServerUIDs...),
		masterPIDFile:     opts.MasterPIDFile,
	}
}

// Stats is the decoded HELLO response.
type Stats struct {
	ProtocolVersion uint32
	ZoneEpoch       uint64
	Revision        uint64
	FullCount       uint64
	ManualCount     uint64
	ManualCapacity  uint64
	AutoEntries     uint64
	AutoCapacity    uint64
	PolicyEnabled   bool
	PolicyScope     ban.Scope
}

// SnapshotPage is one page of runtime entries returned by the module.
type SnapshotPage struct {
	Next    uint32
	Total   uint32
	Entries []RuntimeEntry
}

func (c *Client) Call(ctx context.Context, opcode byte, body []byte) (uint64, []byte, error) {
	if c == nil || c.socketPath == "" {
		return 0, nil, errors.New("ban admin socket is not configured")
	}
	if len(body)+HeaderBytes > MaxFrameBytes {
		return 0, nil, errors.New("ban admin request exceeds maximum frame size")
	}
	before, err := inspectBanSocketPath(c.socketPath)
	if err != nil {
		return 0, nil, err
	}
	dialer := net.Dialer{Timeout: defaultDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return 0, nil, fmt.Errorf("dial ban admin socket: %w", err)
	}
	defer conn.Close()
	if err := verifyBanServerConn(
		conn,
		c.socketPath,
		before,
		c.allowedServerUIDs,
		c.masterPIDFile,
	); err != nil {
		return 0, nil, err
	}
	deadline := time.Now().Add(defaultIOTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	requestID := c.nextID.Add(1)
	payload := make([]byte, HeaderBytes+len(body))
	payload[0] = ProtocolVersion
	payload[1] = opcode
	binary.LittleEndian.PutUint16(payload[2:4], 0)
	binary.LittleEndian.PutUint32(payload[4:8], requestID)
	binary.LittleEndian.PutUint64(payload[8:16], 0)
	binary.LittleEndian.PutUint32(payload[16:20], uint32(len(body)))
	copy(payload[HeaderBytes:], body)
	frame := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(frame[0:4], uint32(len(payload)))
	copy(frame[4:], payload)
	if _, err := conn.Write(frame); err != nil {
		return 0, nil, fmt.Errorf("write ban admin request: %w", err)
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return 0, nil, fmt.Errorf("read ban admin response length: %w", err)
	}
	frameLen := binary.LittleEndian.Uint32(lenBuf[:])
	if frameLen < HeaderBytes || frameLen > MaxFrameBytes {
		return 0, nil, fmt.Errorf("invalid ban admin response length %d", frameLen)
	}
	response := make([]byte, frameLen)
	if _, err := io.ReadFull(conn, response); err != nil {
		return 0, nil, fmt.Errorf("read ban admin response: %w", err)
	}
	if response[0] != ProtocolVersion {
		return 0, nil, fmt.Errorf("unsupported ban admin protocol version %d", response[0])
	}
	if response[1] != opcode {
		return 0, nil, fmt.Errorf("ban admin response opcode %d does not match request %d", response[1], opcode)
	}
	status := binary.LittleEndian.Uint16(response[2:4])
	responseID := binary.LittleEndian.Uint32(response[4:8])
	if responseID != requestID {
		return 0, nil, fmt.Errorf("ban admin response request id mismatch")
	}
	revision := binary.LittleEndian.Uint64(response[8:16])
	bodyLen := binary.LittleEndian.Uint32(response[16:20])
	if bodyLen != frameLen-HeaderBytes {
		return 0, nil, fmt.Errorf("ban admin response body length mismatch")
	}
	if status != StatusOK {
		return revision, nil, &StatusError{Status: status, Op: opcode}
	}
	return revision, response[HeaderBytes:], nil
}

func inspectBanSocketPath(socket string) (os.FileInfo, error) {
	info, err := os.Lstat(socket)
	if err != nil {
		return nil, fmt.Errorf("inspect ban admin socket %s: %w", socket, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf(
			"%w: ban admin socket %s must not be a symbolic link",
			ErrServerIdentity,
			socket,
		)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return nil, fmt.Errorf(
			"%w: %s is not a unix socket",
			ErrServerIdentity,
			socket,
		)
	}
	if perm := info.Mode().Perm(); perm&0o007 != 0 {
		return nil, fmt.Errorf(
			"%w: ban admin socket %s has unsafe permissions %04o",
			ErrServerIdentity,
			socket,
			perm,
		)
	}
	parent := filepath.Dir(socket)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: inspect ban admin socket directory %s: %v",
			ErrServerIdentity,
			parent,
			err,
		)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return nil, fmt.Errorf(
			"%w: ban admin socket directory %s must be a real directory",
			ErrServerIdentity,
			parent,
		)
	}
	if parentInfo.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf(
			"%w: ban admin socket directory %s must not be group/world writable",
			ErrServerIdentity,
			parent,
		)
	}
	return info, nil
}

func verifyBanServerConn(
	conn net.Conn,
	socket string,
	before os.FileInfo,
	allowedUIDs []uint32,
	masterPIDFile string,
) error {
	after, err := os.Lstat(socket)
	if err != nil {
		return fmt.Errorf(
			"%w: re-inspect ban admin socket %s: %v",
			ErrServerIdentity,
			socket,
			err,
		)
	}
	if !os.SameFile(before, after) {
		return fmt.Errorf(
			"%w: ban admin socket %s changed during connect",
			ErrServerIdentity,
			socket,
		)
	}
	if after.Mode()&os.ModeSymlink != 0 || after.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf(
			"%w: ban admin socket %s is not a unix socket",
			ErrServerIdentity,
			socket,
		)
	}

	if !peerIdentitySupported() {
		if len(allowedUIDs) > 0 || masterPIDFile != "" {
			return fmt.Errorf(
				"%w: SO_PEERCRED server verification is unavailable on this platform",
				ErrServerIdentity,
			)
		}
		return nil
	}
	credential, err := getServerPeerCredential(conn)
	if err != nil {
		return fmt.Errorf(
			"%w: read ban admin server credentials: %v",
			ErrServerIdentity,
			err,
		)
	}
	if credential.PID <= 0 {
		return fmt.Errorf(
			"%w: ban admin server pid %d is invalid",
			ErrServerIdentity,
			credential.PID,
		)
	}
	if ownerUID, ok := socketFileOwnerUID(after); ok && credential.UID != ownerUID {
		return fmt.Errorf(
			"%w: ban admin server uid %d does not match socket owner uid %d",
			ErrServerIdentity,
			credential.UID,
			ownerUID,
		)
	}
	if len(allowedUIDs) > 0 && !containsUID(allowedUIDs, credential.UID) {
		return fmt.Errorf(
			"%w: ban admin server uid %d is not allowed",
			ErrServerIdentity,
			credential.UID,
		)
	}
	if masterPIDFile != "" {
		masterPID, err := readTrustedMasterPID(masterPIDFile)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrServerIdentity, err)
		}
		if credential.PID == masterPID {
			return fmt.Errorf(
				"%w: ban admin server pid %d is the master process, not a worker",
				ErrServerIdentity,
				credential.PID,
			)
		}
		parentPID, err := processParentPID(credential.PID)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrServerIdentity, err)
		}
		if parentPID != masterPID {
			return fmt.Errorf(
				"%w: ban admin server pid %d parent %d is not trusted master %d",
				ErrServerIdentity,
				credential.PID,
				parentPID,
				masterPID,
			)
		}
	}
	return nil
}

func readTrustedMasterPID(path string) (int32, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		path == string(filepath.Separator) {
		return 0, errors.New("ban trusted master pid file path must be absolute, clean, and non-root")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return 0, fmt.Errorf("inspect trusted master pid file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("trusted master pid file must not be a symbolic link")
	}
	if !info.Mode().IsRegular() {
		return 0, errors.New("trusted master pid file must be a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return 0, fmt.Errorf(
			"trusted master pid file must not be group/world writable (got %04o)",
			info.Mode().Perm(),
		)
	}
	if info.Size() <= 0 || info.Size() > 64 {
		return 0, fmt.Errorf("trusted master pid file size %d is invalid", info.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read trusted master pid file: %w", err)
	}
	value := strings.TrimSpace(string(data))
	parsed, err := strconv.ParseInt(value, 10, 32)
	if err != nil || parsed <= 0 {
		return 0, errors.New("trusted master pid file does not contain a valid PID")
	}
	return int32(parsed), nil
}

func containsUID(values []uint32, want uint32) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func (c *Client) Hello(ctx context.Context) (Stats, error) {
	_, body, err := c.Call(ctx, OpHello, nil)
	if err != nil {
		return Stats{}, err
	}
	if len(body) != StatsBytes {
		return Stats{}, fmt.Errorf("ban HELLO response length %d, want %d", len(body), StatsBytes)
	}
	scope, err := scopeFromWire(body[65])
	if err != nil {
		return Stats{}, err
	}
	if binary.LittleEndian.Uint16(body[66:68]) != 0 {
		return Stats{}, errors.New("ban HELLO reserved fields are not zero")
	}
	return Stats{
		ProtocolVersion: binary.LittleEndian.Uint32(body[0:4]),
		ZoneEpoch:       binary.LittleEndian.Uint64(body[8:16]),
		Revision:        binary.LittleEndian.Uint64(body[16:24]),
		FullCount:       binary.LittleEndian.Uint64(body[24:32]),
		ManualCount:     binary.LittleEndian.Uint64(body[32:40]),
		ManualCapacity:  binary.LittleEndian.Uint64(body[40:48]),
		AutoEntries:     binary.LittleEndian.Uint64(body[48:56]),
		AutoCapacity:    binary.LittleEndian.Uint64(body[56:64]),
		PolicyEnabled:   body[64] != 0,
		PolicyScope:     scope,
	}, nil
}

func (c *Client) ReplaceManualRules(ctx context.Context, rules []ban.Rule) (uint64, error) {
	body, err := EncodeManualSection(rules)
	if err != nil {
		return 0, err
	}
	revision, _, err := c.Call(ctx, OpReplaceManualRules, body)
	return revision, err
}

func (c *Client) ReplaceAutoPolicy(ctx context.Context, policy ban.Policy) (uint64, error) {
	body, err := EncodePolicy(policy)
	if err != nil {
		return 0, err
	}
	revision, _, err := c.Call(ctx, OpReplaceAutoPolicy, body)
	return revision, err
}

func (c *Client) RestoreRuntimeStates(ctx context.Context, states []ban.RuntimeState) (uint64, error) {
	body, err := EncodeStateSection(states)
	if err != nil {
		return 0, err
	}
	revision, _, err := c.Call(ctx, OpRestoreRuntimeState, body)
	return revision, err
}

func (c *Client) list(
	ctx context.Context,
	opcode byte,
	activeOnly bool,
	scopeFilter ban.Scope,
	siteHash uint64,
	cursor, limit uint32,
) (SnapshotPage, uint64, error) {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint32(body[0:4], cursor)
	binary.LittleEndian.PutUint32(body[4:8], limit)
	if activeOnly {
		body[8] = 1
	}
	switch scopeFilter {
	case ban.ScopeSite:
		body[9] = 1
	case ban.ScopeGlobal:
		body[9] = 2
	}
	binary.LittleEndian.PutUint64(body[16:24], siteHash)
	revision, resp, err := c.Call(ctx, opcode, body)
	if err != nil {
		return SnapshotPage{}, revision, err
	}
	next, total, entries, err := DecodeSnapshotResponse(resp)
	if err != nil {
		return SnapshotPage{}, revision, err
	}
	return SnapshotPage{Next: next, Total: total, Entries: entries}, revision, nil
}

func (c *Client) ListActive(
	ctx context.Context,
	scopeFilter ban.Scope,
	siteHash uint64,
	cursor, limit uint32,
) (SnapshotPage, uint64, error) {
	return c.list(ctx, OpListActive, true, scopeFilter, siteHash, cursor, limit)
}

func (c *Client) List(
	ctx context.Context,
	activeOnly bool,
	scopeFilter ban.Scope,
	siteHash uint64,
	cursor, limit uint32,
) (SnapshotPage, uint64, error) {
	return c.list(ctx, OpListActive, activeOnly, scopeFilter, siteHash, cursor, limit)
}

func (c *Client) SnapshotState(
	ctx context.Context,
	cursor, limit uint32,
) (SnapshotPage, uint64, error) {
	return c.list(ctx, OpSnapshotState, false, "", 0, cursor, limit)
}

func (c *Client) RemoveAutoBan(ctx context.Context, scope ban.Scope, siteID, ip string) error {
	scopeVal, err := scopeWire(scope)
	if err != nil {
		return err
	}
	family, addr, err := encodeIP(ip)
	if err != nil {
		return err
	}
	body := make([]byte, 32)
	body[0] = scopeVal
	body[1] = family
	var siteHash uint64
	if scope == ban.ScopeSite {
		siteHash = SiteHash(siteID)
		if siteHash == 0 {
			return errors.New("site_id is required for site-scoped unban")
		}
	}
	binary.LittleEndian.PutUint64(body[4:12], siteHash)
	copy(body[12:28], addr[:])
	_, _, err = c.Call(ctx, OpRemoveAutoBan, body)
	return err
}

func (c *Client) ClearSiteBans(ctx context.Context, siteID string) error {
	siteHash := SiteHash(siteID)
	if siteHash == 0 {
		return errors.New("site_id is required")
	}
	var body [8]byte
	binary.LittleEndian.PutUint64(body[:], siteHash)
	_, _, err := c.Call(ctx, OpClearSiteBans, body[:])
	return err
}
