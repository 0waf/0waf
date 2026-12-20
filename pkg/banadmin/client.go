package banadmin

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/0waf/0waf/pkg/ban"
)

const (
	defaultDialTimeout = 2 * time.Second
	defaultIOTimeout   = 5 * time.Second
)

// Client speaks the versioned binary protocol over the module's Unix socket.
type Client struct {
	socketPath string
	nextID     atomic.Uint32
}

func NewClient(socketPath string) *Client {
	return &Client{socketPath: socketPath}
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
	dialer := net.Dialer{Timeout: defaultDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return 0, nil, fmt.Errorf("dial ban admin socket: %w", err)
	}
	defer conn.Close()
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
