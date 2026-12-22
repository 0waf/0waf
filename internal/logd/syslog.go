package logd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/0waf/0waf/internal/syslogfwd"
	"github.com/0waf/0waf/internal/unixsock"
)

func openForwardIngestSocket(path string) (*net.UnixConn, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create log forward socket directory: %w", err)
	}
	if err := unixsock.RemoveStale(path, "logd forward"); err != nil {
		return nil, err
	}
	conn, err := net.ListenUnixgram(
		"unixgram",
		&net.UnixAddr{Name: path, Net: "unixgram"},
	)
	if err != nil {
		return nil, fmt.Errorf("listen on log forward socket: %w", err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = conn.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod log forward socket: %w", err)
	}
	return conn, nil
}

func openSyslogControlSocket(path string) (net.Listener, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create syslog control socket directory: %w", err)
	}
	if err := unixsock.RemoveStale(path, "logd syslog control"); err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on syslog control socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod syslog control socket: %w", err)
	}
	return listener, nil
}

func (s *Server) forwardWAFEvent(event Event) {
	if s.syslogManager == nil || !s.syslogManager.WantsKind(syslogfwd.KindWAFEvent) {
		return
	}
	payload, err := json.Marshal(event)
	if err != nil {
		s.throttledWarn(
			&s.lastSyslogLog,
			sinkErrorLogInterval,
			"encode WAF event for syslog forwarding",
			"error", syslogfwd.SanitizeText(err.Error(), 256),
		)
		return
	}
	s.syslogManager.EnqueueWAFEvent(
		payload,
		event.OccurredAt(),
		eventSyslogSeverity(event),
	)
}

func eventSyslogSeverity(event Event) int {
	if event.Action == "block" {
		return syslogfwd.SeverityWarning
	}
	if event.WouldBlock || event.EventType == "waf_exception_hit" {
		return syslogfwd.SeverityNotice
	}
	return syslogfwd.SeverityInfo
}

func (s *Server) forwardIngressLoop(ctx context.Context) error {
	if s.forwardConn == nil {
		return nil
	}
	buf := make([]byte, syslogfwd.MaxIngestDatagramBytes+1)
	for {
		n, _, err := s.forwardConn.ReadFromUnix(buf)
		if err != nil {
			if s.closed.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("read log forward socket: %w", err)
		}
		if n == 0 || n > syslogfwd.MaxIngestDatagramBytes {
			if s.syslogManager != nil {
				s.syslogManager.RecordIngestRejected()
			}
			s.throttledWarn(
				&s.lastIngestLog,
				sinkErrorLogInterval,
				"discarded invalid internal log ingress datagram",
				"size", n,
			)
			continue
		}
		if s.syslogManager == nil {
			continue
		}
		if err := s.syslogManager.EnqueueIngest(buf[:n]); err != nil {
			s.throttledWarn(
				&s.lastIngestLog,
				sinkErrorLogInterval,
				"discarded invalid internal log ingress",
				"error", syslogfwd.SanitizeText(err.Error(), 256),
			)
		}
	}
}

func (s *Server) syslogAdminLoop(ctx context.Context) error {
	if s.controlListener == nil {
		return nil
	}
	allowedUIDs := []uint32{uint32(os.Geteuid()), 0}
	err := syslogfwd.ServeAdmin(
		ctx,
		s.controlListener,
		allowedUIDs,
		s.handleSyslogAdmin,
	)
	if err != nil && !s.closed.Load() && ctx.Err() == nil {
		return err
	}
	return nil
}

func (s *Server) handleSyslogAdmin(
	ctx context.Context,
	req syslogfwd.AdminRequest,
) syslogfwd.AdminResponse {
	switch req.Op {
	case "retention_status":
		cfg := s.retentionConfig()
		return syslogfwd.AdminResponse{OK: true, Retention: &cfg}
	case "retention_apply":
		if req.Retention == nil {
			return syslogfwd.AdminResponse{
				OK:    false,
				Error: "retention config is required",
			}
		}
		if err := s.applyRetention(*req.Retention); err != nil {
			return syslogfwd.AdminResponse{
				OK:    false,
				Error: syslogfwd.SanitizeText(err.Error(), 512),
			}
		}
		cfg := s.retentionConfig()
		s.logger.Info(
			"logd retention settings updated",
			"retention_days", cfg.RetentionDays,
			"archive_retention_days", cfg.ArchiveRetentionDays,
		)
		return syslogfwd.AdminResponse{OK: true, Retention: &cfg}
	}
	if s.syslogManager == nil {
		return syslogfwd.AdminResponse{
			OK:    false,
			Error: "syslog forwarding is unavailable",
		}
	}
	switch req.Op {
	case "status":
		return syslogfwd.AdminResponse{
			OK:     true,
			Status: s.syslogManager.Status(),
		}
	case "apply":
		if req.Config == nil {
			return syslogfwd.AdminResponse{
				OK:    false,
				Error: "syslog config is required",
			}
		}
		status, err := s.syslogManager.Apply(*req.Config)
		if err != nil {
			return syslogfwd.AdminResponse{
				OK:    false,
				Error: syslogfwd.SanitizeText(err.Error(), 512),
			}
		}
		if s.nginxTailer != nil {
			s.nginxTailer.SetPath(req.Config.Sources.Ops.NginxLogFile)
		}
		return syslogfwd.AdminResponse{OK: true, Status: status}
	case "test":
		testedAt, err := s.syslogManager.Test(ctx)
		if err != nil {
			return syslogfwd.AdminResponse{
				OK:    false,
				Error: syslogfwd.SanitizeText(err.Error(), 512),
			}
		}
		return syslogfwd.AdminResponse{
			OK:       true,
			TestedAt: testedAt.UTC().Format(time.RFC3339Nano),
		}
	default:
		return syslogfwd.AdminResponse{
			OK:    false,
			Error: "unknown syslog control operation",
		}
	}
}

// EnqueueLocalLog delivers one operational log record sourced from logd
// itself. It is safe to call after Listen and before Close.
func (s *Server) EnqueueLocalLog(rec syslogfwd.OpsRecord) bool {
	if s.syslogManager == nil {
		return false
	}
	return s.syslogManager.EnqueueOps(rec)
}
