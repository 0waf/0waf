package logd

import "github.com/0waf/0waf/internal/config"

func (s *Server) retentionConfig() config.EventRetentionConfig {
	return config.EventRetentionConfig{
		RetentionDays:        int(s.retentionDays.Load()),
		ArchiveRetentionDays: int(s.archiveRetentionDays.Load()),
	}
}

func (s *Server) applyRetention(cfg config.EventRetentionConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	s.retentionDays.Store(int64(cfg.RetentionDays))
	s.archiveRetentionDays.Store(int64(cfg.ArchiveRetentionDays))
	select {
	case s.retentionWake <- struct{}{}:
	default:
	}
	return nil
}
