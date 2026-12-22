package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/0waf/0waf/internal/config"
)

type validateSummary struct {
	Valid    bool                    `json:"valid"`
	Control  validateControlSummary  `json:"control"`
	Deployer validateDeployerSummary `json:"deployer"`
	Logd     validateLogdSummary     `json:"logd"`
	Syslog   validateSyslogSummary   `json:"syslog"`
}

type validateControlSummary struct {
	Listen                 string `json:"listen"`
	Database               string `json:"database"`
	AuthEnabled            bool   `json:"auth_enabled"`
	CertificatesConfigured bool   `json:"certificates_configured"`
}

type validateDeployerSummary struct {
	Socket        string   `json:"socket"`
	ArtifactsRoot string   `json:"artifacts_root"`
	AllowedUIDs   []uint32 `json:"allowed_uids"`
	AllowedGIDs   []uint32 `json:"allowed_gids"`
}

type validateLogdSummary struct {
	Socket               string `json:"socket"`
	ForwardSocket        string `json:"forward_socket"`
	ControlSocket        string `json:"control_socket"`
	EventDatabase        string `json:"event_database"`
	ArchiveDir           string `json:"archive_dir"`
	RetentionDays        int    `json:"retention_days"`
	ArchiveRetentionDays int    `json:"archive_retention_days"`
	MaxDatabaseBytes     int64  `json:"max_database_bytes"`
	MaxEventRows         int64  `json:"max_event_rows"`
}

type validateSyslogSummary struct {
	Enabled               bool   `json:"enabled"`
	Transport             string `json:"transport"`
	Address               string `json:"address"`
	Facility              string `json:"facility"`
	Hostname              string `json:"hostname"`
	EventsEnabled         bool   `json:"sources_events"`
	AuditEnabled          bool   `json:"sources_audit"`
	OpsEnabled            bool   `json:"sources_ops"`
	OpsMinLevel           string `json:"ops_min_level"`
	OpsWAFD               bool   `json:"ops_wafd"`
	OpsNginx              bool   `json:"ops_nginx"`
	OpsEntrypoint         bool   `json:"ops_entrypoint"`
	MaxMessageBytes       int    `json:"max_message_bytes"`
	QueueCapacity         int    `json:"queue_capacity"`
	QueueMaxBytes         int64  `json:"queue_max_bytes"`
	TLSConfigured         bool   `json:"tls_configured"`
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify"`
}

// runValidate performs a read-only config preflight. It never opens databases
// or sockets, never loads key material, and prints a single JSON summary to
// stdout. Password hashes, certificate key paths, and secrets are omitted.
func runValidate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the shared YAML/JSON config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("validate: unexpected arguments: %v", fs.Args())
	}
	if *configPath == "" {
		return errors.New("validate: --config is required")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate: %w", err)
	}

	summary := validateSummary{
		Valid: true,
		Control: validateControlSummary{
			Listen:                 cfg.Control.Listen,
			Database:               cfg.Control.Database,
			AuthEnabled:            cfg.Control.Auth.Enabled,
			CertificatesConfigured: cfg.Control.Certificates.MasterKeyFile != "",
		},
		Deployer: validateDeployerSummary{
			Socket:        cfg.Deployer.Socket,
			ArtifactsRoot: cfg.Deployer.ArtifactsRoot,
			AllowedUIDs:   append([]uint32{}, cfg.Deployer.AllowedUIDs...),
			AllowedGIDs:   append([]uint32{}, cfg.Deployer.AllowedGIDs...),
		},
		Logd: validateLogdSummary{
			Socket:               cfg.Logd.Socket,
			ForwardSocket:        cfg.Logd.ForwardSocket,
			ControlSocket:        cfg.Logd.ControlSocket,
			EventDatabase:        cfg.Logd.EventDatabase,
			ArchiveDir:           cfg.Logd.ArchiveDir,
			RetentionDays:        cfg.Logd.RetentionDays,
			ArchiveRetentionDays: cfg.Logd.ArchiveRetentionDays,
			MaxDatabaseBytes:     cfg.Logd.MaxDatabaseBytes,
			MaxEventRows:         cfg.Logd.MaxEventRows,
		},
		Syslog: validateSyslogSummary{
			Enabled:               cfg.Syslog.Enabled,
			Transport:             cfg.Syslog.Transport,
			Address:               cfg.Syslog.Address,
			Facility:              cfg.Syslog.Facility,
			Hostname:              cfg.Syslog.Hostname,
			EventsEnabled:         cfg.Syslog.Sources.Events,
			AuditEnabled:          cfg.Syslog.Sources.Audit,
			OpsEnabled:            cfg.Syslog.Sources.Ops.Enabled,
			OpsMinLevel:           cfg.Syslog.Sources.Ops.MinLevel,
			OpsWAFD:               cfg.Syslog.Sources.Ops.WAFD,
			OpsNginx:              cfg.Syslog.Sources.Ops.Nginx,
			OpsEntrypoint:         cfg.Syslog.Sources.Ops.Entrypoint,
			MaxMessageBytes:       cfg.Syslog.MaxMessageBytes,
			QueueCapacity:         cfg.Syslog.QueueCapacity,
			QueueMaxBytes:         cfg.Syslog.QueueMaxBytes,
			TLSConfigured:         cfg.Syslog.TLS != (config.SyslogTLSConfig{}),
			TLSInsecureSkipVerify: cfg.Syslog.TLS.InsecureSkipVerify,
		},
	}

	if _, err := writeJSONSummary(stdout, summary); err != nil {
		return fmt.Errorf("%s: %w", "validate", err)
	}
	return nil
}
