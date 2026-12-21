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
	Socket           string `json:"socket"`
	EventDatabase    string `json:"event_database"`
	ArchiveDir       string `json:"archive_dir"`
	RetentionDays    int    `json:"retention_days"`
	MaxDatabaseBytes int64  `json:"max_database_bytes"`
	MaxEventRows     int64  `json:"max_event_rows"`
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
			Socket:           cfg.Logd.Socket,
			EventDatabase:    cfg.Logd.EventDatabase,
			ArchiveDir:       cfg.Logd.ArchiveDir,
			RetentionDays:    cfg.Logd.RetentionDays,
			MaxDatabaseBytes: cfg.Logd.MaxDatabaseBytes,
			MaxEventRows:     cfg.Logd.MaxEventRows,
		},
	}

	if _, err := writeJSONSummary(stdout, summary); err != nil {
		return fmt.Errorf("%s: %w", "validate", err)
	}
	return nil
}
