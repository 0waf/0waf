package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/syslogfwd"
)

const maxDeployerTimeout = 5 * time.Minute

type deployerCLIOptions struct {
	configPath        string
	installRoot       string
	installRootSet    bool
	nginxBinary       string
	nginxRoot         string
	nginxTempRoot     string
	nginxTempRootSet  bool
	nginxModule       string
	nginxModuleSet    bool
	nginxMainConfig   string
	nginxStatusURL    string
	nginxStatusURLSet bool
	observeTimeout    time.Duration
	applyTimeout      time.Duration
	rollbackTimeout   time.Duration
}

func runDeployer(args []string, stderr io.Writer) error {
	opts, err := parseDeployerFlags(args, stderr)
	if err != nil {
		return err
	}

	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return fmt.Errorf("deployer: %w", err)
	}
	opts = resolveDeployerCLIConfig(cfg, opts)

	localLogs := syslogfwd.NewLocalClient(cfg.Logd.ForwardSocket)
	defer localLogs.Close()
	logger := newDaemonLogger(stderr, syslogfwd.SourceDeployer, localLogs)
	root := opts.nginxRoot
	if root == "" {
		root = filepath.Join(opts.installRoot, "nginx")
	}
	runner, err := deployer.NewExecRunner(deployer.ExecRunnerOptions{
		NginxBinary:    opts.nginxBinary,
		NginxRoot:      root,
		TempRoot:       opts.nginxTempRoot,
		InstallRoot:    opts.installRoot,
		ModulePath:     opts.nginxModule,
		MainConfigPath: opts.nginxMainConfig,
		StatusURL:      opts.nginxStatusURL,
	})
	if err != nil {
		return fmt.Errorf("deployer: configure runner: %w", err)
	}

	listenOptions := deployerListenOptions(cfg, opts, runner, logger)
	if cfg.Deployer.AuthSecretFile != "" {
		secret, err := deployer.LoadAuthSecretFile(cfg.Deployer.AuthSecretFile)
		if err != nil {
			return fmt.Errorf("deployer: load auth secret: %w", err)
		}
		listenOptions.AuthSecret = secret
	}
	srv, err := deployer.Listen(listenOptions)
	if err != nil {
		return fmt.Errorf("deployer: %w", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			logger.Error("close deployer socket", "error", err)
		}
	}()

	ctx, stop := commandContext()
	defer stop()
	status := srv.Status()
	logger.Info("deployer listening",
		"socket", srv.SocketPath(),
		"install_root", opts.installRoot,
		"observe_timeout", opts.observeTimeout.String(),
		"apply_timeout", opts.applyTimeout.String(),
		"rollback_timeout", opts.rollbackTimeout.String(),
		"status", string(status.State),
		"applying", status.Applying,
		"detail", status.Detail,
	)
	if err := srv.Serve(ctx); err != nil {
		return fmt.Errorf("deployer: %w", err)
	}
	status = srv.Status()
	logger.Info("deployer stopped",
		"status", string(status.State),
		"applying", status.Applying,
	)
	return nil
}

func parseDeployerFlags(args []string, stderr io.Writer) (deployerCLIOptions, error) {
	fs := flag.NewFlagSet("deployer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts deployerCLIOptions
	fs.StringVar(&opts.configPath, "config", "", "path to the shared YAML/JSON config")
	fs.StringVar(&opts.installRoot, "install-root", "", "local install root for versioned artifacts, active.conf, and installed certificates (default config deployer.install_root or /etc/waf)")
	fs.StringVar(&opts.nginxBinary, "nginx-binary", "nginx", "nginx executable used for -t and -s reload")
	fs.StringVar(&opts.nginxRoot, "nginx-root", "", "nginx prefix (default <install-root>/nginx)")
	fs.StringVar(&opts.nginxTempRoot, "nginx-temp-root", "", "directory for worker-writable NGINX temp paths (default config deployer.nginx_temp_root or <nginx-root>)")
	fs.StringVar(&opts.nginxModule, "nginx-module", "", "absolute path to ngx_http_waf_module.so; enables the NGINX main-config wrapper")
	fs.StringVar(&opts.nginxMainConfig, "nginx-main-config", "", "NGINX main wrapper path (default <install-root>/nginx/nginx.conf)")
	fs.StringVar(&opts.nginxStatusURL, "nginx-status-url", "http://127.0.0.1/__waf/status", "loopback URL for observed /__waf/status")
	fs.DurationVar(&opts.observeTimeout, "observe-timeout", deployer.DefaultObserveTimeout, "maximum wait after reload for /__waf/status to confirm the desired config and pack (Go duration, > 0, <= 5m)")
	fs.DurationVar(&opts.applyTimeout, "apply-timeout", deployer.DefaultApplyTimeout, "maximum duration of one apply transaction including nginx -t, reload, and observed-state wait (Go duration, > 0, <= 5m)")
	fs.DurationVar(&opts.rollbackTimeout, "rollback-timeout", deployer.DefaultRollbackTimeout, "maximum duration of restoring active.conf and reloading during rollback (Go duration, > 0, <= 5m)")
	if err := fs.Parse(args); err != nil {
		return deployerCLIOptions{}, err
	}
	if fs.NArg() != 0 {
		return deployerCLIOptions{}, fmt.Errorf("deployer: unexpected arguments: %v", fs.Args())
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "install-root":
			opts.installRootSet = true
		case "nginx-temp-root":
			opts.nginxTempRootSet = true
		case "nginx-module":
			opts.nginxModuleSet = true
		case "nginx-status-url":
			opts.nginxStatusURLSet = true
		}
	})
	if opts.configPath == "" {
		return deployerCLIOptions{}, errors.New("deployer: --config is required")
	}
	for _, check := range []struct {
		name  string
		value time.Duration
	}{
		{name: "--observe-timeout", value: opts.observeTimeout},
		{name: "--apply-timeout", value: opts.applyTimeout},
		{name: "--rollback-timeout", value: opts.rollbackTimeout},
	} {
		if err := validateDeployerTimeout(check.name, check.value); err != nil {
			return deployerCLIOptions{}, err
		}
	}
	return opts, nil
}

func resolveDeployerCLIConfig(
	cfg config.Config,
	opts deployerCLIOptions,
) deployerCLIOptions {
	if !opts.installRootSet {
		opts.installRoot = cfg.Deployer.ResolveInstallRoot()
	}
	if opts.installRoot == "" {
		opts.installRoot = deployer.DefaultInstallRoot
	}
	if !opts.nginxModuleSet {
		opts.nginxModule = cfg.Deployer.NginxModule
	}
	if !opts.nginxTempRootSet {
		opts.nginxTempRoot = cfg.Deployer.NginxTempRoot
	}
	if !opts.nginxStatusURLSet && cfg.Deployer.NginxStatusURL != "" {
		opts.nginxStatusURL = cfg.Deployer.NginxStatusURL
	}
	return opts
}

func validateDeployerTimeout(name string, value time.Duration) error {
	if value <= 0 {
		return fmt.Errorf("deployer: %s must be greater than zero", name)
	}
	if value > maxDeployerTimeout {
		return fmt.Errorf("deployer: %s must not exceed %s", name, maxDeployerTimeout)
	}
	return nil
}

func deployerListenOptions(
	cfg config.Config,
	opts deployerCLIOptions,
	runner deployer.Runner,
	logger *slog.Logger,
) deployer.Options {
	return deployer.Options{
		SocketPath:                 cfg.Deployer.Socket,
		ArtifactsRoot:              cfg.Deployer.ArtifactsRoot,
		InstallRoot:                opts.installRoot,
		CertificateMaterializeRoot: cfg.Control.Certificates.ResolveMaterializeDir(cfg.Deployer.ArtifactsRoot),
		AllowedUIDs:                cfg.Deployer.AllowedUIDs,
		AllowedGIDs:                cfg.Deployer.AllowedGIDs,
		MaxRequestBytes:            cfg.Deployer.MaxRequestBytes,
		ObserveTimeout:             opts.observeTimeout,
		ApplyTimeout:               opts.applyTimeout,
		RollbackTimeout:            opts.rollbackTimeout,
		Runner:                     runner,
		Logger:                     logger,
	}
}
