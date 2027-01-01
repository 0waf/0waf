package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/0waf/0waf/internal/api"
	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/buildinfo"
	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/deployer"
	feedbackclient "github.com/0waf/0waf/internal/feedback"
	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/internal/securityheaders"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
	"github.com/0waf/0waf/internal/traffic"
	"github.com/0waf/0waf/internal/trustproxy"
	"github.com/0waf/0waf/internal/webui"
	"github.com/0waf/0waf/pkg/banadmin"
	"github.com/0waf/0waf/pkg/wafeval"
)

type controlCLIOptions struct {
	configPath string
	uiDir      string
}

func parseControlFlags(args []string, stderr io.Writer) (controlCLIOptions, error) {
	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts controlCLIOptions
	fs.StringVar(&opts.configPath, "config", "", "path to the shared YAML/JSON config")
	fs.StringVar(&opts.uiDir, "ui-dir", webui.DefaultDir, "web console static asset directory (empty disables UI serving)")
	if err := fs.Parse(args); err != nil {
		return controlCLIOptions{}, err
	}
	if fs.NArg() != 0 {
		return controlCLIOptions{}, fmt.Errorf("control: unexpected arguments: %v", fs.Args())
	}
	if opts.configPath == "" {
		return controlCLIOptions{}, errors.New("control: --config is required")
	}
	uiDir, err := webui.ResolveDir(opts.uiDir)
	if err != nil {
		return controlCLIOptions{}, fmt.Errorf("control: --ui-dir: %w", err)
	}
	opts.uiDir = uiDir
	return opts, nil
}

// buildControlHandler wraps the control API with the static web console
// handler when uiDir is configured. An empty uiDir leaves the API handler
// untouched. A missing or unusable UI directory only logs a warning so the
// control API keeps serving.
func buildControlHandler(
	apiHandler http.Handler,
	uiDir string,
	logger *slog.Logger,
) (http.Handler, bool) {
	if uiDir == "" {
		return apiHandler, false
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	err := webui.Check(uiDir)
	uiAvailable := err == nil
	if !uiAvailable {
		logger.Warn("web console UI is not available; serving API only",
			"ui_dir", uiDir,
			"ui_available", false,
			"error", err,
		)
	}
	return webui.Wrap(apiHandler, webui.Options{Dir: uiDir, Logger: logger}), uiAvailable
}

// wrapControlHandler enforces the external-exposure contract for both API and
// web console requests. Loopback peers remain usable as the local recovery
// path; remote peers must present TLS or arrive through a trusted proxy that
// reports HTTPS. Security headers (including HSTS for HTTPS) are applied here
// for the combined API and UI surface.
func wrapControlHandler(
	next http.Handler,
	trustedProxyValues []string,
	requireSecureTransport bool,
) (http.Handler, error) {
	prefixes, err := trustproxy.ParseCIDRs(trustedProxyValues)
	if err != nil {
		return nil, fmt.Errorf("control trusted proxies: %w", err)
	}
	localAddrs := trustproxy.LocalAddresses()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secure := trustproxy.RequestIsHTTPS(r, prefixes)
		securityheaders.Apply(w.Header(), secure)
		if requireSecureTransport && !secure {
			peer, _ := trustproxy.ParseRemoteAddr(r.RemoteAddr)
			if !trustproxy.IsLocalAddress(peer, localAddrs) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
				w.WriteHeader(http.StatusUpgradeRequired)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"type":   "about:blank",
					"title":  http.StatusText(http.StatusUpgradeRequired),
					"status": http.StatusUpgradeRequired,
					"detail": "控制面仅接受 HTTPS 或受信反向代理转发的请求",
				})
				return
			}
		}
		next.ServeHTTP(w, r)
	}), nil
}

func runControl(args []string, stderr io.Writer) error {
	opts, err := parseControlFlags(args, stderr)
	if err != nil {
		return err
	}

	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}

	ctx, stop := commandContext()
	defer stop()
	localLogs := syslogfwd.NewLocalClient(cfg.Logd.ForwardSocket)
	defer localLogs.Close()
	logger := newDaemonLogger(stderr, syslogfwd.SourceControl, localLogs)
	if !cfg.Control.Auth.Enabled {
		logger.Warn(
			"control authentication is disabled; keep control.listen on loopback only",
			"listen", cfg.Control.Listen,
		)
	}
	if !cfg.Control.Auth.CookieSecure {
		logger.Warn(
			"control session cookies are not marked Secure; use only for plain loopback HTTP testing",
			"listen", cfg.Control.Listen,
		)
	}
	if cfg.Control.AllowInsecure && !config.ControlListenIsLoopback(cfg.Control.Listen) {
		logger.Warn(
			"control.allow_insecure is enabled on a non-loopback listener: the control plane is served over plain HTTP; use only on a trusted network",
			"listen", cfg.Control.Listen,
		)
	}
	authOptions, err := buildAuthOptions(cfg.Control.Auth)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	certificateOptions, err := buildCertificateOptions(cfg)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	ruleFeedOptions, err := buildRuleFeedOptions(cfg)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	installRoot := cfg.Deployer.ResolveInstallRoot()

	st, err := store.Open(ctx, cfg.Control.Database)
	if err != nil {
		return fmt.Errorf("control: open database: %w", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			logger.Error("close control database", "error", err)
		}
	}()
	st.SetAuditSink(func(entry store.AuditEntry) {
		raw, err := json.Marshal(entry)
		if err != nil {
			return
		}
		ts, _ := time.Parse(time.RFC3339Nano, entry.TS)
		localLogs.SendAudit(raw, ts)
	})
	syslogAdmin := syslogfwd.NewAdminClient(cfg.Logd.ControlSocket)
	reconcileSyslogConfig(
		ctx,
		st,
		cfg.Syslog,
		cfg.Logd.ControlSocket,
		syslogAdmin,
		logger,
	)
	eventRetentionBaseline := baselineEventRetention(cfg)
	reconcileEventRetentionConfig(
		ctx,
		st,
		eventRetentionBaseline,
		cfg.Logd.ControlSocket,
		syslogAdmin,
		logger,
	)

	deployerClientOptions := deployer.ClientOptions{
		SocketPath:                 cfg.Deployer.Socket,
		ArtifactsRoot:              cfg.Deployer.ArtifactsRoot,
		InstallRoot:                installRoot,
		CertificateMaterializeRoot: certificateOptions.MaterializeDir,
		AllowedServerUIDs:          cfg.Deployer.AllowedServerUIDs,
	}
	if cfg.Deployer.AuthSecretFile != "" {
		secret, err := deployer.LoadAuthSecretFile(cfg.Deployer.AuthSecretFile)
		if err != nil {
			return fmt.Errorf("control: load deployer auth secret: %w", err)
		}
		deployerClientOptions.AuthSecret = secret
	}
	deployerClient, err := deployer.NewClient(deployerClientOptions)
	if err != nil {
		return fmt.Errorf("control: configure local deployer client: %w", err)
	}

	var deployerStatusHTTPClient *http.Client
	if cfg.Deployer.StatusURL != "" {
		deployerStatusHTTPClient = deployer.NewStatusHTTPClient()
	}

	var banServerUIDs []uint32
	if cfg.Nginx.BanServerUID != nil {
		banServerUIDs = []uint32{*cfg.Nginx.BanServerUID}
	}
	banService, err := banadmin.New(banadmin.Options{
		Store:             st,
		SocketPath:        cfg.Nginx.BanSocket,
		StatePath:         cfg.Nginx.BanState,
		Logger:            logger,
		AllowedServerUIDs: banServerUIDs,
		MasterPIDFile:     cfg.Nginx.BanMasterPIDFile,
	})
	if err != nil {
		return fmt.Errorf("control: configure ban sync: %w", err)
	}

	trafficSampler, trafficErr := traffic.NewSampler(traffic.SamplerOptions{
		MetricsURL: buildTrafficMetricsURL(cfg),
		Store:      st,
		Interval:   traffic.DefaultSampleInterval,
		Retention:  traffic.DefaultRetention,
		Logger:     logger,
	})
	if trafficErr != nil {
		logger.Warn(
			"traffic metrics sampler is unavailable; request traffic charts will have no samples",
			"error", trafficErr,
		)
	}

	apiService := api.NewAPIWithOptions(st, logger, api.Options{
		WAFEvalPath: cfg.Control.WAFEval,
		Apply: api.ApplyOptions{
			ArtifactsRoot:           cfg.Deployer.ArtifactsRoot,
			InstallRoot:             installRoot,
			DiagnosticsStatusPath:   nginxconf.DefaultStatusPath,
			DiagnosticsStatusListen: cfg.Nginx.StatusListen,
			NginxRuntime:            cfg.Nginx.Runtime(),
			Deployer:                deployerClient,
		},
		Events: api.EventQueryOptions{
			Database:   cfg.Logd.EventDatabase,
			ArchiveDir: cfg.Logd.ArchiveDir,
		},
		DeployerStatus: api.DeployerStatusOptions{
			URL:        cfg.Deployer.StatusURL,
			HTTPClient: deployerStatusHTTPClient,
		},
		Auth: authOptions,
		Audit: api.AuditOptions{
			RetentionDays: cfg.Control.Audit.RetentionDays,
			MaxRows:       cfg.Control.Audit.MaxRows,
		},
		Certificates: certificateOptions,
		Bans:         banService,
		RuleFeed:     ruleFeedOptions,
		Syslog: api.SyslogOptions{
			Baseline: cfg.Syslog,
			Admin:    syslogAdmin,
		},
		EventRetention: api.EventRetentionOptions{
			Baseline: eventRetentionBaseline,
			Admin:    syslogAdmin,
		},
		Traffic: api.TrafficOptions{
			SampleInterval: traffic.DefaultSampleInterval,
			Retention:      traffic.DefaultRetention,
		},
		Feedback: api.FeedbackOptions{
			Endpoint:       buildinfo.DefaultFeedbackURL,
			RequestTimeout: feedbackclient.DefaultRequestLimit,
		},
		TrustedProxies:         cfg.Control.TrustedProxies,
		RequireSecureTransport: cfg.Control.RequiresSecureTransport(),
	})
	if err := apiService.BootstrapRuleFeed(ctx); err != nil {
		logger.Error(
			"rule feed environment token could not be stored; continuing without it",
			"error", err,
		)
	}
	handler, uiAvailable := buildControlHandler(apiService, opts.uiDir, logger)
	handler, err = wrapControlHandler(
		handler,
		cfg.Control.TrustedProxies,
		cfg.Control.RequiresSecureTransport(),
	)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	ruleFeedIntervalLabel := "off"
	if ruleFeedOptions.Interval > 0 {
		ruleFeedIntervalLabel = ruleFeedOptions.Interval.String()
	}
	wafEvalErr := wafeval.Available(cfg.Control.WAFEval)
	if wafEvalErr != nil {
		logger.Warn(
			"waf-eval is unavailable; custom-rule validation and tests will fail",
			"path", cfg.Control.WAFEval,
			"error", wafEvalErr,
		)
	}

	server := &http.Server{
		Addr:              cfg.Control.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// Apply waits for the bounded local deployer response.
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	logger.Info("control listening",
		"service", buildinfo.ServiceName,
		"version", buildinfo.Version,
		"listen", cfg.Control.Listen,
		"database", cfg.Control.Database,
		"artifacts_root", cfg.Deployer.ArtifactsRoot,
		"install_root", installRoot,
		"deployer_socket", cfg.Deployer.Socket,
		"auth_enabled", authOptions.Enabled,
		"auth_cookie_secure", authOptions.CookieSecure,
		"auth_session_ttl_seconds", cfg.Control.Auth.SessionTTLSeconds,
		"certificates_configured", certificateOptions.MasterKey != nil,
		"rule_feed_configured", ruleFeedOptions.DefaultURL != "",
		"rule_feed_public_keys", len(ruleFeedOptions.PublicKeys),
		"rule_feed_schedule_enabled", ruleFeedOptions.Interval > 0,
		"rule_feed_interval", ruleFeedIntervalLabel,
		"rule_feed_allow_insecure", ruleFeedOptions.AllowInsecure,
		"waf_eval", cfg.Control.WAFEval,
		"waf_eval_ready", wafEvalErr == nil,
		"traffic_sampler_configured", trafficSampler != nil,
		"traffic_sampler_interval", traffic.DefaultSampleInterval.String(),
		"ui_dir", opts.uiDir,
		"ui_available", uiAvailable,
	)

	errCh := make(chan error, 1)
	feedDone := make(chan struct{})
	auditDone := make(chan struct{})
	trafficDone := make(chan struct{})
	go banService.Run(ctx)
	go func() {
		apiService.RunAuditMaintenance(ctx)
		close(auditDone)
	}()
	go func() {
		apiService.RunRuleFeed(ctx)
		close(feedDone)
	}()
	if trafficSampler != nil {
		go func() {
			trafficSampler.Run(ctx)
			close(trafficDone)
		}()
	} else {
		close(trafficDone)
	}
	go func() {
		errCh <- server.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		stop()
		select {
		case <-auditDone:
		case <-time.After(2 * time.Second):
			logger.Warn("audit maintenance did not stop before shutdown timeout")
		}
		select {
		case <-trafficDone:
		case <-time.After(2 * time.Second):
			logger.Warn("traffic sampler did not stop before shutdown timeout")
		}
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("control: serve: %w", err)
	case <-ctx.Done():
		if banService.Configured() {
			flushCtx, flushCancel := context.WithTimeout(
				context.Background(), 3*time.Second,
			)
			if err := banService.SnapshotAndPersist(flushCtx); err != nil {
				logger.Warn("flush ban state on shutdown failed", "error", err)
			}
			flushCancel()
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			<-errCh
			return fmt.Errorf("control: shutdown: %w", err)
		}
		select {
		case <-feedDone:
		case <-shutdownCtx.Done():
			logger.Warn("rule feed scheduler did not stop before shutdown timeout")
		}
		select {
		case <-auditDone:
		case <-shutdownCtx.Done():
			logger.Warn("audit maintenance did not stop before shutdown timeout")
		}
		select {
		case <-trafficDone:
		case <-shutdownCtx.Done():
			logger.Warn("traffic sampler did not stop before shutdown timeout")
		}
		err := <-errCh
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("control: serve: %w", err)
		}
		logger.Info("control stopped")
		return nil
	}
}

func buildTrafficMetricsURL(cfg config.Config) string {
	listen := cfg.Nginx.StatusListen
	if listen == "" {
		listen = nginxconf.DefaultStatusListen
	}
	return (&url.URL{
		Scheme: "http",
		Host:   listen,
		Path:   nginxconf.DefaultMetricsPath,
	}).String()
}

// buildCertificateOptions loads the optional certificate master key. An
// invalid configured key fails startup; an unconfigured key leaves certificate
// import unavailable while keeping every other control endpoint functional.
func buildCertificateOptions(cfg config.Config) (api.CertificateOptions, error) {
	materializeDir := cfg.Control.Certificates.ResolveMaterializeDir(cfg.Deployer.ArtifactsRoot)
	if cfg.Control.Certificates.MasterKeyFile == "" {
		return api.CertificateOptions{MaterializeDir: materializeDir}, nil
	}
	key, err := certificate.LoadMasterKeyFile(cfg.Control.Certificates.MasterKeyFile)
	if err != nil {
		return api.CertificateOptions{}, fmt.Errorf("load certificate master key: %w", err)
	}
	return api.CertificateOptions{
		MasterKey:      key,
		MaterializeDir: materializeDir,
	}, nil
}

// buildAuthOptions resolves the effective admin password hash for the control
// API. When control.auth.password_hash is empty and auth is enabled, the
// one-time WAFD_ADMIN_PASSWORD bootstrap value is hashed with Argon2id at
// startup; the plaintext password and resulting hash are never logged.
func buildAuthOptions(cfg config.AuthConfig) (api.AuthOptions, error) {
	if !cfg.Enabled {
		return api.AuthOptions{Enabled: false}, nil
	}

	passwordHash := cfg.PasswordHash
	if passwordHash == "" {
		password := os.Getenv(config.AdminPasswordEnv)
		if password == "" {
			return api.AuthOptions{}, fmt.Errorf(
				"control.auth.password_hash is empty and %s is not set",
				config.AdminPasswordEnv,
			)
		}
		hashed, err := auth.HashPassword(password, auth.DefaultParams())
		if err != nil {
			return api.AuthOptions{}, fmt.Errorf("hash startup admin password: %w", err)
		}
		passwordHash = hashed
	} else if err := auth.ValidatePasswordHash(passwordHash); err != nil {
		return api.AuthOptions{}, errors.New("control.auth.password_hash is not a valid Argon2id PHC string")
	}

	return api.AuthOptions{
		Enabled:             true,
		AdminUsername:       cfg.AdminUsername,
		PasswordHash:        passwordHash,
		SessionTTL:          time.Duration(cfg.SessionTTLSeconds) * time.Second,
		CookieSecure:        cfg.CookieSecure,
		MaxFailedAttempts:   cfg.MaxFailedAttempts,
		LockoutDuration:     time.Duration(cfg.LockoutSeconds) * time.Second,
		InitialPasswordFile: cfg.InitialPasswordFile,
	}, nil
}
