// Package api implements the Go control-plane HTTP API.
package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0waf/0waf/internal/buildinfo"
	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/domain"
	feedbackclient "github.com/0waf/0waf/internal/feedback"
	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/internal/rulefeed"
	"github.com/0waf/0waf/internal/securityheaders"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
	"github.com/0waf/0waf/internal/traffic"
	"github.com/0waf/0waf/internal/trustproxy"
	"github.com/0waf/0waf/pkg/banadmin"
	"github.com/0waf/0waf/pkg/pack"
)

var resourceNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// applyCoordinator owns publishing dependencies and serializes every
// runtime-changing operation: listener create/update/delete, site
// create/save/rollback, certificate rotation/rematerialization, and
// event-exception activation.
type applyCoordinator struct {
	artifactsRoot           string
	installRoot             string
	diagnosticsStatusPath   string
	diagnosticsStatusListen string
	nginxRuntime            nginxconf.Runtime
	deployer                DeployerClient
	mu                      sync.Mutex
}

type eventQueryService struct {
	database   string
	archiveDir string
	mu         sync.Mutex
	reader     *logd.EventReader
	readerInfo os.FileInfo
}

type deployerMonitor struct {
	applying         atomic.Int64
	statusConfigured bool
	statusReader     deployer.StatusReader
	statusReaderErr  error
}

type certificateRuntime struct {
	key            *certificate.MasterKey
	materializeDir string
}

type auditRuntime struct {
	retentionDays int
	maxRows       int
	mu            sync.Mutex
	lastAlert     time.Time
}

type syslogRuntime struct {
	baseline config.SyslogConfig
	admin    SyslogAdmin
	testMu   sync.Mutex
	lastTest time.Time
}

type eventRetentionRuntime struct {
	baseline config.EventRetentionConfig
	admin    EventRetentionAdmin
}

type trafficRuntime struct {
	sampleInterval time.Duration
	retention      time.Duration
}

// SyslogAdmin is the local logd syslog control client used by the API.
type SyslogAdmin interface {
	Status(ctx context.Context) (syslogfwd.RuntimeStatus, error)
	Apply(ctx context.Context, cfg config.SyslogConfig) (syslogfwd.RuntimeStatus, error)
	Test(ctx context.Context) (time.Time, error)
}

// EventRetentionAdmin is the local logd retention control client used by the
// API.
type EventRetentionAdmin interface {
	RetentionStatus(ctx context.Context) (config.EventRetentionConfig, error)
	ApplyRetention(ctx context.Context, cfg config.EventRetentionConfig) (config.EventRetentionConfig, error)
}

// API is the control-plane HTTP handler.
type API struct {
	store                  *store.Store
	logger                 *slog.Logger
	startedAt              time.Time
	now                    func() time.Time
	wafEvalPath            string
	apply                  applyCoordinator
	events                 eventQueryService
	monitor                deployerMonitor
	certificates           certificateRuntime
	auth                   authRuntime
	audit                  auditRuntime
	auditNoise             *auditNoiseLimiter
	certKeys               *certificateAPIKeyLimiter
	trustedProxies         []netip.Prefix
	localAddrs             []netip.Addr
	requireSecureTransport bool
	lastTransportLog       atomic.Int64
	bans                   *banadmin.Service
	ruleFeed               *rulefeed.Service
	syslog                 syslogRuntime
	eventRetention         eventRetentionRuntime
	traffic                trafficRuntime
	feedback               *feedbackclient.Client
	handler                http.Handler
}

// Options configures optional control-plane wiring for immediate apply,
// runtime NGINX directives, read-only event queries, deployer drift
// inspection, and single-admin authentication.
//
// Deployer is the local Unix-socket client used by every save operation;
// without it, listener and site saves fail closed with 503 while read-only
// endpoints remain available. DeployerStatusURL and
// DeployerStatusHTTPClient configure the read-only loopback observed-status
// reader used for drift checks.
// WAFEvalPath is the C waf-eval binary used to validate and test global
// custom vulnerability rules; an empty or unusable path makes those operations
// fail closed with 503.
type Options struct {
	Now                    func() time.Time
	WAFEvalPath            string
	Apply                  ApplyOptions
	Events                 EventQueryOptions
	DeployerStatus         DeployerStatusOptions
	Auth                   AuthOptions
	Audit                  AuditOptions
	Certificates           CertificateOptions
	Bans                   *banadmin.Service
	RuleFeed               RuleFeedOptions
	Syslog                 SyslogOptions
	EventRetention         EventRetentionOptions
	Traffic                TrafficOptions
	Feedback               FeedbackOptions
	TrustedProxies         []string
	RequireSecureTransport bool
}

// AuditOptions bounds the append-only audit table. Zero values use the shared
// production defaults from internal/domain.
type AuditOptions struct {
	RetentionDays int
	MaxRows       int
}

// RuleFeedOptions configures the signed online rule feed service wired into
// the control API. Values are resolved from control.rule_feed, the
// WAF_RULE_FEED_* environment variables, and optional build defaults by
// cmd/wafd.
type RuleFeedOptions struct {
	DefaultURL       string
	PublicKeys       map[string]ed25519.PublicKey
	Interval         time.Duration
	ScheduleEnabled  bool
	Jitter           func(time.Duration) time.Duration
	AllowInsecure    bool
	HTTPClient       *http.Client
	RequestTimeout   time.Duration
	MaxResponseBytes int64
	BootstrapToken   string
}

// SyslogOptions configures UI/API syslog forwarding management.
type SyslogOptions struct {
	Baseline config.SyslogConfig
	Admin    SyslogAdmin
}

// EventRetentionOptions configures UI/API attack-log retention management.
type EventRetentionOptions struct {
	Baseline config.EventRetentionConfig
	Admin    EventRetentionAdmin
}

// TrafficOptions configures metadata for the sampled data-plane request
// statistics endpoint. Sampling itself runs in a separate local goroutine.
type TrafficOptions struct {
	SampleInterval time.Duration
	Retention      time.Duration
}

// FeedbackOptions configures the fixed official false-positive feedback
// destination. Production wiring always supplies config.DefaultFeedbackURL.
type FeedbackOptions struct {
	Endpoint       string
	HTTPClient     *http.Client
	RequestTimeout time.Duration
}

type ApplyOptions struct {
	ArtifactsRoot           string
	InstallRoot             string
	DiagnosticsStatusPath   string
	DiagnosticsStatusListen string
	NginxRuntime            nginxconf.Runtime
	Deployer                DeployerClient
}

type EventQueryOptions struct {
	Database   string
	ArchiveDir string
}

type DeployerStatusOptions struct {
	URL        string
	HTTPClient *http.Client
}

// NewWithOptions returns an HTTP handler backed by st and the configured
// artifacts, lazy read-only event database, deployer status reader, and
// diagnostics status path.
func NewWithOptions(st *store.Store, logger *slog.Logger, options Options) http.Handler {
	return NewAPIWithOptions(st, logger, options)
}

// NewAPIWithOptions returns the full control API, which also implements
// http.Handler and exposes rule feed lifecycle methods.
func NewAPIWithOptions(st *store.Store, logger *slog.Logger, options Options) *API {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if options.Apply.DiagnosticsStatusPath == "" {
		options.Apply.DiagnosticsStatusPath = nginxconf.DefaultStatusPath
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	startedAt := options.Now()
	installRoot := options.Apply.InstallRoot
	if installRoot == "" {
		installRoot = deployer.DefaultInstallRoot
	}
	materializeDir := options.Certificates.MaterializeDir
	if materializeDir == "" && options.Apply.ArtifactsRoot != "" {
		materializeDir = filepath.Join(options.Apply.ArtifactsRoot, "certs")
	}
	nginxRuntime := options.Apply.NginxRuntime
	nginxRuntime.TrustedProxies = append(
		[]string(nil),
		options.Apply.NginxRuntime.TrustedProxies...,
	)

	a := &API{
		store:       st,
		logger:      logger,
		startedAt:   startedAt,
		now:         options.Now,
		wafEvalPath: options.WAFEvalPath,
		apply: applyCoordinator{
			artifactsRoot:           options.Apply.ArtifactsRoot,
			installRoot:             installRoot,
			diagnosticsStatusPath:   options.Apply.DiagnosticsStatusPath,
			diagnosticsStatusListen: options.Apply.DiagnosticsStatusListen,
			nginxRuntime:            nginxRuntime,
			deployer:                options.Apply.Deployer,
		},
		events: eventQueryService{
			database:   options.Events.Database,
			archiveDir: options.Events.ArchiveDir,
		},
		certificates: certificateRuntime{
			key:            options.Certificates.MasterKey,
			materializeDir: materializeDir,
		},
		auth:                   newAuthRuntime(options.Auth),
		auditNoise:             newAuditNoiseLimiter(),
		certKeys:               newCertificateAPIKeyLimiter(),
		localAddrs:             trustproxy.LocalAddresses(),
		requireSecureTransport: options.RequireSecureTransport,
		bans:                   options.Bans,
	}
	baseline := options.Syslog.Baseline
	if baseline == (config.SyslogConfig{}) {
		baseline = config.DefaultSyslogConfig()
	}
	a.syslog = syslogRuntime{
		baseline: baseline,
		admin:    options.Syslog.Admin,
	}
	a.eventRetention = eventRetentionRuntime{
		baseline: options.EventRetention.Baseline,
		admin:    options.EventRetention.Admin,
	}
	trafficSampleInterval := options.Traffic.SampleInterval
	if trafficSampleInterval <= 0 {
		trafficSampleInterval = traffic.DefaultSampleInterval
	}
	trafficRetention := options.Traffic.Retention
	if trafficRetention <= 0 {
		trafficRetention = traffic.DefaultRetention
	}
	a.traffic = trafficRuntime{
		sampleInterval: trafficSampleInterval,
		retention:      trafficRetention,
	}
	if options.Feedback.Endpoint != "" {
		client, err := feedbackclient.NewClient(
			options.Feedback.Endpoint,
			options.Feedback.HTTPClient,
			options.Feedback.RequestTimeout,
		)
		if err != nil {
			logger.Error("feedback client is unavailable", "error", err)
		} else {
			a.feedback = client
		}
	}
	auditRetentionDays := options.Audit.RetentionDays
	if auditRetentionDays <= 0 {
		auditRetentionDays = domain.DefaultAuditRetentionDays
	}
	auditMaxRows := options.Audit.MaxRows
	if auditMaxRows <= 0 {
		auditMaxRows = domain.DefaultAuditMaxRows
	}
	a.audit = auditRuntime{
		retentionDays: auditRetentionDays,
		maxRows:       auditMaxRows,
	}
	if len(options.TrustedProxies) > 0 {
		prefixes, err := trustproxy.ParseCIDRs(options.TrustedProxies)
		if err != nil {
			logger.Error(
				"ignoring invalid control trusted proxies; forwarding headers will not be trusted",
				"error", err,
			)
		} else {
			a.trustedProxies = prefixes
		}
	}
	if a.auth.enabled && !a.auth.available {
		logger.Error("control auth is enabled but unavailable: password hash is invalid")
	}
	a.configureDeployerStatusReader(options)
	service, err := rulefeed.New(rulefeed.Options{
		Store:            st,
		Logger:           logger,
		Now:              options.Now,
		Applier:          a,
		MasterKey:        options.Certificates.MasterKey,
		DefaultURL:       options.RuleFeed.DefaultURL,
		PublicKeys:       options.RuleFeed.PublicKeys,
		Interval:         options.RuleFeed.Interval,
		ScheduleEnabled:  options.RuleFeed.ScheduleEnabled,
		Jitter:           options.RuleFeed.Jitter,
		AllowInsecure:    options.RuleFeed.AllowInsecure,
		HTTPClient:       options.RuleFeed.HTTPClient,
		RequestTimeout:   options.RuleFeed.RequestTimeout,
		MaxResponseBytes: options.RuleFeed.MaxResponseBytes,
		BootstrapToken:   options.RuleFeed.BootstrapToken,
	})
	if err != nil {
		logger.Error("rule feed service is unavailable", "error", err)
	} else {
		a.ruleFeed = service
	}

	mux := a.registerRoutes()
	a.handler = a.withMiddleware(mux)
	return a
}

// ServeHTTP serves the wrapped control API handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.handler.ServeHTTP(w, r)
}

// BootstrapRuleFeed persists WAF_RULE_FEED_TOKEN once when no token is stored.
func (a *API) BootstrapRuleFeed(ctx context.Context) error {
	if a.ruleFeed == nil {
		return errors.New("rule feed service is unavailable")
	}
	return a.ruleFeed.BootstrapToken(ctx)
}

// RunRuleFeed runs the initial empty-catalog check and scheduled feed checks
// until ctx is canceled.
func (a *API) RunRuleFeed(ctx context.Context) {
	if a.ruleFeed != nil {
		a.ruleFeed.Run(ctx)
	}
}

func (a *API) configureDeployerStatusReader(options Options) {
	if options.DeployerStatus.URL == "" {
		return
	}
	a.monitor.statusConfigured = true
	statusClient := options.DeployerStatus.HTTPClient
	if statusClient == nil {
		statusClient = deployer.NewStatusHTTPClient()
	}
	reader, err := deployer.NewHTTPStatusReader(options.DeployerStatus.URL, statusClient)
	if err != nil {
		a.monitor.statusReaderErr = err
		a.logger.Warn("deployer status reader is unavailable", "error", err)
		return
	}
	a.monitor.statusReader = reader
}

func (a *API) registerRoutes() *http.ServeMux {
	mux := http.NewServeMux()
	for _, route := range apiRoutes {
		mux.HandleFunc(route.pattern, a.wrapRoute(route))
	}
	mux.HandleFunc("/", a.handleNotFound)
	return mux
}

func (a *API) handleHealth(w http.ResponseWriter, _ *http.Request) {
	a.writeJSON(w, http.StatusOK, healthResponse{
		Status:  statusOK,
		Service: buildinfo.ServiceName,
		Role:    "control",
		Time:    a.utcNow(),
	})
}

func (a *API) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	a.writeJSON(w, http.StatusOK, a.collectSystemStatus(r.Context()))
}

func (a *API) collectSystemStatus(ctx context.Context) systemStatusResponse {
	journalMode, err := a.store.JournalMode(ctx)
	storageStatus := statusOK
	overallStatus := statusOK
	if err != nil {
		storageStatus = "degraded"
		overallStatus = "degraded"
		journalMode = "unknown"
		a.logger.Error("read sqlite journal mode", "error", err)
	}
	authStatus := a.authStatus()
	auditStatus := a.auditStatus(ctx)
	if !authStatus.Available || !auditStatus.Available {
		overallStatus = "degraded"
	}

	uptime := int64(a.now().Sub(a.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}

	deployerStatus, drift := a.inspectDeployer(ctx)
	deployerStatus.Drift = deployerDriftSummaryResponse{
		State:  drift.State,
		Detail: drift.Detail,
	}
	syslogStatus := a.syslogStatus(ctx)
	if syslogStatus.Status == "degraded" || syslogStatus.Status == "unavailable" {
		overallStatus = "degraded"
	}

	return systemStatusResponse{
		Service:       buildinfo.ServiceName,
		Role:          "control",
		Version:       buildinfo.Version,
		Status:        overallStatus,
		Time:          a.utcNow(),
		UptimeSeconds: uptime,
		Storage: storageStatusResponse{
			Driver:      "sqlite",
			Status:      storageStatus,
			JournalMode: journalMode,
		},
		Pack: packStatusResponse{
			FormatVersion: pack.FormatVersionV2,
			Status:        statusCompilerReady,
		},
		Deployer:     deployerStatus,
		Events:       a.eventsStatus(),
		Publish:      a.publishStatus(ctx),
		Auth:         authStatus,
		Audit:        auditStatus,
		Certificates: a.certificateStatus(),
		Syslog:       syslogStatus,
	}
}

func (a *API) handleNotFound(w http.ResponseWriter, r *http.Request) {
	a.writeProblem(w, r, http.StatusNotFound, "资源不存在")
}

func (a *API) publishStatus(ctx context.Context) publishStatusResponse {
	configured := a.apply.artifactsRoot != "" && a.apply.deployer != nil
	status := "automatic"
	detail := "保存监听器或站点配置后立即校验、reload 并确认生效"
	if !configured {
		status = statusUnconfigured
		detail = "未配置本地部署器或产物目录，保存配置无法生效"
	}
	applied := false
	if _, err := a.store.LatestApplyRecord(ctx); err == nil {
		applied = true
	}
	return publishStatusResponse{
		Status:        status,
		ArtifactsRoot: a.apply.artifactsRoot,
		Applied:       applied,
		Reloaded:      applied,
		Detail:        detail,
	}
}

func (a *API) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		peer, _ := trustproxy.ParseRemoteAddr(r.RemoteAddr)
		meta := requestMeta{
			RequestID:   a.newRequestID(r),
			ClientIP:    trustproxy.ClientIP(r.RemoteAddr, r.Header, a.trustedProxies),
			Secure:      trustproxy.RequestIsHTTPS(r, a.trustedProxies),
			TrustedPeer: trustproxy.IsTrusted(peer, a.trustedProxies),
		}
		r = r.WithContext(context.WithValue(r.Context(), requestMetaKey{}, meta))

		securityheaders.Apply(rec.Header(), meta.Secure)
		rec.Header().Set("Cache-Control", "no-store")
		rec.Header().Set("X-Request-ID", meta.RequestID)

		if a.requireSecureTransport && !meta.Secure &&
			!trustproxy.IsLocalAddress(peer, a.localAddrs) {
			nowNano := a.now().UnixNano()
			previous := a.lastTransportLog.Load()
			if nowNano-previous >= int64(5*time.Second) &&
				a.lastTransportLog.CompareAndSwap(previous, nowNano) {
				a.logger.Warn(
					"rejected plaintext request to externally exposed control plane",
					"client_ip", meta.ClientIP,
					"path", r.URL.Path,
				)
			}
			a.writeProblem(
				rec,
				r,
				http.StatusUpgradeRequired,
				"控制面仅接受 HTTPS 或受信反向代理转发的请求",
			)
			return
		}

		var auditState *auditState
		defer func() {
			if recovered := recover(); recovered != nil {
				a.logger.Error("panic serving request", "panic", recovered, "method", r.Method, "path", r.URL.Path)
				if auditState != nil {
					auditState.panicked = true
				}
				a.writeProblem(rec, r, http.StatusInternalServerError, "服务器内部错误")
			}
			if auditState != nil {
				status := rec.status
				if auditState.panicked {
					status = http.StatusInternalServerError
				}
				a.finishAudit(r, status, auditState)
			}
		}()

		updated, decision := a.enforceAuth(rec, r)
		if decision == authRejected {
			return
		}
		r = updated

		auditState = a.newRequestAuditState(r)
		if auditState != nil {
			r = r.WithContext(context.WithValue(r.Context(), auditStateKey{}, auditState))
		}
		next.ServeHTTP(rec, r)
	})
}

func (a *API) newRequestAuditState(r *http.Request) *auditState {
	if !isStateChanging(r.Method) || !isAPIPath(r.URL.Path) {
		return nil
	}
	if route, ok := findRoute(r.URL.Path); ok && !route.audit {
		return nil
	}
	return &auditState{
		actor: a.auditActor(r),
		detail: map[string]any{
			"http_method": r.Method,
			"http_path":   r.URL.Path,
		},
	}
}

func (a *API) utcNow() string {
	return a.now().UTC().Truncate(time.Second).Format(time.RFC3339)
}

func (a *API) utcNowNano() string {
	return a.now().UTC().Format(time.RFC3339Nano)
}

func (a *API) writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		a.logger.Error("encode JSON response", "error", err)
	}
}

func (a *API) writeProblem(w http.ResponseWriter, r *http.Request, status int, detail string) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	problem := problemResponse{
		Type:     "about:blank",
		Title:    http.StatusText(status),
		Status:   status,
		Detail:   detail,
		Instance: r.URL.Path,
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(problem); err != nil {
		a.logger.Error("encode problem response", "error", err)
	}
}

type healthResponse struct {
	Status  string `json:"status"`
	Service string `json:"service"`
	Role    string `json:"role"`
	Time    string `json:"time"`
}

type systemStatusResponse struct {
	Service       string                    `json:"service"`
	Role          string                    `json:"role"`
	Version       string                    `json:"version"`
	Status        string                    `json:"status"`
	Time          string                    `json:"time"`
	UptimeSeconds int64                     `json:"uptime_seconds"`
	Storage       storageStatusResponse     `json:"storage"`
	Pack          packStatusResponse        `json:"pack"`
	Deployer      deployerStatusResponse    `json:"deployer"`
	Events        eventsStatusResponse      `json:"events"`
	Publish       publishStatusResponse     `json:"publish"`
	Auth          authStatusResponse        `json:"auth"`
	Audit         auditStatusResponse       `json:"audit"`
	Certificates  certificateStatusResponse `json:"certificates"`
	Syslog        syslogStatusResponse      `json:"syslog"`
}

type storageStatusResponse struct {
	Driver      string `json:"driver"`
	Status      string `json:"status"`
	JournalMode string `json:"journal_mode"`
}

type packStatusResponse struct {
	FormatVersion uint16 `json:"format_version"`
	Status        string `json:"status"`
}

type deployerStatusResponse struct {
	Transport string                       `json:"transport"`
	Status    string                       `json:"status"`
	Applying  bool                         `json:"applying"`
	Detail    string                       `json:"detail,omitempty"`
	Drift     deployerDriftSummaryResponse `json:"drift"`
}

type publishStatusResponse struct {
	Status        string `json:"status"`
	ArtifactsRoot string `json:"artifacts_root,omitempty"`
	Applied       bool   `json:"applied"`
	Reloaded      bool   `json:"reloaded"`
	Detail        string `json:"detail"`
}

type problemResponse struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
}
