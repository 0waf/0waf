package deployer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DefaultInstallRoot is the local root used for versioned artifacts and the
// active NGINX configuration snippet.
const DefaultInstallRoot = "/etc/waf"

const (
	defaultMaxConfigBytes  int64       = 1 << 20
	maxConfigBundleBytes   int64       = 4 << 20
	defaultMaxPackBytes    int64       = 16 << 20
	defaultObserveInterval             = 100 * time.Millisecond
	artifactFileMode       fs.FileMode = 0o640
	installDirMode         fs.FileMode = 0o750

	// DefaultObserveTimeout bounds the post-reload /__waf/status wait. A
	// vulnerability-rule-enabled Pack v2 artifact with a full catalog can take
	// several seconds for the NGINX master to load during reload, so the
	// default leaves margin below DefaultApplyTimeout.
	DefaultObserveTimeout = 10 * time.Second
	// DefaultRollbackTimeout bounds restoring the previous active.conf and
	// reloading it when an apply fails.
	DefaultRollbackTimeout = 10 * time.Second
)

// State is the externally visible deployer state. Idle is used before the
// first request; a synchronous apply response is always active, failed, or
// rejected.
type State string

const (
	StateIdle     State = "idle"
	StateApplying State = "applying"
	StateActive   State = "active"
	StateFailed   State = "failed"
	StateRejected State = "rejected"
)

// Error codes are stable values suitable for deployment records and logs.
const (
	ErrorCodeInvalidRequest       = "invalid_request"
	ErrorCodeArtifactInvalid      = "artifact_invalid"
	ErrorCodeArtifactSymlink      = "artifact_symlink"
	ErrorCodeArtifactNotRegular   = "artifact_not_regular"
	ErrorCodeArtifactTooLarge     = "artifact_too_large"
	ErrorCodeArtifactHashMismatch = "artifact_hash_mismatch"
	ErrorCodeStagingFailed        = "staging_failed"
	ErrorCodeNginxTestFailed      = "nginx_test_failed"
	ErrorCodeInstallFailed        = "install_failed"
	ErrorCodeReloadFailed         = "reload_failed"
	ErrorCodeObserveFailed        = "observe_failed"
	ErrorCodeObservedMismatch     = "observed_mismatch"
	ErrorCodeRollbackFailed       = "rollback_failed"
	ErrorCodeActiveStateInvalid   = "active_state_invalid"
	ErrorCodeCanceled             = "apply_canceled"
	ErrorCodePeerUnauthorized     = "peer_unauthorized"
)

var (
	errArtifactOutsideRoot  = errors.New("path is outside artifacts_root")
	errArtifactSymlink      = errors.New("path must not be a symbolic link")
	errArtifactNotRegular   = errors.New("path must be a regular file")
	errArtifactTooLarge     = errors.New("artifact exceeds size limit")
	errArtifactHashMismatch = errors.New("artifact sha256 does not match declared value")
	errObservedMismatch     = errors.New("observed state does not match desired state")
)

// ObservedState is the runtime state read back from the runner.
type ObservedState struct {
	ConfigSHA256     string `json:"config_sha256"`
	PackID           string `json:"pack_id"`
	WorkerGeneration uint64 `json:"worker_generation,omitempty"`
	NginxVersion     string `json:"nginx_version,omitempty"`
}

// TestRequest describes the staged candidate handed to the runtime runner for
// `nginx -t`.
type TestRequest struct {
	ApplyID          string
	Generation       uint64
	ConfigPath       string
	ConfigSHA256     string
	SiteConfigDir    string
	PackPath         string
	PackID           string
	Prefix           string
	InstallRoot      string
	ActiveConfigPath string
}

// StatusReader reads the runtime's observed config/pack identity.
type StatusReader interface {
	Status(ctx context.Context) (ObservedState, error)
}

// Runner is the replaceable runtime boundary. The transaction only depends on
// these three operations; tests use a fake runner instead of executing NGINX.
type Runner interface {
	Test(ctx context.Context, req TestRequest) error
	Reload(ctx context.Context) error
	StatusReader() StatusReader
}

// ApplierOptions configures the local apply transaction.
type ApplierOptions struct {
	ArtifactsRoot              string
	InstallRoot                string
	CertificateMaterializeRoot string
	MaxConfigBytes             int64
	MaxPackBytes               int64
	ObserveTimeout             time.Duration
	ObserveInterval            time.Duration
	RollbackTimeout            time.Duration
	Logger                     *slog.Logger
}

// ApplyResult is the outcome of one apply transaction.
type ApplyResult struct {
	State                State
	Detail               string
	ErrorCode            string
	DesiredConfigSHA256  string
	DesiredPackID        string
	ObservedConfigSHA256 string
	ObservedPackID       string
	RolledBack           bool
}

type transactionSummary struct {
	State                State
	Detail               string
	ApplyID              string
	Generation           uint64
	ErrorCode            string
	DesiredConfigSHA256  string
	DesiredPackID        string
	ObservedConfigSHA256 string
	ObservedPackID       string
	RolledBack           bool
}

func (r ApplyResult) summary(req Request) transactionSummary {
	return transactionSummary{
		State:                r.State,
		Detail:               r.Detail,
		ApplyID:              req.ApplyID,
		Generation:           req.Generation,
		ErrorCode:            r.ErrorCode,
		DesiredConfigSHA256:  r.DesiredConfigSHA256,
		DesiredPackID:        r.DesiredPackID,
		ObservedConfigSHA256: r.ObservedConfigSHA256,
		ObservedPackID:       r.ObservedPackID,
		RolledBack:           r.RolledBack,
	}
}

func (s transactionSummary) toStatusSnapshot() StatusSnapshot {
	return StatusSnapshot{
		State:                s.State,
		Detail:               s.Detail,
		ApplyID:              s.ApplyID,
		Generation:           s.Generation,
		ErrorCode:            s.ErrorCode,
		DesiredConfigSHA256:  s.DesiredConfigSHA256,
		DesiredPackID:        s.DesiredPackID,
		ObservedConfigSHA256: s.ObservedConfigSHA256,
		ObservedPackID:       s.ObservedPackID,
		RolledBack:           s.RolledBack,
	}
}

func (r ApplyResult) toResponse(req Request, applyErr error) Response {
	summary := r.summary(req)
	resp := Response{
		Status:               string(summary.State),
		Detail:               summary.Detail,
		ErrorCode:            summary.ErrorCode,
		ApplyID:              summary.ApplyID,
		Generation:           summary.Generation,
		DesiredConfigSHA256:  summary.DesiredConfigSHA256,
		DesiredPackID:        summary.DesiredPackID,
		ObservedConfigSHA256: summary.ObservedConfigSHA256,
		ObservedPackID:       summary.ObservedPackID,
		RolledBack:           summary.RolledBack,
	}
	if applyErr != nil {
		resp.Error = applyErr.Error()
	}
	return resp
}

type applyFailure struct {
	state  State
	code   string
	detail string
	timing rollbackTiming
	cause  error
}

func (f *applyFailure) Error() string {
	if f.cause != nil {
		return f.cause.Error()
	}
	return f.detail
}

func (f *applyFailure) Unwrap() error {
	return f.cause
}

func rejectedFailure(code, detail string, cause error) *applyFailure {
	return &applyFailure{
		state:  StateRejected,
		code:   code,
		detail: detail,
		cause:  cause,
	}
}

func failedFailure(code, detail string, cause error) *applyFailure {
	return &applyFailure{
		state:  StateFailed,
		code:   code,
		detail: detail,
		cause:  cause,
	}
}

func rollbackFailure(
	code string,
	detail string,
	timing rollbackTiming,
	cause error,
) *applyFailure {
	return &applyFailure{
		state:  StateFailed,
		code:   code,
		detail: detail,
		timing: timing,
		cause:  cause,
	}
}

// Applier serializes apply transactions so two requests cannot race on
// active.conf.
type Applier struct {
	opts     ApplierOptions
	runner   Runner
	logger   *slog.Logger
	mu       sync.Mutex
	statusMu sync.RWMutex
	status   StatusSnapshot
}

// NewApplier validates options and returns an apply transaction manager.
func NewApplier(opts ApplierOptions, runner Runner, logger *slog.Logger) (*Applier, error) {
	roots, err := normalizeRoots(RequestRoots{
		ArtifactsRoot:              opts.ArtifactsRoot,
		InstallRoot:                opts.InstallRoot,
		CertificateMaterializeRoot: opts.CertificateMaterializeRoot,
	})
	if err != nil {
		return nil, err
	}
	opts.ArtifactsRoot = roots.ArtifactsRoot
	opts.InstallRoot = roots.InstallRoot
	opts.CertificateMaterializeRoot = roots.CertificateMaterializeRoot

	opts = normalizeApplierOptions(opts)
	if runner == nil {
		return nil, errors.New("deployer runner is required")
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	return &Applier{
		opts:   opts,
		runner: runner,
		logger: logger,
		status: StatusSnapshot{
			State:     StateIdle,
			Detail:    "waiting for a local apply request",
			UpdatedAt: time.Now().UTC(),
		},
	}, nil
}

func (a *Applier) Status() StatusSnapshot {
	a.statusMu.RLock()
	defer a.statusMu.RUnlock()
	return a.status
}

func (a *Applier) setStatus(status StatusSnapshot) {
	status.UpdatedAt = time.Now().UTC()
	a.statusMu.Lock()
	a.status = status
	a.statusMu.Unlock()
}

func (a *Applier) requestRoots() RequestRoots {
	return RequestRoots{
		ArtifactsRoot:              a.opts.ArtifactsRoot,
		InstallRoot:                a.opts.InstallRoot,
		CertificateMaterializeRoot: a.opts.CertificateMaterializeRoot,
	}
}

// normalizeApplierOptions preserves the existing Options semantics: zero or
// negative timeouts and byte limits fall back to safe defaults while explicit
// positive values are kept. A negative ObserveInterval selects single-shot
// observation and is intentionally not normalized here.
func normalizeApplierOptions(opts ApplierOptions) ApplierOptions {
	if opts.MaxConfigBytes <= 0 {
		opts.MaxConfigBytes = defaultMaxConfigBytes
	}
	if opts.MaxPackBytes <= 0 {
		opts.MaxPackBytes = defaultMaxPackBytes
	}
	if opts.ObserveTimeout <= 0 {
		opts.ObserveTimeout = DefaultObserveTimeout
	}
	if opts.ObserveInterval == 0 {
		opts.ObserveInterval = defaultObserveInterval
	}
	if opts.RollbackTimeout <= 0 {
		opts.RollbackTimeout = DefaultRollbackTimeout
	}
	return opts
}

// Apply validates, stages, tests, installs, reloads, and verifies one
// deployment. It returns a failed result and a non-nil error for runtime
// failures. Artifact validation failures return a rejected result.
func (a *Applier) Apply(ctx context.Context, req Request) (result ApplyResult, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	result = ApplyResult{
		State:               StateFailed,
		DesiredConfigSHA256: req.ConfigSHA256,
		DesiredPackID:       req.PackID,
	}
	defer func() {
		a.setStatus(result.summary(req).toStatusSnapshot())
	}()

	if err := req.validate(a.requestRoots()); err != nil {
		return a.finishApplyFailure(
			result,
			nil,
			rejectedFailure(
				ErrorCodeInvalidRequest,
				"request rejected: "+err.Error(),
				err,
			),
		)
	}
	if err := ctx.Err(); err != nil {
		return a.finishApplyFailure(
			result,
			nil,
			failedFailure(ErrorCodeCanceled, "apply canceled before staging", err),
		)
	}
	a.setStatus(StatusSnapshot{
		State:               StateApplying,
		Applying:            true,
		Detail:              "applying configuration " + req.ApplyID,
		ApplyID:             req.ApplyID,
		Generation:          req.Generation,
		DesiredConfigSHA256: req.ConfigSHA256,
		DesiredPackID:       req.PackID,
	})

	stageDir, err := a.newStageDir()
	if err != nil {
		return a.finishApplyFailure(
			result,
			nil,
			failedFailure(
				ErrorCodeStagingFailed,
				"could not create staging directory",
				err,
			),
		)
	}
	defer func() {
		if err := os.RemoveAll(stageDir); err != nil {
			a.logger.Warn("remove deployer staging directory", "path", stageDir, "error", err)
		}
	}()

	prepared, err := a.prepareApply(req, stageDir)
	if err != nil {
		return a.finishApplyFailure(result, nil, err)
	}
	if prepared.certTxn != nil {
		defer prepared.certTxn.ensureCleanup(a.logger)
	}
	if err := a.installCertificates(prepared.stagedCerts, prepared.certTxn); err != nil {
		return a.finishApplyFailure(result, &prepared, err)
	}
	if err := a.testCandidate(ctx, req, prepared.staged, stageDir); err != nil {
		return a.finishApplyFailure(
			result,
			&prepared,
			rollbackFailure(
				ErrorCodeNginxTestFailed,
				"nginx -t failed for the staged candidate",
				rollbackBeforeReload,
				err,
			),
		)
	}
	if err := a.installAndReload(ctx, req, prepared.staged); err != nil {
		return a.finishApplyFailure(result, &prepared, err)
	}
	observed, err := a.verifyObserved(
		ctx,
		req,
		prepared.expectedObservedPackIDs,
	)
	result.ObservedConfigSHA256 = observed.ConfigSHA256
	result.ObservedPackID = observed.PackID
	if err != nil {
		return a.finishApplyFailure(result, &prepared, err)
	}

	if prepared.certTxn != nil {
		if err := prepared.certTxn.commit(); err != nil {
			a.logger.Warn(
				"clean up certificate transaction after successful apply",
				"error", err,
				"transaction_dir", prepared.certTxn.txnDir,
			)
		}
	}

	result.State = StateActive
	result.ErrorCode = ""
	result.Detail = fmt.Sprintf(
		"active: observed config %s and pack %s match desired",
		observed.ConfigSHA256,
		observed.PackID,
	)
	return result, nil
}

func (a *Applier) finishApplyFailure(
	base ApplyResult,
	prepared *preparedApply,
	err error,
) (ApplyResult, error) {
	var failure *applyFailure
	if !errors.As(err, &failure) {
		return base, err
	}
	if failure.timing == rollbackNone || prepared == nil {
		base.State = failure.state
		base.ErrorCode = failure.code
		base.Detail = failure.detail
		return base, failure.cause
	}
	return a.failAndRollback(
		prepared.previous,
		prepared.certTxn,
		base,
		failure.code,
		failure.detail,
		failure.timing,
		failure.cause,
	)
}

type preparedApply struct {
	staged                  stagedApply
	stagedCerts             []stagedCertificate
	previous                *activeState
	certTxn                 *certificateTransaction
	expectedObservedPackIDs []string
}

func (a *Applier) prepareApply(
	req Request,
	stageDir string,
) (preparedApply, error) {
	staged, err := a.stageApply(req, stageDir)
	if err != nil {
		return preparedApply{}, err
	}

	stagedCerts, err := stageCertificateSources(
		a.opts.CertificateMaterializeRoot,
		req.Certificates,
		stageDir,
	)
	if err != nil {
		return preparedApply{}, rejectedFailure(
			artifactErrorCode(err),
			"certificate artifact rejected",
			fmt.Errorf("certificate artifact rejected: %w", err),
		)
	}

	expectedObservedPackIDs := []string{req.PackID}
	if payloadID, ok, err := packPayloadSHA256(staged.pack); err == nil && ok {
		expectedObservedPackIDs = append(expectedObservedPackIDs, payloadID)
	}

	previous, err := readActiveState(
		a.activeConfigPath(),
		a.sitesConfigDir(),
		a.opts.MaxConfigBytes,
	)
	if err != nil {
		return preparedApply{}, failedFailure(
			ErrorCodeActiveStateInvalid,
			"could not snapshot the previous active.conf",
			err,
		)
	}

	var certTxn *certificateTransaction
	if len(req.Certificates) > 0 {
		certTxn = newCertificateTransaction(a.opts.InstallRoot)
		if err := certTxn.inspectTargets(req.Certificates); err != nil {
			return preparedApply{}, rejectedFailure(
				artifactErrorCode(err),
				"certificate destination rejected",
				fmt.Errorf("certificate destination rejected: %w", err),
			)
		}
	}

	return preparedApply{
		staged:                  staged,
		stagedCerts:             stagedCerts,
		previous:                previous,
		certTxn:                 certTxn,
		expectedObservedPackIDs: expectedObservedPackIDs,
	}, nil
}

func (a *Applier) installCertificates(
	stagedCerts []stagedCertificate,
	certTxn *certificateTransaction,
) error {
	if certTxn == nil {
		return nil
	}
	if err := certTxn.install(stagedCerts, a.logger); err != nil {
		return rollbackFailure(
			ErrorCodeInstallFailed,
			"could not install certificates",
			rollbackBeforeReload,
			err,
		)
	}
	return nil
}

func (a *Applier) testCandidate(
	ctx context.Context,
	req Request,
	staged stagedApply,
	stageDir string,
) error {
	testReq := TestRequest{
		ApplyID:          req.ApplyID,
		Generation:       req.Generation,
		ConfigPath:       staged.config,
		ConfigSHA256:     req.ConfigSHA256,
		SiteConfigDir:    staged.sitesDir,
		PackPath:         staged.pack,
		PackID:           req.PackID,
		Prefix:           stageDir,
		InstallRoot:      a.opts.InstallRoot,
		ActiveConfigPath: a.activeConfigPath(),
	}
	if err := a.runner.Test(ctx, testReq); err != nil {
		a.logger.Warn("deployer candidate failed nginx -t",
			"apply_id", req.ApplyID,
			"generation", req.Generation,
			"error", err,
		)
		return err
	}
	return nil
}

func (a *Applier) installAndReload(
	ctx context.Context,
	req Request,
	staged stagedApply,
) error {
	if err := a.installStagedArtifacts(req, staged); err != nil {
		return err
	}
	if err := a.runner.Reload(ctx); err != nil {
		a.logger.Warn("deployer reload failed",
			"apply_id", req.ApplyID,
			"generation", req.Generation,
			"error", err,
		)
		return rollbackFailure(
			ErrorCodeReloadFailed,
			"NGINX reload failed",
			rollbackBeforeReload,
			err,
		)
	}
	return nil
}

func (a *Applier) verifyObserved(
	ctx context.Context,
	req Request,
	expectedObservedPackIDs []string,
) (ObservedState, error) {
	observed, err := a.observe(ctx, req, expectedObservedPackIDs)
	if err == nil {
		return observed, nil
	}
	code := ErrorCodeObserveFailed
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		code = ErrorCodeCanceled
	case errors.Is(err, errObservedMismatch):
		code = ErrorCodeObservedMismatch
	}
	return observed, rollbackFailure(
		code,
		"observed runtime state did not confirm the deployment",
		rollbackAfterReload,
		err,
	)
}

type stagedApply struct {
	config   string
	sitesDir string
	pack     string
}

func (a *Applier) stageApply(
	req Request,
	stageDir string,
) (stagedApply, error) {
	stagedConfigDir := filepath.Join(stageDir, "config")
	stagedSitesDir := filepath.Join(stagedConfigDir, "sites")
	if err := os.MkdirAll(stagedSitesDir, 0o700); err != nil {
		return stagedApply{}, failedFailure(
			ErrorCodeStagingFailed,
			"could not create staging config directory",
			fmt.Errorf("create staging config directory: %w", err),
		)
	}
	staged := stagedApply{
		config:   filepath.Join(stagedConfigDir, "active.conf"),
		sitesDir: stagedSitesDir,
		pack:     filepath.Join(stageDir, "candidate.pack"),
	}
	wantMainSHA := req.ConfigSHA256
	if len(req.ConfigFiles) > 0 {
		wantMainSHA = ""
	}
	if err := stageArtifact(
		a.opts.ArtifactsRoot,
		"config_path",
		req.ConfigPath,
		staged.config,
		a.opts.MaxConfigBytes,
		wantMainSHA,
	); err != nil {
		return stagedApply{}, rejectedArtifactError("config", err)
	}
	if err := stageArtifact(
		a.opts.ArtifactsRoot,
		"pack_path",
		req.PackPath,
		staged.pack,
		a.opts.MaxPackBytes,
		req.PackID,
	); err != nil {
		return stagedApply{}, rejectedArtifactError("pack", err)
	}
	if err := stageSiteConfigs(
		a.opts.ArtifactsRoot,
		req.ConfigFiles,
		staged.sitesDir,
	); err != nil {
		return stagedApply{}, rejectedArtifactError("config", err)
	}
	if len(req.ConfigFiles) > 0 {
		bundleSHA, err := stagedBundleSHA256(
			staged.config,
			staged.sitesDir,
			req.ConfigFiles,
			a.opts.MaxConfigBytes,
		)
		if err != nil {
			return stagedApply{}, rejectedArtifactError("config", err)
		}
		if bundleSHA != req.ConfigSHA256 {
			return stagedApply{}, rejectedArtifactError(
				"config",
				fmt.Errorf(
					"config bundle sha256 %s: %w",
					bundleSHA,
					errArtifactHashMismatch,
				),
			)
		}
	}
	return staged, nil
}

func (a *Applier) installStagedArtifacts(
	req Request,
	staged stagedApply,
) error {
	failInstall := func(detail string, err error) error {
		return rollbackFailure(
			ErrorCodeInstallFailed,
			detail,
			rollbackBeforeReload,
			err,
		)
	}

	packPath := versionedArtifactPath(a.opts.InstallRoot, "packs", req.PackID, ".pack")
	if err := installVersionedArtifact(
		staged.pack,
		packPath,
		req.PackID,
		artifactFileMode,
	); err != nil {
		return failInstall("could not install the versioned pack", err)
	}
	configPath := versionedArtifactPath(
		a.opts.InstallRoot,
		filepath.Join("nginx", "history"),
		req.ConfigSHA256,
		".conf",
	)
	mainSHA, err := fileSHA256(staged.config)
	if err != nil {
		return failInstall("could not hash staged active.conf", err)
	}
	if err := installVersionedArtifact(
		staged.config,
		configPath,
		mainSHA,
		artifactFileMode,
	); err != nil {
		return failInstall("could not install the versioned config", err)
	}
	if err := installLiveSiteConfigs(
		a.sitesConfigDir(),
		staged.sitesDir,
		req.ConfigFiles,
	); err != nil {
		return failInstall("could not install site configurations", err)
	}
	if err := replaceFileAtomic(
		staged.config,
		a.activeConfigPath(),
		mainSHA,
		artifactFileMode,
	); err != nil {
		return failInstall("could not atomically replace active.conf", err)
	}
	return nil
}

func (a *Applier) activeConfigPath() string {
	return filepath.Join(a.opts.InstallRoot, "nginx", "active.conf")
}

func (a *Applier) sitesConfigDir() string {
	return filepath.Join(a.opts.InstallRoot, "nginx", "sites")
}
