package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/publish"
	"github.com/0waf/0waf/internal/siteconfig"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/id"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
	"github.com/0waf/0waf/pkg/ruleconfig"
)

// DeployerClient is the control-plane boundary to the local Unix-socket
// deployer. It never exposes TCP, shell, or request-supplied socket/path
// controls.
type DeployerClient interface {
	Apply(ctx context.Context, req deployer.Request) (deployer.Response, error)
	Available(ctx context.Context) error
}

const maxApplyManifestBytes = 256 << 10

type activeSiteState struct {
	Site     store.Site
	Revision store.SiteRevision
	Config   siteconfig.Document
}

type applyState struct {
	listeners   []store.Listener
	sites       []activeSiteState
	ruleConfig  ruleconfig.Document
	ruleCatalog ruledata.Catalog
	blockPage   blockpage.Document
}

func (s applyState) copy() applyState {
	out := s
	out.listeners = append([]store.Listener(nil), s.listeners...)
	out.sites = append([]activeSiteState(nil), s.sites...)
	out.ruleConfig = s.ruleConfig.Clone()
	out.ruleCatalog.Rules = append([]ruledata.Rule(nil), s.ruleCatalog.Rules...)
	out.blockPage = s.blockPage.Clone()
	return out
}

func (s *applyState) sort() {
	sort.Slice(s.listeners, func(i, j int) bool {
		return s.listeners[i].ID < s.listeners[j].ID
	})
	sort.Slice(s.sites, func(i, j int) bool {
		return s.sites[i].Site.ID < s.sites[j].Site.ID
	})
}

type applyError struct {
	status int
	code   string
	detail string
	err    error
}

func (e *applyError) Error() string {
	if e.detail != "" {
		return e.detail
	}
	if e.err != nil {
		return e.err.Error()
	}
	return "应用配置失败"
}

func (e *applyError) Unwrap() error { return e.err }

func newApplyError(status int, code, detail string, err error) *applyError {
	return &applyError{status: status, code: code, detail: detail, err: err}
}

func (a *API) writeStoreOrApplyError(w http.ResponseWriter, r *http.Request, err error) {
	var applyErr *applyError
	if errors.As(err, &applyErr) {
		if applyErr.code != "" {
			setAuditErrorCode(r, applyErr.code)
		}
		a.writeProblem(w, r, applyErr.status, applyErr.Error())
		return
	}
	a.writeStoreError(w, r, err, "资源不存在")
}

func (a *API) writeStoreError(
	w http.ResponseWriter,
	r *http.Request,
	err error,
	notFoundDetail string,
) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		a.writeProblem(w, r, http.StatusNotFound, notFoundDetail)
	case errors.Is(err, store.ErrConflict):
		setAuditErrorCode(r, auditErrConflict)
		a.writeProblem(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrVersionConflict):
		setAuditErrorCode(r, auditErrPreconditionFailed)
		a.writeProblem(w, r, http.StatusPreconditionFailed, err.Error())
	case errors.Is(err, store.ErrInvalidInput):
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrPreconditionFailed):
		setAuditErrorCode(r, auditErrPreconditionFailed)
		a.writeProblem(w, r, http.StatusPreconditionFailed, err.Error())
	default:
		a.logger.Error("store operation failed", "error", err, "path", r.URL.Path)
		a.writeProblem(w, r, http.StatusInternalServerError, "存储操作失败")
	}
}

func parseStoredSiteConfig(
	siteID string,
	revision store.SiteRevision,
) (siteconfig.Document, error) {
	doc, err := siteconfig.Parse([]byte(revision.ConfigJSON))
	if err != nil {
		return siteconfig.Document{}, fmt.Errorf(
			"stored config revision %d for site %q is invalid: %w",
			revision.Revision,
			siteID,
			err,
		)
	}
	hash, err := doc.SHA256()
	if err != nil {
		return siteconfig.Document{}, fmt.Errorf(
			"stored config revision %d for site %q sha256 failed: %w",
			revision.Revision,
			siteID,
			err,
		)
	}
	if !strings.EqualFold(hash, revision.SHA256) {
		return siteconfig.Document{}, fmt.Errorf(
			"stored config revision %d for site %q does not match its sha256",
			revision.Revision,
			siteID,
		)
	}
	return doc, nil
}

// loadActiveStateOrWriteError loads the active state and writes the error
// response on failure. The caller must hold a.apply.mu so the snapshot stays
// consistent with the subsequent apply.
func (a *API) loadActiveStateOrWriteError(w http.ResponseWriter, r *http.Request) (applyState, bool) {
	state, err := a.loadActiveState(r.Context())
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return applyState{}, false
	}
	return state, true
}

func (a *API) loadActiveState(ctx context.Context) (applyState, error) {
	listeners, err := a.store.ListListeners(ctx)
	if err != nil {
		return applyState{}, err
	}
	active, err := a.store.ListActiveSiteConfigs(ctx)
	if err != nil {
		return applyState{}, err
	}
	sites := make([]activeSiteState, 0, len(active))
	for _, item := range active {
		doc, err := parseStoredSiteConfig(item.Site.ID, item.Revision)
		if err != nil {
			return applyState{}, newApplyError(
				http.StatusInternalServerError,
				"",
				"已保存的站点配置无效",
				err,
			)
		}
		sites = append(sites, activeSiteState{
			Site:     item.Site,
			Revision: item.Revision,
			Config:   doc.RefreshExpiry(a.now().UTC()),
		})
	}
	ruleConfig, _, err := a.loadRuleConfigState(ctx)
	if err != nil {
		return applyState{}, err
	}
	ruleCatalogState, err := a.loadRuntimeRuleCatalogState(ctx)
	if err != nil {
		return applyState{}, err
	}
	blockPageConfig, _, err := a.loadBlockPageConfigState(ctx)
	if err != nil {
		return applyState{}, err
	}
	state := applyState{
		listeners:   listeners,
		sites:       sites,
		ruleConfig:  ruleConfig,
		ruleCatalog: ruleCatalogState.catalog,
		blockPage:   blockPageConfig,
	}
	state.sort()
	return state, nil
}

func certificateInUseByActiveSites(state applyState, certificateID string) bool {
	return len(activeSiteNamesUsingCertificate(state, certificateID)) > 0
}

func activeSiteNamesUsingCertificate(state applyState, certificateID string) []string {
	names := make([]string, 0)
	for _, site := range state.sites {
		if site.Config.CertificateID == certificateID {
			names = append(names, site.Site.Name)
		}
	}
	sort.Strings(names)
	return names
}

func (a *API) resolvePublishCertificate(
	ctx context.Context,
	certID string,
	siteName string,
) (publish.CertificateSource, error) {
	record, err := a.store.GetCertificate(ctx, certID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return publish.CertificateSource{}, newApplyError(
				http.StatusConflict,
				"certificate_missing",
				fmt.Sprintf(
					"站点 %q 引用的证书不存在，请重新选择证书",
					siteName,
				),
				err,
			)
		}
		return publish.CertificateSource{}, err
	}
	if record.CertificatePath == "" || record.KeyPath == "" {
		return publish.CertificateSource{}, newApplyError(
			http.StatusConflict,
			"certificate_materialization_invalid",
			fmt.Sprintf("站点 %q 引用的证书尚未物化", siteName),
			nil,
		)
	}
	source, err := publish.ReadCertificateSource(
		a.certificates.materializeDir,
		record.ID,
		record.MaterializedDir,
		record.CertificatePath,
		record.KeyPath,
	)
	if err != nil {
		return publish.CertificateSource{}, newApplyError(
			http.StatusConflict,
			"certificate_materialization_invalid",
			fmt.Sprintf("站点 %q 引用的证书文件无效：%v", siteName, err),
			err,
		)
	}
	if record.CertSHA256 == "" ||
		!strings.EqualFold(
			strings.TrimPrefix(source.CertSHA256, "sha256:"),
			record.CertSHA256,
		) {
		return publish.CertificateSource{}, newApplyError(
			http.StatusConflict,
			"certificate_materialization_invalid",
			fmt.Sprintf("站点 %q 引用的证书文件与已保存证书不一致", siteName),
			nil,
		)
	}
	return source, nil
}

func configurationValidationError(err error) *applyError {
	return newApplyError(
		http.StatusConflict,
		"validation_failed",
		"配置校验失败："+err.Error(),
		err,
	)
}

func (a *API) previewGlobalState(
	ctx context.Context,
	state applyState,
) (publish.Plan, error) {
	if a.apply.artifactsRoot == "" {
		return publish.Plan{}, newApplyError(
			http.StatusServiceUnavailable,
			"artifacts_unavailable",
			"未配置配置产物目录，无法生效",
			nil,
		)
	}
	artifactRoot, err := publish.ValidateArtifactRoot(a.apply.artifactsRoot)
	if err != nil {
		a.logger.Error("invalid artifact root", "error", err)
		return publish.Plan{}, newApplyError(
			http.StatusInternalServerError,
			"artifacts_invalid",
			"配置产物目录无效",
			err,
		)
	}

	listeners := make([]domain.Listener, 0, len(state.listeners))
	for _, raw := range state.listeners {
		normalized, err := domain.NormalizeListener(raw)
		if err != nil {
			return publish.Plan{}, newApplyError(
				http.StatusConflict,
				"validation_failed",
				"监听器配置无效："+err.Error(),
				err,
			)
		}
		listeners = append(listeners, normalized)
	}

	siteInputs := make([]publish.SiteInput, 0, len(state.sites))
	certIDs := make([]string, 0)
	seenCerts := make(map[string]struct{})
	siteNamesByCert := make(map[string]string)
	for _, site := range state.sites {
		siteInputs = append(siteInputs, publish.SiteInput{
			Site:           policySite(site.Site),
			Document:       site.Config,
			PolicyRevision: site.Revision.Revision,
		})
		if certID := site.Config.CertificateID; certID != "" {
			if _, exists := siteNamesByCert[certID]; !exists {
				siteNamesByCert[certID] = site.Site.Name
			}
			if _, exists := seenCerts[certID]; !exists {
				seenCerts[certID] = struct{}{}
				certIDs = append(certIDs, certID)
			}
		}
	}
	sort.Slice(siteInputs, func(i, j int) bool {
		return siteInputs[i].Site.ID < siteInputs[j].Site.ID
	})
	sort.Strings(certIDs)
	certSources := make([]publish.CertificateSource, 0, len(certIDs))
	for _, certID := range certIDs {
		source, err := a.resolvePublishCertificate(ctx, certID, siteNamesByCert[certID])
		if err != nil {
			return publish.Plan{}, err
		}
		certSources = append(certSources, source)
	}
	targetSiteID := ""
	if len(siteInputs) > 0 {
		targetSiteID = siteInputs[0].Site.ID
	}

	evaluationTime := a.now().UTC()
	catalog := state.ruleCatalog
	plan, err := publish.PreviewMultiSite(publish.MultiSiteInput{
		TargetSiteID: targetSiteID,
		Sites:        siteInputs,
		Listeners:    listeners,
		ArtifactRoot: artifactRoot,
		PackPath:     filepath.Join(artifactRoot, "packs", "global-provisional.pack"),
		PackPathFromDigest: func(packSHA256 string) string {
			return filepath.Join(
				artifactRoot,
				"packs",
				"sha256-"+strings.TrimPrefix(packSHA256, "sha256:")+".pack",
			)
		},
		DiagnosticsStatusPath:   a.apply.diagnosticsStatusPath,
		DiagnosticsStatusListen: a.apply.diagnosticsStatusListen,
		CertificateInstallRoot:  a.apply.installRoot,
		Certificates:            certSources,
		Runtime:                 a.apply.nginxRuntime,
		RuleProtection:          &state.ruleConfig,
		RuleCatalog:             &catalog,
		BlockPage:               state.blockPage,
		EvaluationTime:          evaluationTime,
		CreatedAt:               evaluationTime,
	})
	if err != nil {
		return publish.Plan{}, configurationValidationError(err)
	}
	return plan, nil
}

func policySite(site store.Site) publish.Site {
	return publish.Site{ID: site.ID, Name: site.Name}
}

type applyTrigger struct {
	kind         string
	siteID       string
	listenerID   string
	siteRevision int
}

// applyStateAndCommit validates and applies the complete candidate state
// through the local deployer. On success it invokes commit, which must persist
// the domain change and the supplied apply record atomically. On failure before
// the commit point, no database state is changed and the deployer has restored
// the previous active configuration.
func (a *API) applyStateAndCommit(
	ctx context.Context,
	trigger applyTrigger,
	state applyState,
	commit func(context.Context, store.ApplyRecord) error,
) error {
	if a.apply.deployer == nil {
		return newApplyError(
			http.StatusServiceUnavailable,
			"deployer_unavailable",
			"本地部署器不可用，配置未生效",
			nil,
		)
	}
	plan, err := a.previewGlobalState(ctx, state)
	if err != nil {
		return err
	}
	written, err := a.writeApplyArtifacts(plan)
	if err != nil {
		return err
	}
	if a.bans != nil && a.bans.Configured() {
		if err := a.bans.SnapshotForReload(ctx); err != nil {
			a.logger.Warn("snapshot ban state before reload failed", "error", err)
			if fileErr := a.bans.WriteStateFile(ctx); fileErr != nil {
				return newApplyError(
					http.StatusInternalServerError,
					"ban_state_failed",
					"无法保存封禁状态快照："+fileErr.Error(),
					fileErr,
				)
			}
		}
	}
	applied, err := a.deployPrepared(ctx, plan, written)
	if err != nil {
		return err
	}
	record := buildApplyRecord(trigger, plan, written, applied, a.utcNowNano())
	if err := commit(ctx, record); err != nil {
		if restoreErr := a.restorePreviousActive(ctx); restoreErr != nil {
			a.logger.Error(
				"restore previous configuration after commit failure",
				"error",
				restoreErr,
				"apply_id",
				record.ID,
			)
		}
		return newApplyError(
			http.StatusInternalServerError,
			"commit_failed",
			"配置已下发但保存失败，已尝试恢复上一版本："+err.Error(),
			err,
		)
	}
	if a.bans != nil && a.bans.Configured() {
		if err := a.bans.ReconcileAfterReload(ctx); err != nil {
			a.logger.Warn("reconcile ban state after reload failed", "error", err)
		}
	}
	return nil
}

type deployResult struct {
	generation uint64
	applyID    string
	response   deployer.Response
}

// buildApplyRecord assembles the apply record from a successfully deployed
// plan, its written artifacts, and the deployer's observed response.
func buildApplyRecord(
	trigger applyTrigger,
	plan publish.Plan,
	written publish.Written,
	applied deployResult,
	createdAt string,
) store.ApplyRecord {
	return store.ApplyRecord{
		ID:                   applied.applyID,
		Generation:           applied.generation,
		TriggerKind:          trigger.kind,
		SiteID:               trigger.siteID,
		ListenerID:           trigger.listenerID,
		SiteRevision:         trigger.siteRevision,
		ConfigSHA256:         plan.ConfigSHA256,
		PackSHA256:           plan.PackSHA256,
		ManifestSHA256:       plan.ManifestSHA256,
		ConfigPath:           written.ConfigPath,
		PackPath:             written.PackPath,
		ManifestPath:         written.ManifestPath,
		ObservedConfigSHA256: applied.response.ObservedConfigSHA256,
		ObservedPackID:       applied.response.ObservedPackID,
		CreatedAt:            createdAt,
	}
}

func (a *API) writeApplyArtifacts(plan publish.Plan) (publish.Written, error) {
	artifactRoot, err := publish.ValidateArtifactRoot(a.apply.artifactsRoot)
	if err != nil {
		return publish.Written{}, newApplyError(
			http.StatusInternalServerError,
			"artifacts_invalid",
			"配置产物目录无效",
			err,
		)
	}
	if _, err := publish.EnsureArtifactRoot(artifactRoot); err != nil {
		return publish.Written{}, newApplyError(
			http.StatusInternalServerError,
			"artifacts_unavailable",
			"配置产物目录不可写",
			err,
		)
	}
	written, _, err := publish.WritePlanReusingIdentical(artifactRoot, plan)
	if err != nil {
		return publish.Written{}, newApplyError(
			http.StatusInternalServerError,
			"artifact_write_failed",
			"写入配置产物失败",
			err,
		)
	}
	return written, nil
}

func (a *API) deployPrepared(
	ctx context.Context,
	plan publish.Plan,
	written publish.Written,
) (deployResult, error) {
	generation, err := a.store.NextApplyGeneration(ctx)
	if err != nil {
		return deployResult{}, err
	}
	applyID, err := id.NewApplyID()
	if err != nil {
		return deployResult{}, err
	}
	req, err := a.buildApplyRequest(applyID, generation, written, plan.Manifest)
	if err != nil {
		return deployResult{}, newApplyError(
			http.StatusConflict,
			"invalid_artifacts",
			"配置产物校验失败："+err.Error(),
			err,
		)
	}
	resp, err := a.callDeployer(ctx, req)
	if err != nil {
		if errors.Is(err, deployer.ErrInvalidRequest) {
			return deployResult{}, newApplyError(
				http.StatusConflict,
				"invalid_request",
				"本地部署器拒绝了配置请求："+err.Error(),
				err,
			)
		}
		return deployResult{}, newApplyError(
			http.StatusServiceUnavailable,
			"deployer_unavailable",
			"本地部署器不可用，配置未生效："+err.Error(),
			err,
		)
	}
	if !deployerResponseConfirms(req, plan, written, resp) {
		return deployResult{}, deployerOutcomeError(plan, written, resp)
	}
	return deployResult{generation: generation, applyID: applyID, response: resp}, nil
}

func (a *API) callDeployer(
	ctx context.Context,
	req deployer.Request,
) (deployer.Response, error) {
	a.monitor.applying.Add(1)
	defer a.monitor.applying.Add(-1)
	return a.apply.deployer.Apply(ctx, req)
}

func (a *API) buildApplyRequest(
	applyID string,
	generation uint64,
	written publish.Written,
	manifest publish.Manifest,
) (deployer.Request, error) {
	req := deployer.Request{
		Generation:   generation,
		ConfigPath:   written.ConfigPath,
		ConfigSHA256: written.ConfigSHA256,
		PackPath:     written.PackPath,
		PackID:       written.PackSHA256,
		ApplyID:      applyID,
	}
	for _, entry := range manifest.ConfigFiles {
		if entry.Name == "active.conf" {
			continue
		}
		name := strings.TrimPrefix(entry.Name, "sites/")
		req.ConfigFiles = append(req.ConfigFiles, deployer.ConfigFileInstall{
			Name:      name,
			Path:      entry.Path,
			SHA256:    entry.SHA256,
			SizeBytes: entry.SizeBytes,
		})
	}
	if len(manifest.ConfigFiles) == 0 && len(manifest.SiteIDs) > 0 {
		return deployer.Request{}, errors.New(
			"configuration manifest is missing config_files",
		)
	}
	if len(manifest.Certificates) > 0 {
		installs := make([]deployer.CertificateInstall, 0, len(manifest.Certificates))
		for _, entry := range manifest.Certificates {
			installs = append(installs, deployer.CertificateInstall{
				CertificateID:         entry.CertificateID,
				SourceCertificatePath: entry.SourceCertificatePath,
				SourceKeyPath:         entry.SourceKeyPath,
				TargetCertificatePath: entry.TargetCertificatePath,
				TargetKeyPath:         entry.TargetKeyPath,
				CertificateSHA256:     entry.CertificateSHA256,
				CertificateSizeBytes:  entry.CertificateSizeBytes,
				KeySHA256:             entry.KeySHA256,
				KeySizeBytes:          entry.KeySizeBytes,
			})
		}
		req.Certificates = installs
	}
	if err := deployer.ValidateRequestWithRoots(req, a.deployerRequestRoots()); err != nil {
		return deployer.Request{}, err
	}
	return req, nil
}

func (a *API) deployerRequestRoots() deployer.RequestRoots {
	return deployer.RequestRoots{
		ArtifactsRoot:              a.apply.artifactsRoot,
		InstallRoot:                a.apply.installRoot,
		CertificateMaterializeRoot: a.certificates.materializeDir,
	}
}

func deployerResponseConfirms(
	req deployer.Request,
	plan publish.Plan,
	written publish.Written,
	resp deployer.Response,
) bool {
	if resp.Status != string(deployer.StateActive) {
		return false
	}
	if resp.ApplyID != req.ApplyID || resp.Generation != req.Generation {
		return false
	}
	if resp.DesiredConfigSHA256 != plan.ConfigSHA256 {
		return false
	}
	if resp.DesiredPackID != plan.PackSHA256 {
		return false
	}
	if resp.ObservedConfigSHA256 != plan.ConfigSHA256 {
		return false
	}
	return deployer.PackIdentityMatches(
		written.PackPath,
		plan.PackSHA256,
		resp.ObservedPackID,
	)
}

func deployerOutcomeError(
	plan publish.Plan,
	written publish.Written,
	resp deployer.Response,
) error {
	code := resp.ErrorCode
	if code == "" {
		if resp.Status == string(deployer.StateRejected) {
			code = "deployer_rejected"
		} else if resp.Status == string(deployer.StateActive) {
			code = deployer.ErrorCodeObservedMismatch
		} else {
			code = "apply_failed"
		}
	}
	detail := strings.TrimSpace(strings.Join([]string{resp.Error, resp.Detail}, "；"))
	if detail == "" {
		detail = "部署器返回 " + resp.Status
	}
	if code == deployer.ErrorCodeRollbackFailed {
		return newApplyError(
			http.StatusInternalServerError,
			code,
			"配置生效失败且自动恢复上一版本失败，请立即检查 NGINX 配置："+detail,
			nil,
		)
	}
	message := "配置未生效，已保持原配置：" + detail
	if resp.RolledBack {
		message = "保存失败，已自动恢复上一版本：" + detail
	}
	return newApplyError(
		http.StatusConflict,
		code,
		message,
		nil,
	)
}

// restorePreviousActive re-applies the last known active artifact snapshot
// when a post-deployer database commit fails. It confirms the restored
// configuration with the same pack-identity checks as a normal apply.
func (a *API) restorePreviousActive(ctx context.Context) error {
	if a.apply.deployer == nil {
		return errors.New("deployer is not configured")
	}
	prev, err := a.store.LatestApplyRecord(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("no previous active configuration is recorded")
	}
	if err != nil {
		return err
	}
	manifest, err := a.readApplyManifest(prev)
	if err != nil {
		return err
	}
	written := publish.Written{
		Root:           a.apply.artifactsRoot,
		PackPath:       prev.PackPath,
		ConfigPath:     prev.ConfigPath,
		ManifestPath:   prev.ManifestPath,
		PackSHA256:     prev.PackSHA256,
		ConfigSHA256:   prev.ConfigSHA256,
		ManifestSHA256: prev.ManifestSHA256,
	}
	plan := publish.Plan{
		ConfigSHA256: prev.ConfigSHA256,
		PackSHA256:   prev.PackSHA256,
		Manifest:     manifest,
	}
	applied, err := a.deployPrepared(ctx, plan, written)
	if err != nil {
		return err
	}
	record := prev
	record.ID = applied.applyID
	record.Generation = applied.generation
	record.ObservedConfigSHA256 = applied.response.ObservedConfigSHA256
	record.ObservedPackID = applied.response.ObservedPackID
	record.CreatedAt = a.utcNowNano()
	if _, err := a.store.InsertApplyRecord(ctx, record); err != nil {
		return err
	}
	return nil
}

func (a *API) readApplyManifest(record store.ApplyRecord) (publish.Manifest, error) {
	if record.ManifestPath == "" || record.ManifestSHA256 == "" {
		return publish.Manifest{}, errors.New("apply record has no manifest")
	}
	data, err := deployer.ReadArtifactFile(
		a.apply.artifactsRoot,
		"manifest_path",
		record.ManifestPath,
		record.ManifestSHA256,
		maxApplyManifestBytes,
	)
	if err != nil {
		return publish.Manifest{}, err
	}
	manifest, err := publish.ParseManifest(data)
	if err != nil {
		return publish.Manifest{}, err
	}
	if manifest.ConfigSHA256 != record.ConfigSHA256 ||
		manifest.PackSHA256 != record.PackSHA256 ||
		manifest.PackPath != record.PackPath {
		return publish.Manifest{}, errors.New("manifest does not match apply record")
	}
	if len(manifest.ConfigFiles) > 0 &&
		manifest.ConfigFiles[0].Name == "active.conf" &&
		manifest.ConfigFiles[0].Path != record.ConfigPath {
		return publish.Manifest{}, errors.New("manifest active config does not match apply record")
	}
	return manifest, nil
}

func (a *API) deployerStatus(ctx context.Context) deployerStatusResponse {
	applying := a.monitor.applying.Load() > 0
	status := deployerStatusResponse{Transport: "unix", Applying: applying}
	if a.apply.deployer == nil {
		status.Status = statusUnavailable
		status.Detail = "local deployer client is not configured"
		return status
	}
	statusCtx, cancel := context.WithTimeout(ctx, deployerStatusTimeout)
	defer cancel()
	if err := a.apply.deployer.Available(statusCtx); err != nil {
		status.Status = statusUnavailable
		status.Detail = "local deployer socket is unavailable: " + err.Error()
		return status
	}
	status.Status = statusAvailable
	status.Detail = "local deployer socket is reachable; active state requires a confirmed apply response"
	if applying {
		status.Detail = "local deployer apply is in progress"
	}
	return status
}

const deployerStatusTimeout = 2 * time.Second
