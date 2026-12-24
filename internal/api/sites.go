package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/siteconfig"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/id"
	"github.com/0waf/0waf/pkg/policy"
)

const (
	maxSiteRequestBytes   = siteconfig.MaxDocumentBytes + 8<<10
	maxUnknownOverrideIDs = 5
)

type siteSummaryResponse struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	ActiveRevision int    `json:"active_revision"`
	ConfigSHA256   string `json:"config_sha256"`
	Mode           string `json:"mode"`
	FailMode       string `json:"fail_mode"`
	BlockLevel     string `json:"block_level"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

// siteListItemResponse is one row in GET /api/v1/sites.
type siteListItemResponse struct {
	siteSummaryResponse
	Host string `json:"host,omitempty"`
	URL  string `json:"url,omitempty"`
}

// siteConfigResponse is the shared configuration projection used by both
// the active-site and revision-detail responses.
type siteConfigResponse struct {
	Host              string                  `json:"host"`
	ListenerIDs       []string                `json:"listener_ids"`
	UpstreamHost      string                  `json:"upstream_host,omitempty"`
	CertificateID     string                  `json:"certificate_id,omitempty"`
	CustomConfig      string                  `json:"custom_config,omitempty"`
	RequestHeaders    *[]domain.RequestHeader `json:"request_headers,omitempty"`
	ClientMaxBodySize *int                    `json:"client_max_body_size,omitempty"`
	BlockPage         *blockpage.Override     `json:"block_page,omitempty"`
	Upstream          siteconfig.UpstreamPool `json:"upstream"`
	Policy            policy.Document         `json:"policy"`
}

func siteConfigResponseFrom(doc siteconfig.Document) siteConfigResponse {
	headers := domain.DefaultRequestHeaders()
	if doc.RequestHeaders != nil {
		headers = make([]domain.RequestHeader, len(*doc.RequestHeaders))
		copy(headers, *doc.RequestHeaders)
	}
	clientMaxBodySize := doc.Policy.WAF.Body.StreamLimit
	if doc.ClientMaxBodySize != nil {
		clientMaxBodySize = *doc.ClientMaxBodySize
	}
	return siteConfigResponse{
		Host:              doc.Host,
		ListenerIDs:       doc.ListenerIDs,
		UpstreamHost:      doc.UpstreamHost,
		CertificateID:     doc.CertificateID,
		CustomConfig:      doc.CustomConfig,
		RequestHeaders:    &headers,
		ClientMaxBodySize: &clientMaxBodySize,
		BlockPage:         doc.BlockPage,
		Upstream:          doc.Upstream,
		Policy:            doc.Policy,
	}
}

type siteResponse struct {
	siteSummaryResponse
	siteConfigResponse
	RestoredFromRevision *int `json:"restored_from_revision,omitempty"`
}

type siteRevisionSummaryResponse struct {
	Revision  int    `json:"revision"`
	SHA256    string `json:"sha256"`
	CreatedAt string `json:"created_at"`
}

type siteRevisionListResponse struct {
	SiteID         string                        `json:"site_id"`
	ActiveRevision int                           `json:"active_revision"`
	Revisions      []siteRevisionSummaryResponse `json:"revisions"`
}

type siteRevisionDetailResponse struct {
	SiteID    string `json:"site_id"`
	Revision  int    `json:"revision"`
	Active    bool   `json:"active"`
	SHA256    string `json:"sha256"`
	CreatedAt string `json:"created_at"`
	siteConfigResponse
}

type siteBodyInput struct {
	name      string
	hasName   bool
	doc       siteconfig.Document
	canonical string
	hash      string
}

func (a *API) handleSites(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.listSites(w, r)
	case http.MethodPost:
		a.createSite(w, r)
	}
}

func (a *API) listSites(w http.ResponseWriter, r *http.Request) {
	sites, err := a.store.ListSites(r.Context())
	if err != nil {
		a.logger.Error("list sites", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法获取站点列表")
		return
	}
	active, err := a.store.ListActiveSiteConfigs(r.Context())
	if err != nil {
		a.logger.Error("list active site configs", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法获取站点列表")
		return
	}
	bySite := make(map[string]activeSiteState, len(active))
	for _, item := range active {
		doc, err := parseStoredSiteConfig(item.Site.ID, item.Revision)
		if err != nil {
			a.logger.Error("parse active site config", "error", err, "site_id", item.Site.ID)
			a.writeProblem(w, r, http.StatusInternalServerError, "已保存的站点配置无效")
			return
		}
		bySite[item.Site.ID] = activeSiteState{
			Site:     item.Site,
			Revision: item.Revision,
			Config:   doc,
		}
	}
	listeners, err := a.store.ListListeners(r.Context())
	if err != nil {
		a.logger.Error("list listeners for site summaries", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法获取站点列表")
		return
	}
	listenerByID := make(map[string]store.Listener, len(listeners))
	for _, listener := range listeners {
		listenerByID[listener.ID] = listener
	}
	responses := make([]siteListItemResponse, 0, len(sites))
	for _, site := range sites {
		item := siteListItemResponse{
			siteSummaryResponse: siteSummaryFrom(site, activeSiteState{}),
		}
		if state, ok := bySite[site.ID]; ok {
			item.siteSummaryResponse = siteSummaryFrom(site, state)
			item.Host = state.Config.Host
			item.URL = siteAccessURL(
				state.Config.Host,
				state.Config.ListenerIDs,
				listenerByID,
			)
		}
		responses = append(responses, item)
	}
	a.writeJSON(w, http.StatusOK, responses)
}

func siteSummaryFrom(site store.Site, state activeSiteState) siteSummaryResponse {
	summary := siteSummaryResponse{
		ID:             site.ID,
		Name:           site.Name,
		ActiveRevision: site.ActiveRevision,
		CreatedAt:      site.CreatedAt,
		UpdatedAt:      site.UpdatedAt,
	}
	if state.Revision.SHA256 != "" {
		summary.ConfigSHA256 = state.Revision.SHA256
	}
	if state.Site.ID != "" {
		summary.Mode = state.Config.Policy.Mode
		summary.FailMode = state.Config.Policy.FailMode
		summary.BlockLevel = state.Config.Policy.WAF.Common.BlockLevel
	}
	return summary
}

// siteAccessURL derives one browser-openable address from the site host and
// its bound listeners. HTTPS listeners win over HTTP; among the same protocol
// the lowest port and then listener ID provide a deterministic choice. Default
// ports 80/443 are omitted.
func siteAccessURL(
	host string,
	listenerIDs []string,
	listeners map[string]store.Listener,
) string {
	if host == "" {
		return ""
	}
	type candidate struct {
		https bool
		port  int
		id    string
	}
	candidates := make([]candidate, 0, len(listenerIDs))
	for _, listenerID := range listenerIDs {
		listener, exists := listeners[listenerID]
		if !exists {
			continue
		}
		candidates = append(candidates, candidate{
			https: listener.Protocol == domain.ProtocolHTTPS,
			port:  listener.Port,
			id:    listener.ID,
		})
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].https != candidates[j].https {
			return candidates[i].https
		}
		if candidates[i].port != candidates[j].port {
			return candidates[i].port < candidates[j].port
		}
		return candidates[i].id < candidates[j].id
	})
	chosen := candidates[0]
	scheme := "http"
	if chosen.https {
		scheme = "https"
	}
	entryHost := host
	if strings.Contains(host, ":") &&
		!strings.HasPrefix(host, "[") {
		entryHost = "[" + host + "]"
	}
	if (scheme == "http" && chosen.port == 80) ||
		(scheme == "https" && chosen.port == 443) {
		return scheme + "://" + entryHost
	}
	return scheme + "://" + entryHost + ":" + strconv.Itoa(chosen.port)
}

func (a *API) createSite(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "site.create", "site", "")
	input, ok := a.decodeSiteBody(w, r, true)
	if !ok {
		return
	}
	name, doc, canonical, hash := input.name, input.doc, input.canonical, input.hash
	siteID, err := id.NewSiteID()
	if err != nil {
		a.logger.Error("generate site id", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法生成站点 ID")
		return
	}
	now := a.utcNowNano()
	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()

	if _, err := a.store.GetSiteByName(r.Context(), name); err == nil {
		setAuditErrorCode(r, auditErrConflict)
		a.writeProblem(w, r, http.StatusConflict, "站点名称已存在")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	state, ok := a.loadActiveStateOrWriteError(w, r)
	if !ok {
		return
	}
	candidate := state.copy()
	initial := activeSiteState{
		Site: store.Site{
			ID:        siteID,
			Name:      name,
			CreatedAt: now,
		},
	}
	candidate.sites = append(
		candidate.sites,
		replaceSiteRevision(initial, canonical, hash, doc, now),
	)
	candidate.sort()

	createdSite, createdRev, err := a.applySiteState(
		r.Context(),
		store.TriggerKindSite,
		siteID,
		1,
		candidate,
		func(ctx context.Context, record store.ApplyRecord) (store.Site, store.SiteRevision, error) {
			return a.store.CreateSiteWithRevision(
				ctx,
				store.Site{ID: siteID, Name: name},
				canonical,
				hash,
				now,
				&record,
			)
		},
	)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	setAuditResourceID(r, siteID)
	setAuditDetailField(r, "name", name)
	setAuditHashes(r, "", hash)
	w.Header().Set("Location", "/api/v1/sites/"+siteID)
	a.writeSiteJSON(w, r, http.StatusCreated, createdSite, createdRev, doc, nil)
}

func (a *API) handleSite(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getSite(w, r)
	case http.MethodPut:
		a.updateSite(w, r)
	case http.MethodDelete:
		a.deleteSite(w, r)
	}
}

func (a *API) getSite(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	site, err := a.store.GetSite(r.Context(), siteID)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	revision, err := a.store.GetSiteRevision(r.Context(), siteID, site.ActiveRevision)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	doc, err := parseStoredSiteConfig(siteID, revision)
	if err != nil {
		a.logger.Error("stored active site config is invalid", "error", err, "site_id", siteID)
		a.writeProblem(w, r, http.StatusInternalServerError, "已保存的站点配置无效")
		return
	}
	doc = doc.RefreshExpiry(a.now().UTC())
	a.writeSiteJSON(w, r, http.StatusOK, site, revision, doc, nil)
}

func (a *API) updateSite(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	setAuditAction(r, "site.update", "site", siteID)

	input, ok := a.decodeSiteBody(w, r, false)
	if !ok {
		return
	}
	updatedSite, updatedRev, doc, ok := a.mutateActiveSiteConfig(
		w, r, siteID, store.TriggerKindSite,
		func(activeSiteState, int, applyState) (siteRevisionMutation, bool) {
			mutation := siteRevisionMutation{
				doc:        input.doc,
				configJSON: input.canonical,
				hash:       input.hash,
			}
			if input.hasName {
				mutation.name = input.name
			}
			return mutation, true
		},
	)
	if !ok {
		return
	}
	a.writeSiteJSON(w, r, http.StatusOK, updatedSite, updatedRev, doc, nil)
}

func (a *API) deleteSite(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	setAuditAction(r, "site.delete", "site", siteID)

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()

	state, ok := a.loadActiveStateOrWriteError(w, r)
	if !ok {
		return
	}
	index := findActiveSiteIndex(state, siteID)
	if index < 0 {
		a.writeProblem(w, r, http.StatusNotFound, "站点不存在")
		return
	}
	current := state.sites[index]
	if !a.checkIfMatchETag(w, r, siteETag(current.Site, current.Revision)) {
		return
	}
	setAuditDetailField(r, "name", current.Site.Name)
	setAuditDetailField(r, "host", current.Config.Host)
	setAuditHashes(r, current.Revision.SHA256, "")

	candidate := state.copy()
	candidate.sites = append(candidate.sites[:index], candidate.sites[index+1:]...)
	if err := a.applyStateAndCommit(
		r.Context(),
		applyTrigger{kind: store.TriggerKindSite, siteID: siteID},
		candidate,
		func(ctx context.Context, record store.ApplyRecord) error {
			return a.store.DeleteSiteWithApply(
				ctx,
				siteID,
				current.Site.ActiveRevision,
				&record,
			)
		},
	); err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	if a.bans != nil && a.bans.Configured() {
		if err := a.bans.SiteDeleted(r.Context(), siteID); err != nil {
			a.logger.Warn("cleanup ban state after site delete failed",
				"error", err, "site_id", siteID)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleSiteRevisions(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	site, err := a.store.GetSite(r.Context(), siteID)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	revisions, err := a.store.ListSiteRevisions(r.Context(), siteID)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	responses := make([]siteRevisionSummaryResponse, 0, len(revisions))
	for _, revision := range revisions {
		responses = append(responses, siteRevisionSummaryResponse{
			Revision:  revision.Revision,
			SHA256:    revision.SHA256,
			CreatedAt: revision.CreatedAt,
		})
	}
	a.writeJSON(w, http.StatusOK, siteRevisionListResponse{
		SiteID:         siteID,
		ActiveRevision: site.ActiveRevision,
		Revisions:      responses,
	})
}

func (a *API) handleSiteRevision(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	revisionNumber, err := parseSiteRevision(r.PathValue("revision"))
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	site, err := a.store.GetSite(r.Context(), siteID)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	revision, err := a.store.GetSiteRevision(r.Context(), siteID, revisionNumber)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	doc, err := parseStoredSiteConfig(siteID, revision)
	if err != nil {
		a.logger.Error("stored site config revision is invalid", "error", err, "site_id", siteID, "revision", revisionNumber)
		a.writeProblem(w, r, http.StatusConflict, "已保存的站点配置版本无效")
		return
	}
	doc = doc.RefreshExpiry(a.now().UTC())
	a.writeJSON(w, http.StatusOK, siteRevisionDetailResponse{
		SiteID:             siteID,
		Revision:           revision.Revision,
		Active:             revision.Revision == site.ActiveRevision,
		SHA256:             revision.SHA256,
		CreatedAt:          revision.CreatedAt,
		siteConfigResponse: siteConfigResponseFrom(doc),
	})
}

func (a *API) handleSiteRevisionActivate(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	setAuditAction(r, "site.rollback", "site", siteID)
	targetRevision, err := parseSiteRevision(r.PathValue("revision"))
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	setAuditDetailField(r, "target_revision", targetRevision)

	updatedSite, updatedRev, targetDoc, ok := a.mutateActiveSiteConfig(
		w, r, siteID, store.TriggerKindRollback,
		func(activeSiteState, int, applyState) (siteRevisionMutation, bool) {
			target, err := a.store.GetSiteRevision(r.Context(), siteID, targetRevision)
			if err != nil {
				a.writeStoreOrApplyError(w, r, err)
				return siteRevisionMutation{}, false
			}
			targetDoc, err := parseStoredSiteConfig(siteID, target)
			if err != nil {
				a.logger.Error(
					"target site revision is invalid",
					"error", err,
					"site_id", siteID,
					"revision", targetRevision,
				)
				a.writeProblem(w, r, http.StatusConflict, "目标站点配置版本无效")
				return siteRevisionMutation{}, false
			}
			return siteRevisionMutation{
				doc:        targetDoc,
				configJSON: target.ConfigJSON,
				hash:       target.SHA256,
			}, true
		},
	)
	if !ok {
		return
	}
	setAuditDetailField(r, "new_revision", updatedSite.ActiveRevision)
	restoredFrom := targetRevision
	a.writeSiteJSON(w, r, http.StatusOK, updatedSite, updatedRev, targetDoc, &restoredFrom)
}

type siteRevisionMutation struct {
	doc        siteconfig.Document
	configJSON string
	hash       string
	name       string
}

type siteRevisionMutator func(
	current activeSiteState,
	index int,
	state applyState,
) (siteRevisionMutation, bool)

// mutateActiveSiteConfig serializes, validates ETag/current state, applies one
// revision mutation, normalizes when needed, and commits the new revision.
func (a *API) mutateActiveSiteConfig(
	w http.ResponseWriter,
	r *http.Request,
	siteID string,
	triggerKind string,
	mutate siteRevisionMutator,
) (store.Site, store.SiteRevision, siteconfig.Document, bool) {
	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()

	state, ok := a.loadActiveStateOrWriteError(w, r)
	if !ok {
		return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
	}
	index := findActiveSiteIndex(state, siteID)
	if index < 0 {
		a.writeProblem(w, r, http.StatusNotFound, "站点不存在")
		return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
	}
	current := state.sites[index]
	if !a.checkIfMatchETag(w, r, siteETag(current.Site, current.Revision)) {
		return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
	}
	mutation, ok := mutate(current, index, state)
	if !ok {
		return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
	}

	now := a.now().UTC()
	doc := mutation.doc
	canonical := mutation.configJSON
	hash := mutation.hash
	if canonical == "" || hash == "" {
		normalized, err := doc.Normalize()
		if err != nil {
			setAuditErrorCode(r, auditErrInvalidPolicy)
			a.writeProblem(w, r, http.StatusConflict, "无法规范化站点配置："+err.Error())
			return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
		}
		normalized = normalized.RefreshExpiry(now)
		canonicalBytes, canonicalHash, err := normalized.CanonicalJSONAndSHA256()
		if err != nil {
			setAuditErrorCode(r, auditErrInvalidPolicy)
			a.writeProblem(w, r, http.StatusConflict, "无法规范化站点配置："+err.Error())
			return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
		}
		doc = normalized
		canonical = string(canonicalBytes)
		hash = canonicalHash
	} else {
		doc = doc.RefreshExpiry(now)
	}

	nextName := current.Site.Name
	rename := mutation.name != "" && mutation.name != current.Site.Name
	if rename {
		if !resourceNamePattern.MatchString(mutation.name) {
			setAuditErrorCode(r, auditErrValidationFailed)
			a.writeProblem(
				w,
				r,
				http.StatusBadRequest,
				"name 必须为 1-64 个字符，仅支持字母、数字、'-'、'_' 或 '.'",
			)
			return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
		}
		existing, err := a.store.GetSiteByName(r.Context(), mutation.name)
		switch {
		case err == nil && existing.ID != siteID:
			setAuditErrorCode(r, auditErrConflict)
			a.writeProblem(w, r, http.StatusConflict, "站点名称已存在")
			return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
		case err != nil && !errors.Is(err, store.ErrNotFound):
			a.writeStoreOrApplyError(w, r, err)
			return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
		}
		nextName = mutation.name
	}

	setAuditDetailField(r, "name", nextName)
	setAuditHashes(r, current.Revision.SHA256, hash)
	nowStored := a.utcNowNano()
	if strings.EqualFold(hash, current.Revision.SHA256) {
		if !rename {
			return current.Site, current.Revision, doc, true
		}
		updatedSite, err := a.store.UpdateSiteName(
			r.Context(),
			siteID,
			current.Site.ActiveRevision,
			nextName,
			nowStored,
		)
		if err != nil {
			a.writeStoreOrApplyError(w, r, err)
			return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
		}
		return updatedSite, current.Revision, doc, true
	}
	updatedSite, updatedRev, err := a.commitSiteRevision(
		r.Context(), index, state, current, canonical, hash, doc,
		nextName, triggerKind, nowStored,
	)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return store.Site{}, store.SiteRevision{}, siteconfig.Document{}, false
	}
	return updatedSite, updatedRev, doc, true
}

func replaceSiteRevision(
	current activeSiteState,
	configJSON string,
	hash string,
	doc siteconfig.Document,
	now string,
) activeSiteState {
	nextRevision := current.Revision.Revision + 1
	current.Site.ActiveRevision = nextRevision
	current.Site.UpdatedAt = now
	current.Revision.SiteID = current.Site.ID
	current.Revision.Revision = nextRevision
	current.Revision.ConfigJSON = configJSON
	current.Revision.SHA256 = hash
	current.Revision.CreatedAt = now
	current.Config = doc
	return current
}

// commitSiteRevision applies one site revision through the common apply
// pipeline. Callers keep their own validation, audit metadata and responses.
func (a *API) commitSiteRevision(
	ctx context.Context,
	index int,
	state applyState,
	current activeSiteState,
	configJSON, hash string,
	doc siteconfig.Document,
	name, triggerKind, now string,
) (store.Site, store.SiteRevision, error) {
	siteID := current.Site.ID
	nextRevision := current.Revision.Revision + 1
	candidate := state.copy()
	replaced := replaceSiteRevision(current, configJSON, hash, doc, now)
	if name != "" {
		replaced.Site.Name = name
	}
	candidate.sites[index] = replaced
	return a.applySiteState(
		ctx,
		triggerKind,
		siteID,
		nextRevision,
		candidate,
		func(ctx context.Context, record store.ApplyRecord) (store.Site, store.SiteRevision, error) {
			return a.store.SaveSiteRevision(
				ctx,
				siteID,
				current.Site.ActiveRevision,
				name,
				configJSON,
				hash,
				now,
				&record,
			)
		},
	)
}

func (a *API) applySiteState(
	ctx context.Context,
	triggerKind string,
	siteID string,
	siteRevision int,
	state applyState,
	save func(context.Context, store.ApplyRecord) (store.Site, store.SiteRevision, error),
) (store.Site, store.SiteRevision, error) {
	var (
		savedSite store.Site
		savedRev  store.SiteRevision
	)
	err := a.applyStateAndCommit(
		ctx,
		applyTrigger{
			kind:         triggerKind,
			siteID:       siteID,
			siteRevision: siteRevision,
		},
		state,
		func(ctx context.Context, record store.ApplyRecord) error {
			site, revision, err := save(ctx, record)
			if err != nil {
				return err
			}
			savedSite = site
			savedRev = revision
			return nil
		},
	)
	return savedSite, savedRev, err
}

func (a *API) writeSiteJSON(
	w http.ResponseWriter,
	r *http.Request,
	status int,
	site store.Site,
	revision store.SiteRevision,
	doc siteconfig.Document,
	restoredFrom *int,
) {
	summary := siteSummaryFrom(site, activeSiteState{Site: site, Revision: revision, Config: doc})
	response := siteResponse{
		siteSummaryResponse:  summary,
		siteConfigResponse:   siteConfigResponseFrom(doc),
		RestoredFromRevision: restoredFrom,
	}
	w.Header().Set("ETag", siteETag(site, revision))
	a.writeJSON(w, status, response)
}

// siteETag covers the site identity (id and current name) together with its
// active config revision, so rename-only updates also invalidate stale
// conditional writes.
func siteETag(site store.Site, revision store.SiteRevision) string {
	sum := sha256.Sum256([]byte(site.ID + "\x00" + site.Name + "\x00" + revision.SHA256))
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func siteConfigETag(sha256Hex string) string {
	return `"` + sha256Hex + `"`
}

func findActiveSiteIndex(state applyState, siteID string) int {
	for index := range state.sites {
		if state.sites[index].Site.ID == siteID {
			return index
		}
	}
	return -1
}
