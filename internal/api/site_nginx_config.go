package api

import (
	"context"
	"net/http"

	"github.com/0waf/0waf/internal/publish"
)

type siteNginxConfigResponse struct {
	SiteID   string `json:"site_id"`
	Revision int    `json:"revision"`
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Content  string `json:"content"`
}

func (a *API) handleSiteNginxConfig(w http.ResponseWriter, r *http.Request) {
	a.writeSiteNginxConfig(w, r, r.PathValue("site_id"), 0)
}

func (a *API) handleSiteRevisionNginxConfig(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	revision, err := parseSiteRevision(r.PathValue("revision"))
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	a.writeSiteNginxConfig(w, r, siteID, revision)
}

func (a *API) writeSiteNginxConfig(
	w http.ResponseWriter,
	r *http.Request,
	siteID string,
	revision int,
) {
	response, err := a.siteNginxConfig(r.Context(), siteID, revision)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, response)
}

func (a *API) siteNginxConfig(
	ctx context.Context,
	siteID string,
	revisionNumber int,
) (siteNginxConfigResponse, error) {
	site, err := a.store.GetSite(ctx, siteID)
	if err != nil {
		return siteNginxConfigResponse{}, err
	}
	if revisionNumber == 0 {
		revisionNumber = site.ActiveRevision
	}
	revision, err := a.store.GetSiteRevision(ctx, siteID, revisionNumber)
	if err != nil {
		return siteNginxConfigResponse{}, err
	}
	doc, err := parseStoredSiteConfig(siteID, revision)
	if err != nil {
		return siteNginxConfigResponse{}, newApplyError(
			http.StatusConflict,
			"invalid_site_config",
			"已保存的站点配置版本无效",
			err,
		)
	}
	listeners, err := a.store.ListListeners(ctx)
	if err != nil {
		return siteNginxConfigResponse{}, err
	}
	blockPage, _, err := a.loadBlockPageConfigState(ctx)
	if err != nil {
		return siteNginxConfigResponse{}, err
	}
	preview, err := publish.PreviewSiteConfig(
		siteID,
		revisionNumber,
		doc,
		listeners,
		a.apply.installRoot,
		a.apply.artifactsRoot,
		blockPage,
	)
	if err != nil {
		return siteNginxConfigResponse{}, newApplyError(
			http.StatusConflict,
			"invalid_site_config",
			"无法生成站点 NGINX 配置："+err.Error(),
			err,
		)
	}
	return siteNginxConfigResponse{
		SiteID:   preview.SiteID,
		Revision: preview.Revision,
		Filename: preview.Filename,
		SHA256:   preview.SHA256,
		Content:  preview.Content,
	}, nil
}
