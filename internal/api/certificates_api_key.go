package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/store"
)

type certificateAPIKeyResponse struct {
	Configured bool   `json:"configured"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

type setCertificateAPIKeyRequest struct {
	APIKey string `json:"api_key"`
}

func (a *API) handleCertificateAPIKey(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getCertificateAPIKey(w, r)
	case http.MethodPut:
		a.putCertificateAPIKey(w, r)
	case http.MethodDelete:
		a.deleteCertificateAPIKey(w, r)
	}
}

func (a *API) getCertificateAPIKey(w http.ResponseWriter, r *http.Request) {
	record, err := a.store.GetCertificateAPIKey(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		a.writeJSON(w, http.StatusOK, certificateAPIKeyResponse{Configured: false})
		return
	}
	if err != nil {
		a.logger.Error("read certificate API key", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法读取证书 API Key 状态")
		return
	}
	a.writeJSON(w, http.StatusOK, certificateAPIKeyResponse{
		Configured: true,
		UpdatedAt:  record.UpdatedAt,
	})
}

func (a *API) putCertificateAPIKey(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "certificate_api_key.update", "certificate_api_key", "default")
	var input setCertificateAPIKeyRequest
	if !a.decodeResourceJSON(w, r, &input) {
		setAuditErrorCode(r, auditErrInvalidRequest)
		return
	}
	if input.APIKey == "" || len(input.APIKey) > maxCertificateAPIKeyLen ||
		strings.ContainsAny(input.APIKey, "\r\n") {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(
			w,
			r,
			http.StatusBadRequest,
			"api_key 必须为 1-256 个字符且不能包含换行",
		)
		return
	}

	record, err := a.store.SetCertificateAPIKey(
		r.Context(),
		auth.HashAPIToken(input.APIKey),
		a.utcNowNano(),
	)
	if err != nil {
		a.logger.Error("store certificate API key", "error", err)
		setAuditErrorCode(r, auditErrStorageFailed)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法保存证书 API Key")
		return
	}
	setAuditDetailField(r, "configured", true)
	a.writeJSON(w, http.StatusOK, certificateAPIKeyResponse{
		Configured: true,
		UpdatedAt:  record.UpdatedAt,
	})
}

func (a *API) deleteCertificateAPIKey(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "certificate_api_key.delete", "certificate_api_key", "default")
	if err := a.store.DeleteCertificateAPIKey(r.Context()); err != nil {
		a.logger.Error("delete certificate API key", "error", err)
		setAuditErrorCode(r, auditErrStorageFailed)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法删除证书 API Key")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
