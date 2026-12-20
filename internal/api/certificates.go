package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

// CertificateOptions configures encrypted certificate import and
// materialization. A nil MasterKey disables import with a fail-closed 503
// response while leaving all other control endpoints unchanged.
type CertificateOptions struct {
	MasterKey      *certificate.MasterKey
	MaterializeDir string
}

type certificateStatusResponse struct {
	Configured                bool   `json:"configured"`
	Available                 bool   `json:"available"`
	MaterializationConfigured bool   `json:"materialization_configured"`
	Status                    string `json:"status"`
	Detail                    string `json:"detail"`
}

func (a *API) certificateStatus() certificateStatusResponse {
	switch {
	case a.certificates.key == nil:
		return certificateStatusResponse{
			Configured:                false,
			Available:                 false,
			MaterializationConfigured: a.certificates.materializeDir != "",
			Status:                    statusUnconfigured,
			Detail:                    "certificate encryption master key is not configured; certificate import is unavailable",
		}
	case a.certificates.materializeDir == "":
		return certificateStatusResponse{
			Configured:                true,
			Available:                 false,
			MaterializationConfigured: false,
			Status:                    statusUnavailable,
			Detail:                    "certificate materialization directory is not configured; certificate import is unavailable",
		}
	default:
		return certificateStatusResponse{
			Configured:                true,
			Available:                 true,
			MaterializationConfigured: true,
			Status:                    statusOK,
			Detail:                    "certificate encryption and materialization are configured",
		}
	}
}

type certificateResponse struct {
	ID                string           `json:"id"`
	Name              string           `json:"name"`
	CommonName        string           `json:"common_name"`
	SANs              certificate.SANs `json:"sans"`
	Issuer            string           `json:"issuer"`
	Serial            string           `json:"serial"`
	NotBefore         string           `json:"not_before"`
	NotAfter          string           `json:"not_after"`
	FingerprintSHA256 string           `json:"fingerprint_sha256"`
	CertSHA256        string           `json:"cert_sha256"`
	ChainLength       int              `json:"chain_length"`
	Expired           bool             `json:"expired"`
	NotYetValid       bool             `json:"not_yet_valid"`
	Status            string           `json:"status"`
	KeyFingerprint    string           `json:"key_fingerprint"`
	KeyVersion        string           `json:"key_version"`
	CertificatePath   string           `json:"certificate_path"`
	KeyPath           string           `json:"key_path"`
	CreatedAt         string           `json:"created_at"`
	UpdatedAt         string           `json:"updated_at"`
}

func (a *API) handleCertificates(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.listCertificates(w, r)
	case http.MethodPost:
		a.importCertificate(w, r)
	}
}

func (a *API) handleCertificate(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getCertificate(w, r)
	case http.MethodPatch:
		a.patchCertificate(w, r)
	case http.MethodDelete:
		a.deleteCertificate(w, r)
	}
}

func (a *API) listCertificates(w http.ResponseWriter, r *http.Request) {
	records, err := a.store.ListCertificates(r.Context())
	if err != nil {
		a.logger.Error("list certificates", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法获取证书列表")
		return
	}
	now := a.now().UTC()
	responses := make([]certificateResponse, 0, len(records))
	for _, record := range records {
		response, err := certificateResponseFrom(record, now)
		if err != nil {
			a.logger.Error("encode certificate metadata", "error", err, "certificate_id", record.ID)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法编码证书元数据")
			return
		}
		responses = append(responses, response)
	}
	a.writeJSON(w, http.StatusOK, responses)
}

// requireCertificateRuntime enforces the fail-closed prerequisite shared by
// certificate write operations (import, rotation, rematerialization).
func (a *API) requireCertificateRuntime(w http.ResponseWriter, r *http.Request) bool {
	if a.certificates.key == nil {
		setAuditErrorCode(r, auditErrCertificateKeyUnavailable)
		a.writeProblem(
			w,
			r,
			http.StatusServiceUnavailable,
			"未配置证书加密主密钥",
		)
		return false
	}
	if a.certificates.materializeDir == "" {
		setAuditErrorCode(r, auditErrCertificateMaterializationUnavail)
		a.writeProblem(
			w,
			r,
			http.StatusServiceUnavailable,
			"未配置证书物化目录",
		)
		return false
	}
	return true
}

func (a *API) writeCertificateMaterializationError(
	w http.ResponseWriter,
	r *http.Request,
	operation string,
	certID string,
	err error,
) {
	a.logger.Error(
		"certificate "+operation+" materialization",
		"error",
		err,
		"certificate_id",
		certID,
	)
	switch {
	case errors.Is(err, certificate.ErrUnsafePath):
		setAuditErrorCode(r, auditErrMaterializationUnsafe)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"证书物化文件不安全或内容不一致",
		)
	case errors.Is(err, certificate.ErrMaterializeConflict):
		setAuditErrorCode(r, auditErrMaterializationConflict)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"证书物化文件与已保存证书冲突",
		)
	default:
		setAuditErrorCode(r, auditErrMaterializationFailed)
		a.writeProblem(
			w,
			r,
			http.StatusInternalServerError,
			"无法物化证书文件",
		)
	}
}

func (a *API) validateCertificateMaterializationPaths(
	w http.ResponseWriter,
	r *http.Request,
	record store.Certificate,
) bool {
	if err := certificate.ValidateMaterializedPaths(
		a.certificates.materializeDir,
		record.ID,
		record.MaterializedDir,
		record.CertificatePath,
		record.KeyPath,
	); err != nil {
		a.logger.Error(
			"validate certificate materialization paths",
			"error",
			err,
			"certificate_id",
			record.ID,
		)
		setAuditErrorCode(r, auditErrMaterializationUnsafe)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"证书物化路径与配置的物化目录不匹配",
		)
		return false
	}
	return true
}

// applyCertificateTransition re-applies the active configuration when the
// certificate is referenced by any active site.
func (a *API) applyCertificateTransition(
	ctx context.Context,
	certID string,
) error {
	state, err := a.loadActiveState(ctx)
	if err != nil {
		return err
	}
	if !certificateInUseByActiveSites(state, certID) {
		return nil
	}
	err = a.applyStateAndCommit(
		ctx,
		applyTrigger{kind: store.TriggerKindCertificate},
		state,
		func(ctx context.Context, record store.ApplyRecord) error {
			_, err := a.store.InsertApplyRecord(ctx, record)
			return err
		},
	)
	return err
}

func setCertificateAuditMetadata(
	r *http.Request,
	record store.Certificate,
	now time.Time,
) {
	setAuditDetailField(r, "name", record.Name)
	setAuditDetailField(r, "common_name", record.CommonName)
	setAuditDetailField(r, "chain_length", record.ChainLength)
	setAuditDetailField(r, "fingerprint_sha256", record.FingerprintSHA256)
	setAuditDetailField(r, "cert_sha256", record.CertSHA256)
	if response, err := certificateResponseFrom(record, now); err == nil {
		setAuditDetailField(r, "status", response.Status)
		setAuditDetailField(r, "expired", response.Expired)
		setAuditDetailField(r, "not_yet_valid", response.NotYetValid)
	}
}

func (a *API) getCertificate(w http.ResponseWriter, r *http.Request) {
	record, err := a.store.GetCertificate(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeStoreError(w, r, err, "证书不存在")
		return
	}
	response, err := certificateResponseFrom(record, a.now().UTC())
	if err != nil {
		a.logger.Error("encode certificate metadata", "error", err, "certificate_id", record.ID)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码证书元数据")
		return
	}
	a.writeCertificateJSON(w, r, http.StatusOK, response, record)
}

func (a *API) writeCertificateJSON(
	w http.ResponseWriter,
	r *http.Request,
	status int,
	response certificateResponse,
	record store.Certificate,
) {
	a.writeJSONWithResourceETag(w, r, status, record, response, "无法编码证书")
}

func (a *API) checkCertificateIfMatch(
	w http.ResponseWriter,
	r *http.Request,
	record store.Certificate,
) bool {
	return a.checkIfMatchResource(w, r, record, "无法编码证书")
}

func certificateResponseFrom(
	record store.Certificate,
	now time.Time,
) (certificateResponse, error) {
	var sans certificate.SANs
	if err := json.Unmarshal([]byte(record.SANsJSON), &sans); err != nil {
		return certificateResponse{}, err
	}
	if sans.DNSNames == nil {
		sans.DNSNames = []string{}
	}
	if sans.IPAddresses == nil {
		sans.IPAddresses = []string{}
	}
	if sans.EmailAddresses == nil {
		sans.EmailAddresses = []string{}
	}
	if sans.URIs == nil {
		sans.URIs = []string{}
	}
	notBefore, err := time.Parse(time.RFC3339, record.NotBefore)
	if err != nil {
		return certificateResponse{}, err
	}
	notAfter, err := time.Parse(time.RFC3339, record.NotAfter)
	if err != nil {
		return certificateResponse{}, err
	}
	status, expired, notYetValid := certificate.ValidityStatus(notBefore, notAfter, now)
	return certificateResponse{
		ID:                record.ID,
		Name:              record.Name,
		CommonName:        record.CommonName,
		SANs:              sans,
		Issuer:            record.Issuer,
		Serial:            record.Serial,
		NotBefore:         record.NotBefore,
		NotAfter:          record.NotAfter,
		FingerprintSHA256: record.FingerprintSHA256,
		CertSHA256:        record.CertSHA256,
		ChainLength:       record.ChainLength,
		Expired:           expired,
		NotYetValid:       notYetValid,
		Status:            status,
		KeyFingerprint:    record.EncryptionKeyFingerprint,
		KeyVersion:        record.EncryptionKeyVersion,
		CertificatePath:   record.CertificatePath,
		KeyPath:           record.KeyPath,
		CreatedAt:         record.CreatedAt,
		UpdatedAt:         record.UpdatedAt,
	}, nil
}
