package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/id"
)

type importCertificateRequest struct {
	Name           string `json:"name"`
	CertificatePEM string `json:"certificate_pem,omitempty"`
	PrivateKeyPEM  string `json:"private_key_pem,omitempty"`
	Cert           string `json:"cert,omitempty"`
	PrivKey        string `json:"privkey,omitempty"`
}

func (input importCertificateRequest) resolvePEM() (string, string, bool, error) {
	consoleFields := input.CertificatePEM != "" || input.PrivateKeyPEM != ""
	modern := input.Cert != "" || input.PrivKey != ""
	if consoleFields && modern {
		return "", "", false, errors.New(
			"不能同时提供 cert/privkey 与 certificate_pem/private_key_pem",
		)
	}
	if modern {
		return input.Cert, input.PrivKey, true, nil
	}
	return input.CertificatePEM, input.PrivateKeyPEM, false, nil
}

func (a *API) importCertificate(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "certificate.import", "certificate", "")

	if !a.requireCertificateRuntime(w, r) {
		return
	}

	var input importCertificateRequest
	if !a.decodeResourceJSON(w, r, &input) {
		setAuditErrorCode(r, auditErrInvalidRequest)
		return
	}
	now := a.now().UTC()
	validated, ok := a.validateImportRequest(w, r, input, now)
	if !ok {
		return
	}

	certID, err := id.NewCertificateID()
	if err != nil {
		a.logger.Error("generate certificate id", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法生成证书 ID")
		return
	}
	setAuditResourceID(r, certID)

	if _, err := a.store.GetCertificateByName(r.Context(), input.Name); err == nil {
		setAuditErrorCode(r, auditErrConflict)
		a.writeProblem(w, r, http.StatusConflict, "证书名称已存在")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		a.logger.Error("check certificate name", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法检查证书名称")
		return
	}

	record, ok := a.persistImportedCertificate(
		w,
		r,
		input.Name,
		certID,
		validated,
	)
	if !ok {
		return
	}

	response, err := certificateResponseFrom(record, now)
	if err != nil {
		a.logger.Error("encode certificate metadata", "error", err, "certificate_id", record.ID)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码证书元数据")
		return
	}

	w.Header().Set("Location", "/api/v1/certificates/"+record.ID)
	setAuditHashes(r, "", record.CertSHA256)
	setCertificateAuditMetadata(r, record, now)
	a.writeCertificateJSON(w, r, http.StatusCreated, response, record)
}

// validateImportRequest validates the decoded import request, writing a
// problem response and reporting false on failure.
func (a *API) validateImportRequest(
	w http.ResponseWriter,
	r *http.Request,
	input importCertificateRequest,
	now time.Time,
) (certificate.Validated, bool) {
	certPEM, keyPEM, externalSchema, err := input.resolvePEM()
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "证书请求无效："+err.Error())
		return certificate.Validated{}, false
	}
	if externalSchema && !apiKeyAuthenticated(r) {
		setAuditErrorCode(r, auditErrUnauthorized)
		a.writeProblem(w, r, http.StatusUnauthorized, "外部证书导入需要提供 API Key")
		return certificate.Validated{}, false
	}
	if !resourceNamePattern.MatchString(input.Name) {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(
			w,
			r,
			http.StatusBadRequest,
			"name 必须为 1-64 个字符，仅支持字母、数字、'-'、'_' 或 '.'",
		)
		return certificate.Validated{}, false
	}
	validated, err := certificate.ValidatePEM([]byte(certPEM), []byte(keyPEM), now)
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "证书内容无效："+err.Error())
		return certificate.Validated{}, false
	}
	return validated, true
}

// persistImportedCertificate encrypts, materializes, and records an imported
// certificate, rolling back materialized files on a database failure.
func (a *API) persistImportedCertificate(
	w http.ResponseWriter,
	r *http.Request,
	name, certID string,
	validated certificate.Validated,
) (store.Certificate, bool) {
	ciphertext, nonce, err := a.certificates.key.Encrypt(validated.PrivateKeyPEM)
	if err != nil {
		a.logger.Error("encrypt certificate private key", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法加密证书私钥")
		return store.Certificate{}, false
	}

	materialized, err := certificate.Materialize(
		a.certificates.materializeDir,
		certID,
		validated.CertificatePEM,
		validated.PrivateKeyPEM,
	)
	if err != nil {
		a.logger.Error("materialize certificate", "error", err, "certificate_id", certID)
		setAuditErrorCode(r, auditErrMaterializationFailed)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法物化证书文件")
		return store.Certificate{}, false
	}
	cleanupMaterialized := func() {
		if err := certificate.RemoveMaterializedDir(
			a.certificates.materializeDir,
			certID,
			materialized.Dir,
		); err != nil {
			a.logger.Error(
				"clean up certificate materialization",
				"error",
				err,
				"certificate_id",
				certID,
			)
		}
	}

	timestamp := a.utcNowNano()
	next := store.Certificate{
		ID:        certID,
		Name:      name,
		CreatedAt: timestamp,
		UpdatedAt: timestamp,
	}
	applyValidatedCertificate(
		&next,
		validated,
		ciphertext,
		nonce,
		a.certificates.key,
		materialized,
	)
	record, err := a.store.CreateCertificate(r.Context(), next)
	if err != nil {
		cleanupMaterialized()
		a.writeStoreError(w, r, err, "证书不存在")
		return store.Certificate{}, false
	}
	return record, true
}
