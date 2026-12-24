package api

import (
	"context"
	"net/http"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

// replaceCertificateOptions controls the replace preconditions that differ
// between the rotate and patch handlers.
type replaceCertificateOptions struct {
	RequireNewerNotAfter bool
	ExpectedName         string
}

// validateAndReplaceCertificate validates a PEM pair and hands the result to
// replaceCertificate. It is shared by the rotate and patch handlers, which
// differ only in the request field names and replace options.
func (a *API) validateAndReplaceCertificate(
	w http.ResponseWriter,
	r *http.Request,
	certID string,
	certPEM string,
	keyPEM string,
	opts replaceCertificateOptions,
) {
	now := a.now().UTC()
	validated, err := certificate.ValidatePEM([]byte(certPEM), []byte(keyPEM), now)
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "证书内容无效："+err.Error())
		return
	}
	a.replaceCertificate(w, r, certID, validated, now, opts)
}

func (a *API) replaceCertificate(
	w http.ResponseWriter,
	r *http.Request,
	certID string,
	validated certificate.Validated,
	now time.Time,
	opts replaceCertificateOptions,
) {
	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()

	current, err := a.store.GetCertificate(r.Context(), certID)
	if err != nil {
		a.writeStoreError(w, r, err, "证书不存在")
		return
	}
	setAuditHashes(r, current.CertSHA256, "")
	setCertificateAuditMetadata(r, current, now)
	if !a.checkCertificateIfMatch(w, r, current) {
		return
	}
	if opts.ExpectedName != "" && opts.ExpectedName != current.Name {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "name 必须与现有证书名称一致")
		return
	}
	// A retrying webhook (for example Certimate) may push the currently
	// active certificate again. Treat an identical certificate chain as an
	// idempotent success without rewriting storage, materialized files, or
	// triggering a site reload.
	if opts.RequireNewerNotAfter && validated.CertSHA256 == current.CertSHA256 {
		setAuditHashes(r, current.CertSHA256, current.CertSHA256)
		setAuditDetailField(r, "unchanged", true)
		response, err := certificateResponseFrom(current, now)
		if err != nil {
			a.logger.Error(
				"encode certificate metadata",
				"error", err,
				"certificate_id", current.ID,
			)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法编码证书元数据")
			return
		}
		a.writeCertificateJSON(w, r, http.StatusOK, response, current)
		return
	}
	if opts.RequireNewerNotAfter {
		oldNotAfter, err := time.Parse(time.RFC3339, current.NotAfter)
		if err != nil {
			a.logger.Error(
				"parse stored certificate not_after",
				"error",
				err,
				"certificate_id",
				current.ID,
			)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法读取现有证书有效期")
			return
		}
		if !validated.NotAfter.After(oldNotAfter) {
			setAuditErrorCode(r, auditErrValidationFailed)
			a.writeProblem(
				w,
				r,
				http.StatusBadRequest,
				"新证书的 not_after 必须晚于现有证书",
			)
			return
		}
	}

	if !a.validateCertificateMaterializationPaths(w, r, current) {
		return
	}

	ciphertext, nonce, err := a.certificates.key.Encrypt(validated.PrivateKeyPEM)
	if err != nil {
		a.logger.Error(
			"encrypt certificate private key",
			"error",
			err,
			"certificate_id",
			current.ID,
		)
		setAuditErrorCode(r, auditErrEncryptionFailed)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法加密证书私钥")
		return
	}

	rotation, err := certificate.RotateMaterialized(
		a.certificates.materializeDir,
		current.ID,
		validated.CertificatePEM,
		validated.PrivateKeyPEM,
	)
	if err != nil {
		a.writeCertificateMaterializationError(w, r, "update", current.ID, err)
		return
	}
	defer a.rollbackMaterialization(current.ID, rotation, "rollback certificate materialization")

	next := current
	applyValidatedCertificate(
		&next,
		validated,
		ciphertext,
		nonce,
		a.certificates.key,
		rotation.Materialized,
	)
	next.UpdatedAt = a.utcNowNano()

	updated, err := a.store.UpdateCertificate(r.Context(), next, current.UpdatedAt)
	if err != nil {
		a.rollbackMaterialization(current.ID, rotation, "rollback certificate materialization")
		a.writeStoreError(w, r, err, "证书不存在")
		return
	}
	if applyErr := a.applyCertificateTransition(r.Context(), certID); applyErr != nil {
		a.revertCertificateReplacement(r.Context(), certID, current, updated, rotation)
		a.writeStoreOrApplyError(w, r, applyErr)
		return
	}
	if err := rotation.Commit(); err != nil {
		a.logger.Error(
			"clean up previous certificate materialization",
			"error",
			err,
			"certificate_id",
			current.ID,
		)
	}

	response, err := certificateResponseFrom(updated, now)
	if err != nil {
		a.logger.Error("encode certificate metadata", "error", err, "certificate_id", updated.ID)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码证书元数据")
		return
	}
	setAuditHashes(r, current.CertSHA256, updated.CertSHA256)
	setCertificateAuditMetadata(r, updated, now)
	a.writeCertificateJSON(w, r, http.StatusOK, response, updated)
}

func (a *API) rollbackMaterialization(
	certID string,
	rotation *certificate.MaterializationRotation,
	message string,
) {
	if err := rotation.Rollback(); err != nil {
		a.logger.Error(message, "error", err, "certificate_id", certID)
	}
}

func (a *API) revertCertificateReplacement(
	ctx context.Context,
	certID string,
	previous store.Certificate,
	updated store.Certificate,
	rotation *certificate.MaterializationRotation,
) {
	if _, err := a.store.UpdateCertificate(ctx, previous, updated.UpdatedAt); err != nil {
		a.logger.Error(
			"revert certificate record after failed apply",
			"error",
			err,
			"certificate_id",
			certID,
		)
		_ = rotation.Commit()
		return
	}
	a.rollbackMaterialization(certID, rotation, "rollback certificate materialization after failed apply")
}
