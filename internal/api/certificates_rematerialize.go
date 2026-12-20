package api

import (
	"net/http"

	"github.com/0waf/0waf/internal/certificate"
)

func (a *API) handleCertificateRematerialize(w http.ResponseWriter, r *http.Request) {
	certID := r.PathValue("id")
	setAuditAction(r, "certificate.rematerialize", "certificate", certID)
	if !a.requireCertificateRuntime(w, r) {
		return
	}

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	current, err := a.store.GetCertificate(r.Context(), certID)
	if err != nil {
		a.writeStoreError(w, r, err, "证书不存在")
		return
	}
	now := a.now().UTC()
	setAuditHashes(r, current.CertSHA256, current.CertSHA256)
	setCertificateAuditMetadata(r, current, now)
	if !a.checkCertificateIfMatch(w, r, current) {
		return
	}

	if !a.validateCertificateMaterializationPaths(w, r, current) {
		return
	}

	if current.EncryptionKeyVersion != a.certificates.key.Version() ||
		current.EncryptionKeyFingerprint != a.certificates.key.Fingerprint() {
		setAuditErrorCode(r, auditErrKeyMismatch)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"已保存证书私钥使用了不同的主密钥加密",
		)
		return
	}

	keyPEM, err := a.certificates.key.Decrypt(
		current.PrivateKeyCiphertext,
		current.EncryptionNonce,
	)
	if err != nil {
		a.logger.Error(
			"decrypt stored certificate private key",
			"error",
			err,
			"certificate_id",
			current.ID,
		)
		setAuditErrorCode(r, auditErrDecryptionFailed)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"无法解密已保存证书私钥",
		)
		return
	}

	validated, err := certificate.ValidatePEM(
		[]byte(current.CertificatePEM),
		keyPEM,
		now,
	)
	if err != nil {
		a.logger.Error(
			"validate stored certificate materialization",
			"error",
			err,
			"certificate_id",
			current.ID,
		)
		setAuditErrorCode(r, auditErrStoredCertificateInvalid)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"已保存证书私钥与证书链不匹配",
		)
		return
	}
	if validated.CertSHA256 != current.CertSHA256 ||
		validated.FingerprintSHA256 != current.FingerprintSHA256 ||
		validated.ChainLength != current.ChainLength {
		setAuditErrorCode(r, auditErrStoredCertificateMismatch)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"已保存证书元数据与证书链不匹配",
		)
		return
	}

	response, err := certificateResponseFrom(current, now)
	if err != nil {
		a.logger.Error("encode certificate metadata", "error", err, "certificate_id", current.ID)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码证书元数据")
		return
	}

	if _, err := certificate.EnsureMaterialized(
		a.certificates.materializeDir,
		current.ID,
		validated.CertificatePEM,
		validated.PrivateKeyPEM,
	); err != nil {
		a.writeCertificateMaterializationError(w, r, "rematerialize", current.ID, err)
		return
	}
	if err := a.applyCertificateTransition(r.Context(), certID); err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}

	a.writeCertificateJSON(w, r, http.StatusOK, response, current)
}
