package api

import "net/http"

type rotateCertificateRequest struct {
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM  string `json:"private_key_pem"`
}

func (a *API) handleCertificateRotate(w http.ResponseWriter, r *http.Request) {
	certID := r.PathValue("id")
	setAuditAction(r, "certificate.rotate", "certificate", certID)
	if !a.requireCertificateRuntime(w, r) {
		return
	}

	var input rotateCertificateRequest
	if !a.decodeResourceJSON(w, r, &input) {
		setAuditErrorCode(r, auditErrInvalidRequest)
		return
	}
	a.validateAndReplaceCertificate(
		w, r, certID, input.CertificatePEM, input.PrivateKeyPEM,
		replaceCertificateOptions{},
	)
}
