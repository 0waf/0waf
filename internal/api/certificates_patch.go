package api

import "net/http"

type patchCertificateRequest struct {
	Name    string `json:"name,omitempty"`
	Cert    string `json:"cert"`
	PrivKey string `json:"privkey"`
}

func (a *API) patchCertificate(w http.ResponseWriter, r *http.Request) {
	certID := r.PathValue("id")
	setAuditAction(r, "certificate.update", "certificate", certID)
	if !a.requireCertificateRuntime(w, r) {
		return
	}

	var input patchCertificateRequest
	if !a.decodeResourceJSON(w, r, &input) {
		setAuditErrorCode(r, auditErrInvalidRequest)
		return
	}
	a.validateAndReplaceCertificate(
		w, r, certID, input.Cert, input.PrivKey,
		replaceCertificateOptions{
			RequireNewerNotAfter: true,
			ExpectedName:         input.Name,
		},
	)
}
