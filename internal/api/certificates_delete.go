package api

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

func (a *API) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	certID := r.PathValue("id")
	setAuditAction(r, "certificate.delete", "certificate", certID)

	current, err := a.store.GetCertificate(r.Context(), certID)
	if err != nil {
		a.writeStoreError(w, r, err, "证书不存在")
		return
	}
	setAuditHashes(r, current.CertSHA256, "")
	setAuditDetailField(r, "name", current.Name)
	setAuditDetailField(r, "common_name", current.CommonName)
	setAuditDetailField(r, "cert_sha256", current.CertSHA256)

	if !a.checkCertificateIfMatch(w, r, current) {
		return
	}

	removalRoot, err := a.certificateRemovalRoot(current)
	if err != nil {
		a.logger.Error(
			"validate certificate materialization removal",
			"error",
			err,
			"certificate_id",
			current.ID,
		)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"无法安全删除证书物化文件",
		)
		return
	}
	if err := certificate.CheckMaterializedRemoval(
		removalRoot,
		current.ID,
		current.MaterializedDir,
	); err != nil {
		a.logger.Error(
			"check certificate materialization removal",
			"error",
			err,
			"certificate_id",
			current.ID,
		)
		setAuditErrorCode(r, auditErrMaterializationUnsafe)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"无法安全删除证书物化文件",
		)
		return
	}

	// Serialize with site/listener writes so an active site cannot start
	// referencing this certificate while we are deleting it.
	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	state, ok := a.loadActiveStateOrWriteError(w, r)
	if !ok {
		return
	}
	if users := activeSiteNamesUsingCertificate(state, certID); len(users) > 0 {
		setAuditErrorCode(r, auditErrConflict)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"证书仍被生效站点引用，无法删除："+strings.Join(users, "、"),
		)
		return
	}

	if err := a.store.DeleteCertificate(
		r.Context(),
		current.ID,
		current.UpdatedAt,
	); err != nil {
		a.writeStoreError(w, r, err, "证书不存在")
		return
	}

	if err := certificate.RemoveMaterializedDir(
		removalRoot,
		current.ID,
		current.MaterializedDir,
	); err != nil {
		a.logger.Error(
			"remove certificate materialization",
			"error",
			err,
			"certificate_id",
			current.ID,
		)
		a.writeProblem(
			w,
			r,
			http.StatusInternalServerError,
			"证书已删除，但无法清理其物化文件",
		)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// certificateRemovalRoot returns the materialization root for a stored
// certificate. The stored directory must be the certificate's own
// <root>/<cert_id> directory with canonical file paths, so a corrupted row
// cannot direct deletion outside the materialized certificate directory.
// Deletion remains possible if the configured materialize_dir changed after
// import or if the master key is no longer configured.
func (a *API) certificateRemovalRoot(record store.Certificate) (string, error) {
	dir := filepath.Clean(record.MaterializedDir)
	if dir != record.MaterializedDir || !filepath.IsAbs(dir) ||
		dir == string(filepath.Separator) || filepath.Base(dir) != record.ID {
		return "", fmt.Errorf("invalid materialized directory for certificate %q", record.ID)
	}
	root := filepath.Dir(dir)
	if root == string(filepath.Separator) || filepath.Clean(root) != root {
		return "", fmt.Errorf("invalid materialization root for certificate %q", record.ID)
	}
	if record.CertificatePath != filepath.Join(dir, certificate.FullchainFilename) ||
		record.KeyPath != filepath.Join(dir, certificate.PrivateKeyFilename) {
		return "", fmt.Errorf("invalid materialized file paths for certificate %q", record.ID)
	}
	if a.certificates.materializeDir != "" &&
		filepath.Clean(a.certificates.materializeDir) == root {
		return a.certificates.materializeDir, nil
	}
	return root, nil
}
