package certificate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// MaterializationRotation is a staged replacement of one certificate's
// materialized directory. The new directory is installed atomically via
// directory renames while the previous directory is kept as a backup.
// Callers must call Commit after the database update succeeds, or Rollback
// when it fails, so disk and database state do not diverge.
type MaterializationRotation struct {
	Materialized
	root           string
	certID         string
	backupDir      string
	hadDir         bool
	createdParents []string
	ops            materializeOps
	active         bool
}

// Commit discards the previous materialized directory backup. It is safe to
// call once rotation is committed to the database.
func (r *MaterializationRotation) Commit() error {
	if r == nil || !r.active {
		return nil
	}
	r.active = false
	if r.backupDir == "" {
		return nil
	}
	if err := removeMaterializedBackup(r.backupDir); err != nil {
		return err
	}
	r.backupDir = ""
	return nil
}

// Rollback removes the newly installed materialization and restores the
// previous directory (or removes the newly created directory when none
// existed). It leaves both untouched and returns an error if a directory
// cannot be restored safely.
func (r *MaterializationRotation) Rollback() error {
	if r == nil || !r.active {
		return nil
	}
	r.active = false
	if _, err := os.Lstat(r.Dir); err == nil {
		if err := RemoveMaterializedDir(r.root, r.certID, r.Dir); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect rotated certificate directory %q: %w", r.Dir, err)
	}
	if r.hadDir && r.backupDir != "" {
		if err := r.ops.rename(r.backupDir, r.Dir); err != nil {
			return fmt.Errorf("restore previous certificate directory: %w", err)
		}
		r.backupDir = ""
	}
	removeEmptyDirs(r.createdParents)
	return nil
}

// RotateMaterialized safely replaces the certificate directory and files with
// a new certificate chain and private key. It stages and verifies the new
// files in a temporary directory, rejects symlinks, non-regular files, and
// unexpected entries in the existing directory, and swaps directories so one
// file is never partially overwritten when the other fails. The returned
// rotation must be committed or rolled back by the caller.
func RotateMaterialized(
	root string,
	certID string,
	certificatePEM []byte,
	privateKeyPEM []byte,
) (*MaterializationRotation, error) {
	return rotateMaterialized(root, certID, certificatePEM, privateKeyPEM, defaultMaterializeOps)
}

// verifyMaterializedFiles checks a complete materialized certificate directory
// (mode, both files' bytes/hash/mode, and directory completeness) at the given
// paths. Used for both the staged and the installed directory.
func verifyMaterializedFiles(
	dir, certPath, keyPath string,
	certificatePEM, privateKeyPEM []byte,
	certHash, keyHash string,
) error {
	if err := verifyDirectory(dir, MaterializeDirMode); err != nil {
		return err
	}
	if err := verifyMaterializedFile(
		certPath, certificatePEM, certHash, CertificateFileMode,
	); err != nil {
		return err
	}
	if err := verifyMaterializedFile(
		keyPath, privateKeyPEM, keyHash, PrivateKeyFileMode,
	); err != nil {
		return err
	}
	return verifyMaterializedDirComplete(dir)
}

func rotateMaterialized(
	root string,
	certID string,
	certificatePEM []byte,
	privateKeyPEM []byte,
	ops materializeOps,
) (*MaterializationRotation, error) {
	prepared, err := prepareMaterialization(root, certID, certificatePEM, privateKeyPEM, ops)
	if err != nil {
		return nil, err
	}
	cleanRoot, result, ops := prepared.cleanRoot, prepared.result, prepared.ops
	createdParents, cleanupParents := prepared.createdParents, prepared.cleanupParents

	hadDir := false
	info, err := os.Lstat(result.Dir)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			cleanupParents()
			return nil, materializationUnsafeError(
				"certificate directory %q must be a real directory",
				result.Dir,
			)
		}
		if err := checkCertDirRotatable(result.Dir); err != nil {
			cleanupParents()
			return nil, err
		}
		hadDir = true
	case errors.Is(err, fs.ErrNotExist):
		// Created by the swap below.
	default:
		cleanupParents()
		return nil, fmt.Errorf("inspect certificate directory %q: %w", result.Dir, err)
	}

	stageDir, err := os.MkdirTemp(cleanRoot, "."+certID+".stage-*")
	if err != nil {
		cleanupParents()
		return nil, fmt.Errorf("create staged certificate directory: %w", err)
	}
	removeStage := func() {
		_ = os.Remove(filepath.Join(stageDir, FullchainFilename))
		_ = os.Remove(filepath.Join(stageDir, PrivateKeyFilename))
		_ = os.Remove(stageDir)
	}
	failStage := func(err error) (*MaterializationRotation, error) {
		removeStage()
		cleanupParents()
		return nil, err
	}
	if err := os.Chmod(stageDir, MaterializeDirMode); err != nil {
		return failStage(fmt.Errorf("set staged certificate directory mode: %w", err))
	}
	stageCertPath := filepath.Join(stageDir, FullchainFilename)
	stageKeyPath := filepath.Join(stageDir, PrivateKeyFilename)
	if err := installMaterializedFile(
		stageDir, stageCertPath, certificatePEM, CertificateFileMode, ops,
	); err != nil {
		return failStage(err)
	}
	if err := installMaterializedFile(
		stageDir, stageKeyPath, privateKeyPEM, PrivateKeyFileMode, ops,
	); err != nil {
		return failStage(err)
	}
	if err := verifyMaterializedFiles(
		stageDir, stageCertPath, stageKeyPath,
		certificatePEM, privateKeyPEM,
		result.CertificateSHA256, result.KeySHA256,
	); err != nil {
		return failStage(err)
	}

	backupDir := ""
	if hadDir {
		backupDir, err = reserveTempDirPath(cleanRoot, "."+certID+".backup-*")
		if err != nil {
			return failStage(fmt.Errorf("reserve certificate backup directory: %w", err))
		}
		if err := ops.rename(result.Dir, backupDir); err != nil {
			_ = os.Remove(backupDir)
			return failStage(fmt.Errorf("stage previous certificate directory: %w", err))
		}
	}
	if err := ops.rename(stageDir, result.Dir); err != nil {
		if hadDir && backupDir != "" {
			if restoreErr := ops.rename(backupDir, result.Dir); restoreErr != nil {
				removeStage()
				cleanupParents()
				return nil, fmt.Errorf(
					"install staged certificate directory: %w (restore previous directory failed: %v)",
					err,
					restoreErr,
				)
			}
		}
		removeStage()
		cleanupParents()
		return nil, fmt.Errorf("install staged certificate directory: %w", err)
	}

	verifyInstalled := func() error {
		return verifyMaterializedFiles(
			result.Dir, result.CertificatePath, result.KeyPath,
			certificatePEM, privateKeyPEM,
			result.CertificateSHA256, result.KeySHA256,
		)
	}
	if err := verifyInstalled(); err != nil {
		removeErr := RemoveMaterializedDir(cleanRoot, certID, result.Dir)
		var restoreErr error
		if removeErr == nil && hadDir && backupDir != "" {
			restoreErr = ops.rename(backupDir, result.Dir)
		}
		cleanupParents()
		if removeErr != nil || restoreErr != nil {
			return nil, fmt.Errorf(
				"verify rotated certificate materialization: %w (rollback remove error: %v, restore error: %v)",
				err,
				removeErr,
				restoreErr,
			)
		}
		return nil, err
	}

	return &MaterializationRotation{
		Materialized:   result,
		root:           cleanRoot,
		certID:         certID,
		backupDir:      backupDir,
		hadDir:         hadDir,
		createdParents: createdParents,
		ops:            ops,
		active:         true,
	}, nil
}
