package deployer

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/0waf/0waf/internal/certificate"
)

// install builds each new certificate directory inside a same-filesystem
// transaction directory, swaps directories atomically, and records enough
// state to restore the previous certificate set on any later failure.
func (tx *certificateTransaction) install(
	staged []stagedCertificate,
	logger *slog.Logger,
) error {
	if len(staged) == 0 {
		return nil
	}
	if len(tx.states) != len(staged) {
		return errors.New("certificate transaction state does not match staged certificates")
	}

	createdDirs, err := ensureCertificateDirChain(tx.certsRoot, installDirMode)
	tx.createdDirs = append(tx.createdDirs, createdDirs...)
	if err != nil {
		return err
	}
	if err := os.Chmod(tx.certsRoot, installDirMode); err != nil {
		return fmt.Errorf("set certificate install root mode %s: %w", tx.certsRoot, err)
	}
	if err := applyCertificateOwnership(tx.certsRoot, false); err != nil {
		return err
	}

	txnDir, err := os.MkdirTemp(tx.certsRoot, ".wafd-cert-apply-*")
	if err != nil {
		return fmt.Errorf("create certificate transaction directory: %w", err)
	}
	tx.txnDir = txnDir
	if err := os.Chmod(txnDir, installDirMode); err != nil {
		return fmt.Errorf("set certificate transaction directory mode: %w", err)
	}
	newRoot := filepath.Join(txnDir, "new")
	backupRoot := filepath.Join(txnDir, "backup")
	for _, dir := range []string{newRoot, backupRoot} {
		if err := os.Mkdir(dir, installDirMode); err != nil {
			return fmt.Errorf("create certificate transaction subdirectory %s: %w", dir, err)
		}
		if err := os.Chmod(dir, installDirMode); err != nil {
			return fmt.Errorf("set certificate transaction subdirectory mode: %w", err)
		}
	}

	stateByID := make(map[string]*certificateInstallState, len(tx.states))
	for index := range tx.states {
		stateByID[tx.states[index].id] = &tx.states[index]
	}

	newDirs := make(map[string]string, len(staged))
	for _, item := range staged {
		newDir := filepath.Join(newRoot, item.entry.CertificateID)
		if err := os.Mkdir(newDir, installDirMode); err != nil {
			return fmt.Errorf("create staged certificate directory %s: %w", newDir, err)
		}
		if err := os.Chmod(newDir, installDirMode); err != nil {
			return fmt.Errorf("set staged certificate directory mode: %w", err)
		}
		if err := applyCertificateOwnership(newDir, false); err != nil {
			return err
		}
		certTarget := filepath.Join(newDir, certificate.FullchainFilename)
		keyTarget := filepath.Join(newDir, certificate.PrivateKeyFilename)
		if err := copyCertificateInstallFile(
			item.stagedCertPath,
			certTarget,
			item.entry.CertificateSHA256,
			item.entry.CertificateSizeBytes,
			certificate.CertificateFileMode,
			false,
		); err != nil {
			return err
		}
		if err := copyCertificateInstallFile(
			item.stagedKeyPath,
			keyTarget,
			item.entry.KeySHA256,
			item.entry.KeySizeBytes,
			certificate.PrivateKeyFileMode,
			true,
		); err != nil {
			return err
		}
		if err := syncDir(newDir); err != nil {
			return err
		}
		newDirs[item.entry.CertificateID] = newDir
	}

	for _, item := range staged {
		state, ok := stateByID[item.entry.CertificateID]
		if !ok {
			return fmt.Errorf("missing certificate target state for %q", item.entry.CertificateID)
		}
		// Re-inspect immediately before swapping so a symlink or special file
		// that appeared after validation is refused rather than overwritten.
		existed, err := inspectExistingCertificateDir(state.targetDir)
		if err != nil {
			return err
		}
		if existed != state.hadExisting {
			return fmt.Errorf(
				"certificate target directory %s changed during apply",
				state.targetDir,
			)
		}
		if existed {
			backupDir := filepath.Join(backupRoot, state.id)
			if err := os.Rename(state.targetDir, backupDir); err != nil {
				return fmt.Errorf("backup existing certificate directory %s: %w", state.targetDir, err)
			}
			state.backupDir = backupDir
			state.backupMoved = true
		}
		if err := os.Rename(newDirs[state.id], state.targetDir); err != nil {
			if state.backupMoved {
				if restoreErr := os.Rename(state.backupDir, state.targetDir); restoreErr != nil {
					return fmt.Errorf(
						"install certificate directory %s: %w (restore previous directory failed: %v)",
						state.targetDir,
						err,
						restoreErr,
					)
				}
				state.backupMoved = false
				state.backupDir = ""
			}
			return fmt.Errorf("install certificate directory %s: %w", state.targetDir, err)
		}
		state.installed = true
		if err := syncDir(tx.certsRoot); err != nil {
			return err
		}
		if logger != nil {
			logger.Info(
				"deployer installed certificate",
				"certificate_id", state.id,
				"target_dir", state.targetDir,
				"certificate_sha256", item.entry.CertificateSHA256,
			)
		}
	}
	return nil
}

func (tx *certificateTransaction) commit() error {
	if tx == nil || tx.done {
		return nil
	}
	tx.done = true
	if tx.txnDir == "" {
		return nil
	}
	if err := os.RemoveAll(tx.txnDir); err != nil {
		return fmt.Errorf("remove certificate transaction directory %s: %w", tx.txnDir, err)
	}
	tx.txnDir = ""
	return nil
}

// retainInstalled marks the transaction complete without removing backups.
// It is used when a reloaded candidate cannot be rolled back, so deferred
// cleanup must not undo certificates that the running runtime still uses.
func (tx *certificateTransaction) retainInstalled() {
	if tx == nil {
		return
	}
	tx.done = true
}

func (tx *certificateTransaction) rollback() error {
	if tx == nil {
		return nil
	}
	if tx.preserve {
		return fmt.Errorf("certificate backup retained at %s", tx.txnDir)
	}
	if tx.done {
		return nil
	}
	tx.done = true

	var errs []error
	for index := len(tx.states) - 1; index >= 0; index-- {
		state := &tx.states[index]
		if state.installed {
			if err := os.RemoveAll(state.targetDir); err != nil {
				errs = append(errs, fmt.Errorf(
					"remove new certificate directory %s: %w",
					state.targetDir,
					err,
				))
			} else {
				state.installed = false
			}
		}
		if state.backupMoved && state.backupDir != "" {
			if err := os.Rename(state.backupDir, state.targetDir); err != nil {
				errs = append(errs, fmt.Errorf(
					"restore previous certificate directory %s: %w",
					state.targetDir,
					err,
				))
			} else {
				state.backupMoved = false
				state.backupDir = ""
			}
		}
	}

	if len(errs) > 0 {
		tx.preserve = true
		return errors.Join(errs...)
	}
	if tx.txnDir != "" {
		if err := os.RemoveAll(tx.txnDir); err != nil {
			return fmt.Errorf(
				"remove certificate transaction directory %s: %w",
				tx.txnDir,
				err,
			)
		}
		tx.txnDir = ""
	}
	for index := len(tx.createdDirs) - 1; index >= 0; index-- {
		if err := os.Remove(tx.createdDirs[index]); err != nil &&
			!errors.Is(err, os.ErrNotExist) &&
			!errors.Is(err, fs.ErrExist) {
			// Directories are only removed when empty; ignore non-empty
			// ancestors and other harmless removal refusals.
			if !isDirectoryNotEmptyError(err) {
				return fmt.Errorf(
					"remove certificate parent directory %s: %w",
					tx.createdDirs[index],
					err,
				)
			}
		}
	}
	tx.createdDirs = nil
	return nil
}

func (tx *certificateTransaction) ensureCleanup(logger *slog.Logger) {
	if tx == nil || tx.done {
		return
	}
	if err := tx.rollback(); err != nil && logger != nil {
		logger.Warn(
			"rollback certificate transaction during deferred cleanup",
			"error", err,
			"transaction_dir", tx.txnDir,
		)
	}
}
