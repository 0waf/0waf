package deployer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/0waf/0waf/internal/certificate"
)

type stagedCertificate struct {
	entry          CertificateInstall
	stagedCertPath string
	stagedKeyPath  string
}

type certificateInstallState struct {
	id          string
	targetDir   string
	backupDir   string
	hadExisting bool
	backupMoved bool
	installed   bool
}

type certificateTransaction struct {
	installRoot string
	certsRoot   string
	txnDir      string
	createdDirs []string
	states      []certificateInstallState
	done        bool
	preserve    bool
}

func newCertificateTransaction(installRoot string) *certificateTransaction {
	cleanRoot := filepath.Clean(installRoot)
	return &certificateTransaction{
		installRoot: cleanRoot,
		certsRoot:   filepath.Join(cleanRoot, certificateDirName),
	}
}

func stageCertificateSources(
	materializeRoot string,
	entries []CertificateInstall,
	stageDir string,
) ([]stagedCertificate, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	if err := checkExistingPathComponents(
		"certificate materialize root",
		materializeRoot,
	); err != nil {
		return nil, err
	}
	ordered := append([]CertificateInstall(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].CertificateID < ordered[j].CertificateID
	})

	staged := make([]stagedCertificate, 0, len(ordered))
	for index, entry := range ordered {
		certStage := filepath.Join(
			stageDir,
			fmt.Sprintf("cert-%03d-fullchain.pem", index),
		)
		keyStage := filepath.Join(
			stageDir,
			fmt.Sprintf("cert-%03d-key.pem", index),
		)
		if err := stageCertificateArtifact(
			materializeRoot,
			fmt.Sprintf("certificate %q fullchain", entry.CertificateID),
			entry.SourceCertificatePath,
			certStage,
			entry.CertificateSHA256,
			entry.CertificateSizeBytes,
		); err != nil {
			return nil, err
		}
		if err := stageCertificateArtifact(
			materializeRoot,
			fmt.Sprintf("certificate %q key", entry.CertificateID),
			entry.SourceKeyPath,
			keyStage,
			entry.KeySHA256,
			entry.KeySizeBytes,
		); err != nil {
			return nil, err
		}
		staged = append(staged, stagedCertificate{
			entry:          entry,
			stagedCertPath: certStage,
			stagedKeyPath:  keyStage,
		})
	}
	return staged, nil
}

func stageCertificateArtifact(
	root string,
	field string,
	srcPath string,
	dstPath string,
	wantSHA256 string,
	wantSize int64,
) error {
	if wantSize <= 0 || wantSize > maxCertificateBytes {
		return fmt.Errorf(
			"%s expected size %d is outside 1..%d: %w",
			field,
			wantSize,
			maxCertificateBytes,
			errArtifactTooLarge,
		)
	}
	info, err := inspectArtifact(root, field, srcPath)
	if err != nil {
		return err
	}
	if info.Size() > maxCertificateBytes {
		return fmt.Errorf(
			"%s size %d exceeds %d: %w",
			field,
			info.Size(),
			maxCertificateBytes,
			errArtifactTooLarge,
		)
	}
	if info.Size() != wantSize {
		return fmt.Errorf(
			"%s size %d does not match expected size %d",
			field,
			info.Size(),
			wantSize,
		)
	}

	return stageVerifiedFile(fileStageSpec{
		field:      field,
		srcPath:    srcPath,
		dstPath:    dstPath,
		maxBytes:   maxCertificateBytes,
		wantSize:   wantSize,
		wantSHA256: wantSHA256,
	})
}

// inspectCertificateTargets validates every declared certificate target before
// the apply transaction modifies any live file.
func (tx *certificateTransaction) inspectTargets(
	entries []CertificateInstall,
) error {
	if len(entries) == 0 {
		return nil
	}
	if err := checkExistingPathComponents(
		"certificate install root",
		tx.installRoot,
	); err != nil {
		return err
	}
	if err := checkExistingPathComponents(
		"certificate install root",
		tx.certsRoot,
	); err != nil {
		return err
	}
	if info, err := os.Lstat(tx.certsRoot); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s: %w", tx.certsRoot, errArtifactSymlink)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s: %w", tx.certsRoot, errArtifactNotRegular)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect certificate install root %s: %w", tx.certsRoot, err)
	}

	ordered := append([]CertificateInstall(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].CertificateID < ordered[j].CertificateID
	})
	states := make([]certificateInstallState, 0, len(ordered))
	for _, entry := range ordered {
		targetDir := filepath.Dir(entry.TargetCertificatePath)
		existed, err := inspectExistingCertificateDir(targetDir)
		if err != nil {
			return err
		}
		states = append(states, certificateInstallState{
			id:          entry.CertificateID,
			targetDir:   targetDir,
			hadExisting: existed,
		})
	}
	tx.states = states
	return nil
}

func inspectExistingCertificateDir(targetDir string) (bool, error) {
	info, err := os.Lstat(targetDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect certificate target directory %s: %w", targetDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("certificate target directory %s: %w", targetDir, errArtifactSymlink)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("certificate target directory %s: %w", targetDir, errArtifactNotRegular)
	}
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		return false, fmt.Errorf("read certificate target directory %s: %w", targetDir, err)
	}
	for _, entry := range entries {
		path := filepath.Join(targetDir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return false, fmt.Errorf("inspect certificate target entry %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("certificate target entry %s: %w", path, errArtifactSymlink)
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("certificate target entry %s: %w", path, errArtifactNotRegular)
		}
		if entry.Name() != certificate.FullchainFilename &&
			entry.Name() != certificate.PrivateKeyFilename {
			return false, fmt.Errorf(
				"certificate target directory %s contains unexpected entry %q",
				targetDir,
				entry.Name(),
			)
		}
	}
	return true, nil
}
