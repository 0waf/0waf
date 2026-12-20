package deployer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/0waf/0waf/internal/safepath"
)

func copyCertificateInstallFile(
	srcPath string,
	dstPath string,
	wantSHA256 string,
	wantSize int64,
	mode fs.FileMode,
	privateKey bool,
) error {
	return stageVerifiedFile(fileStageSpec{
		field:      "certificate target " + dstPath,
		srcPath:    srcPath,
		dstPath:    dstPath,
		maxBytes:   maxCertificateBytes,
		wantSize:   wantSize,
		wantSHA256: wantSHA256,
		mode:       mode,
		afterWrite: func(path string) error {
			return applyCertificateOwnership(path, privateKey)
		},
	})
}

func applyCertificateOwnership(path string, privateKey bool) error {
	if os.Geteuid() != 0 {
		return nil
	}
	gid := 0
	if !privateKey {
		if wafGID, ok := lookupWafGroupID(); ok {
			gid = wafGID
		}
	}
	if err := os.Lchown(path, 0, gid); err != nil {
		return fmt.Errorf("set certificate ownership on %s: %w", path, err)
	}
	return nil
}

func lookupWafGroupID() (int, bool) {
	group, err := user.LookupGroup("waf")
	if err != nil {
		return 0, false
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid < 0 {
		return 0, false
	}
	return gid, true
}

func ensureCertificateDirChain(
	path string,
	mode fs.FileMode,
) ([]string, error) {
	created, err := safepath.EnsureRealDirs(path, mode)
	if err != nil {
		return created, mapCertificatePathError("certificate install root", err)
	}
	return created, nil
}

func checkExistingPathComponents(field, path string) error {
	if _, err := safepath.CheckExistingRealDirs(path); err != nil {
		return mapCertificatePathError(field, err)
	}
	return nil
}

func mapCertificatePathError(field string, err error) error {
	switch {
	case errors.Is(err, safepath.ErrSymlink):
		return fmt.Errorf("%s: %w: %v", field, errArtifactSymlink, err)
	case errors.Is(err, safepath.ErrNotDir):
		return fmt.Errorf("%s: %w: %v", field, errArtifactNotRegular, err)
	default:
		return fmt.Errorf("%s: %w", field, err)
	}
}

func isDirectoryNotEmptyError(err error) bool {
	return errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST)
}
