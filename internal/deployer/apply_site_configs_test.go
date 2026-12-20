package deployer

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncSiteConfigsRejectsSymlinkedSitesDirWhenEmpty(t *testing.T) {
	t.Parallel()

	target := t.TempDir()
	stale := filepath.Join(target, "old.conf")
	if err := os.WriteFile(stale, []byte("stale"), 0o640); err != nil {
		t.Fatalf("write stale config: %v", err)
	}
	base := t.TempDir()
	sitesDir := filepath.Join(base, "sites")
	if err := os.Symlink(target, sitesDir); err != nil {
		t.Fatalf("symlink sites dir: %v", err)
	}

	err := syncSiteConfigs(sitesDir, nil, "live", nil)
	if err == nil {
		t.Fatal("syncSiteConfigs with empty site set succeeded through symlink")
	}
	if !errors.Is(err, errArtifactSymlink) &&
		!strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("syncSiteConfigs error = %v, want symlink rejection", err)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("stale config in symlink target was modified: %v", err)
	}
}

func TestRemoveStaleSiteConfigsRejectsSymlinkedSitesDir(t *testing.T) {
	t.Parallel()

	target := t.TempDir()
	base := t.TempDir()
	sitesDir := filepath.Join(base, "sites")
	if err := os.Symlink(target, sitesDir); err != nil {
		t.Fatalf("symlink sites dir: %v", err)
	}

	if err := removeStaleSiteConfigs(sitesDir, nil); err == nil {
		t.Fatal("removeStaleSiteConfigs succeeded through symlink")
	}
}

func TestSyncSiteConfigsCreatesSitesDirWhenEmpty(t *testing.T) {
	t.Parallel()

	sitesDir := filepath.Join(t.TempDir(), "sites")
	if err := syncSiteConfigs(sitesDir, nil, "live", nil); err != nil {
		t.Fatalf("syncSiteConfigs: %v", err)
	}
	info, err := os.Lstat(sitesDir)
	if err != nil {
		t.Fatalf("stat sites dir: %v", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("sites dir mode = %v, want real directory", info.Mode())
	}
}
