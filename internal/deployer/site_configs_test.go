package deployer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/0waf/0waf/internal/nginxconf"
)

func TestApplyInstallsAndRollsBackPerSiteConfigs(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	runner := &fakeRunner{}
	applier := newTestApplier(t, artifacts, installRoot, runner)

	packBytes := []byte("pack\n")
	packPath := filepath.Join(artifacts, "current.pack")
	mustWriteFile(t, packPath, packBytes, 0o600)
	packID := shaForTest(packBytes)

	writeConfigArtifacts := func(
		main string,
		sites map[string]string,
	) (string, []ConfigFileInstall, string) {
		t.Helper()
		mainPath := filepath.Join(artifacts, "main-"+shaForTest([]byte(main))+".conf")
		mustWriteFile(t, mainPath, []byte(main), 0o600)
		names := make([]string, 0, len(sites))
		for name := range sites {
			names = append(names, name+".conf")
		}
		sortStrings(names)
		files := make([]ConfigFileInstall, 0, len(names))
		nginxFiles := make([]nginxconf.ConfigFile, 0, len(names))
		for _, fileName := range names {
			body := []byte(sites[fileName[:len(fileName)-len(".conf")]])
			sha := shaForTest(body)
			path := filepath.Join(artifacts, "site-"+sha+".conf")
			mustWriteFile(t, path, body, 0o600)
			files = append(files, ConfigFileInstall{
				Name:      fileName,
				Path:      path,
				SHA256:    sha,
				SizeBytes: int64(len(body)),
			})
			nginxFiles = append(nginxFiles, nginxconf.ConfigFile{
				Name:   fileName,
				SiteID: fileName[:len(fileName)-len(".conf")],
				Body:   body,
			})
		}
		return mainPath, files, nginxconf.ConfigSHA256([]byte(main), nginxFiles)
	}

	buildReq := func(generation uint64, main string, sites map[string]string) Request {
		mainPath, files, configSHA := writeConfigArtifacts(main, sites)
		return Request{
			Generation:   generation,
			ApplyID:      "apply_site_configs",
			ConfigPath:   mainPath,
			ConfigSHA256: configSHA,
			ConfigFiles:  files,
			PackPath:     packPath,
			PackID:       packID,
		}
	}

	req1 := buildReq(1, "main-one\n", map[string]string{
		"site_a": "server a1;\n",
		"site_b": "server b1;\n",
	})
	result, err := applier.Apply(context.Background(), req1)
	if err != nil {
		t.Fatalf("Apply first: %v", err)
	}
	if result.State != StateActive || result.ObservedConfigSHA256 != req1.ConfigSHA256 {
		t.Fatalf("first result = %+v", result)
	}
	if runner.lastTest.SiteConfigDir == "" {
		t.Fatal("nginx -t request did not carry a staged site config directory")
	}
	assertFileContent(t, filepath.Join(installRoot, "nginx", "active.conf"), "main-one\n")
	assertFileContent(t, filepath.Join(installRoot, "nginx", "sites", "site_a.conf"), "server a1;\n")
	assertFileContent(t, filepath.Join(installRoot, "nginx", "sites", "site_b.conf"), "server b1;\n")

	req2 := buildReq(2, "main-two\n", map[string]string{
		"site_a": "server a2;\n",
	})
	result, err = applier.Apply(context.Background(), req2)
	if err != nil {
		t.Fatalf("Apply second: %v", err)
	}
	if result.State != StateActive {
		t.Fatalf("second result = %+v", result)
	}
	assertFileContent(t, filepath.Join(installRoot, "nginx", "active.conf"), "main-two\n")
	assertFileContent(t, filepath.Join(installRoot, "nginx", "sites", "site_a.conf"), "server a2;\n")
	if _, err := os.Lstat(filepath.Join(installRoot, "nginx", "sites", "site_b.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale site_b.conf still exists: %v", err)
	}

	// Reload failure after replacing files must restore both active.conf and
	// the complete previous site file set.
	runner.reloadErrs = []error{errors.New("reload failed")}
	req3 := buildReq(3, "main-three\n", map[string]string{
		"site_a": "server a3;\n",
		"site_c": "server c3;\n",
	})
	result, err = applier.Apply(context.Background(), req3)
	if err == nil || result.State != StateFailed || result.ErrorCode != ErrorCodeReloadFailed || !result.RolledBack {
		t.Fatalf("third result=%+v err=%v", result, err)
	}
	assertFileContent(t, filepath.Join(installRoot, "nginx", "active.conf"), "main-two\n")
	assertFileContent(t, filepath.Join(installRoot, "nginx", "sites", "site_a.conf"), "server a2;\n")
	if _, err := os.Lstat(filepath.Join(installRoot, "nginx", "sites", "site_c.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback left site_c.conf behind: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(installRoot, "nginx", "sites", "site_b.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback resurrected site_b.conf: %v", err)
	}

	// A wrong composite digest is rejected before the live files are touched.
	reqBad := buildReq(4, "main-four\n", map[string]string{"site_a": "server a4;\n"})
	reqBad.ConfigSHA256 = "sha256:" + stringsRepeat("0", 64)
	result, err = applier.Apply(context.Background(), reqBad)
	if err == nil || result.State != StateRejected || result.ErrorCode != ErrorCodeArtifactHashMismatch {
		t.Fatalf("tampered result=%+v err=%v", result, err)
	}
	assertFileContent(t, filepath.Join(installRoot, "nginx", "active.conf"), "main-two\n")
	assertFileContent(t, filepath.Join(installRoot, "nginx", "sites", "site_a.conf"), "server a2;\n")
}

func shaForTest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func assertFileContent(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(data) != want {
		t.Fatalf("%s = %q, want %q", path, data, want)
	}
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func stringsRepeat(value string, count int) string {
	out := make([]byte, 0, len(value)*count)
	for i := 0; i < count; i++ {
		out = append(out, value...)
	}
	return string(out)
}
