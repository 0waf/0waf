package deployer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeNginx struct {
	binary   string
	argsPath string
	confPath string
	modePath string
}

func newFakeNginx(t *testing.T, exitCode int) fakeNginx {
	t.Helper()

	dir := t.TempDir()
	fake := fakeNginx{
		binary:   filepath.Join(dir, "nginx"),
		argsPath: filepath.Join(dir, "args"),
		confPath: filepath.Join(dir, "seen.conf"),
		modePath: filepath.Join(dir, "seen.mode"),
	}
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" > %s
prev=""
for arg in "$@"; do
    if [ "$prev" = "-c" ] && [ -f "$arg" ]; then
        cp "$arg" %s
        stat -c '%%a' "$arg" > %s
    fi
    prev="$arg"
done
exit %d
`, shellQuote(fake.argsPath), shellQuote(fake.confPath), shellQuote(fake.modePath), exitCode)
	if exitCode != 0 {
		script = strings.Replace(
			script,
			fmt.Sprintf("exit %d\n", exitCode),
			fmt.Sprintf("printf 'fake nginx failure\\n' >&2\nexit %d\n", exitCode),
			1,
		)
	}
	if err := os.WriteFile(fake.binary, []byte(script), 0o750); err != nil {
		t.Fatalf("write fake nginx: %v", err)
	}
	if err := os.Chmod(fake.binary, 0o755); err != nil {
		t.Fatalf("chmod fake nginx: %v", err)
	}
	return fake
}

func (f fakeNginx) args(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(f.argsPath)
	if err != nil {
		t.Fatalf("read fake nginx args: %v", err)
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func (f fakeNginx) seenConfig(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(f.confPath)
	if err != nil {
		t.Fatalf("read fake nginx seen config: %v", err)
	}
	return string(data)
}

func (f fakeNginx) seenMode(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(f.modePath)
	if err != nil {
		t.Fatalf("read fake nginx seen mode: %v", err)
	}
	return strings.TrimSpace(string(data))
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func writeRunnerTestFile(t *testing.T, path string, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func newTestExecRunner(t *testing.T, options ExecRunnerOptions) *ExecRunner {
	t.Helper()
	runner, err := NewExecRunner(options)
	if err != nil {
		t.Fatalf("NewExecRunner: %v", err)
	}
	return runner
}

func TestExecRunnerWrapperTestAndReload(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	installRoot := filepath.Join(base, "install")
	nginxRoot := filepath.Join(installRoot, "nginx")
	modulePath := filepath.Join(base, "ngx_http_waf_module.so")
	writeRunnerTestFile(t, modulePath, "fake module\n", 0o644)

	prefix := filepath.Join(base, "stage")
	if err := os.MkdirAll(prefix, 0o750); err != nil {
		t.Fatalf("mkdir prefix: %v", err)
	}
	configPath := filepath.Join(prefix, "candidate.conf")
	writeRunnerTestFile(
		t,
		configPath,
		"waf_pack /tmp/demo.pack;\nserver { listen 127.0.0.1:18080; }\n",
		0o640,
	)
	activePath := filepath.Join(nginxRoot, "active.conf")
	writeRunnerTestFile(
		t,
		activePath,
		"waf_pack /tmp/active.pack;\nserver { listen 127.0.0.1:18081; }\n",
		0o640,
	)

	fake := newFakeNginx(t, 0)
	runner := newTestExecRunner(t, ExecRunnerOptions{
		NginxBinary: fake.binary,
		NginxRoot:   nginxRoot,
		InstallRoot: installRoot,
		ModulePath:  modulePath,
	})

	if err := runner.Test(context.Background(), TestRequest{
		ConfigPath:       configPath,
		Prefix:           prefix,
		InstallRoot:      installRoot,
		ActiveConfigPath: activePath,
	}); err != nil {
		t.Fatalf("Test: %v", err)
	}

	stagingWrapper := filepath.Join(prefix, "nginx-test.conf")
	assertArgs(t, fake.args(t), []string{
		"-t", "-c", stagingWrapper, "-p", prefix,
	})
	stagingConfig := fake.seenConfig(t)
	for _, want := range []string{
		`load_module "` + modulePath + `";`,
		"worker_processes 1;",
		`pid "` + filepath.Join(prefix, "nginx.pid") + `";`,
		`error_log "` + filepath.Join(prefix, "error.log") + `" info;`,
		`client_body_temp_path "` + filepath.Join(prefix, "client_body_temp") + `";`,
		`proxy_temp_path "` + filepath.Join(prefix, "proxy_temp") + `";`,
		`fastcgi_temp_path "` + filepath.Join(prefix, "fastcgi_temp") + `";`,
		`uwsgi_temp_path "` + filepath.Join(prefix, "uwsgi_temp") + `";`,
		`scgi_temp_path "` + filepath.Join(prefix, "scgi_temp") + `";`,
		"client_body_buffer_size 1m;",
		"events {",
		"worker_connections 128;",
		"http {",
		`waf_config_file "` + configPath + `";`,
		`include "` + configPath + `";`,
	} {
		if !strings.Contains(stagingConfig, want) {
			t.Fatalf("staging wrapper missing %q:\n%s", want, stagingConfig)
		}
	}
	if got := fake.seenMode(t); got != "640" {
		t.Fatalf("staging wrapper mode = %q, want 640", got)
	}
	if _, err := os.Lstat(stagingWrapper); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging wrapper was not cleaned up: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(prefix, "error.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging error log was not cleaned up: %v", err)
	}

	if err := runner.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	mainConfig := filepath.Join(nginxRoot, "nginx.conf")
	assertArgs(t, fake.args(t), []string{
		"-s", "reload", "-c", mainConfig, "-p", nginxRoot,
	})
	mainInfo, err := os.Lstat(mainConfig)
	if err != nil {
		t.Fatalf("stat main config: %v", err)
	}
	if mainInfo.Mode()&os.ModeSymlink != 0 || !mainInfo.Mode().IsRegular() {
		t.Fatalf("main config mode = %v, want regular", mainInfo.Mode())
	}
	if mainInfo.Mode().Perm() != 0o640 {
		t.Fatalf("main config perm = %04o, want 0640", mainInfo.Mode().Perm())
	}
	mainConfigText := fake.seenConfig(t)
	if got := string(mustReadFile(t, mainConfig)); got != mainConfigText {
		t.Fatalf("seen main config differs from persistent wrapper")
	}
	for _, want := range []string{
		`load_module "` + modulePath + `";`,
		`pid "` + filepath.Join(nginxRoot, "nginx.pid") + `";`,
		`error_log "` + filepath.Join(nginxRoot, "error.log") + `" info;`,
		`client_body_temp_path "` + filepath.Join(nginxRoot, "client_body_temp") + `";`,
		`proxy_temp_path "` + filepath.Join(nginxRoot, "proxy_temp") + `";`,
		"client_body_buffer_size 1m;",
		`waf_config_file "` + activePath + `";`,
		`include "` + activePath + `";`,
	} {
		if !strings.Contains(mainConfigText, want) {
			t.Fatalf("persistent wrapper missing %q:\n%s", want, mainConfigText)
		}
	}
	for _, dir := range []string{
		"client_body_temp",
		"proxy_temp",
		"fastcgi_temp",
		"uwsgi_temp",
		"scgi_temp",
	} {
		info, err := os.Stat(filepath.Join(nginxRoot, dir))
		if err != nil || !info.IsDir() {
			t.Fatalf("temp dir %s missing: %v", dir, err)
		}
	}
}

func TestExecRunnerCustomMainConfigAndWorkers(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	installRoot := filepath.Join(base, "install")
	nginxRoot := filepath.Join(base, "custom-nginx")
	modulePath := filepath.Join(base, "ngx_http_waf_module.so")
	writeRunnerTestFile(t, modulePath, "fake module\n", 0o644)
	activePath := filepath.Join(installRoot, "nginx", "active.conf")
	writeRunnerTestFile(t, activePath, "waf_pack /tmp/active.pack;\n", 0o640)
	mainConfig := filepath.Join(base, "wrappers", "main.conf")

	fake := newFakeNginx(t, 0)
	runner := newTestExecRunner(t, ExecRunnerOptions{
		NginxBinary:     fake.binary,
		NginxRoot:       nginxRoot,
		InstallRoot:     installRoot,
		ModulePath:      modulePath,
		MainConfigPath:  mainConfig,
		WorkerProcesses: 3,
	})
	if err := runner.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	assertArgs(t, fake.args(t), []string{
		"-s", "reload", "-c", mainConfig, "-p", nginxRoot,
	})
	text := fake.seenConfig(t)
	if !strings.Contains(text, "worker_processes 3;") {
		t.Fatalf("wrapper does not use configured worker_processes:\n%s", text)
	}
	if !strings.Contains(text, `pid "`+filepath.Join(nginxRoot, "nginx.pid")+`";`) {
		t.Fatalf("wrapper pid is not under NginxRoot:\n%s", text)
	}
	if info, err := os.Lstat(mainConfig); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("custom main config = %v, err = %v", info, err)
	}
}

func TestExecRunnerCustomTempRoot(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	installRoot := filepath.Join(base, "install")
	nginxRoot := filepath.Join(installRoot, "nginx")
	tempRoot := filepath.Join(base, "run", "waf-nginx")
	modulePath := filepath.Join(base, "ngx_http_waf_module.so")
	writeRunnerTestFile(t, modulePath, "fake module\n", 0o644)
	activePath := filepath.Join(nginxRoot, "active.conf")
	writeRunnerTestFile(t, activePath, "waf_pack /tmp/active.pack;\n", 0o640)

	fake := newFakeNginx(t, 0)
	runner := newTestExecRunner(t, ExecRunnerOptions{
		NginxBinary: fake.binary,
		NginxRoot:   nginxRoot,
		TempRoot:    tempRoot,
		InstallRoot: installRoot,
		ModulePath:  modulePath,
	})
	if err := runner.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	text := fake.seenConfig(t)
	wantPath := `client_body_temp_path "` + filepath.Join(tempRoot, "client_body_temp") + `";`
	if !strings.Contains(text, wantPath) {
		t.Fatalf("wrapper does not use configured nginx temp root:\n%s", text)
	}
	for _, dir := range []string{
		"client_body_temp",
		"proxy_temp",
		"fastcgi_temp",
		"uwsgi_temp",
		"scgi_temp",
	} {
		info, err := os.Stat(filepath.Join(tempRoot, dir))
		if err != nil || !info.IsDir() {
			t.Fatalf("configured temp dir %s missing: %v", dir, err)
		}
	}
}

func TestExecRunnerRejectsInvalidModulePaths(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	missing := filepath.Join(base, "missing.so")
	dirModule := filepath.Join(base, "module-dir")
	if err := os.Mkdir(dirModule, 0o750); err != nil {
		t.Fatalf("mkdir module dir: %v", err)
	}
	target := filepath.Join(base, "target.so")
	writeRunnerTestFile(t, target, "module", 0o644)
	symlink := filepath.Join(base, "link.so")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatalf("symlink module: %v", err)
	}

	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "relative", path: "ngx_http_waf_module.so", want: "must be absolute"},
		{name: "unclean", path: base + "/sub/../ngx.so", want: "must be a clean path"},
		{name: "root", path: "/", want: "filesystem root"},
		{name: "missing", path: missing, want: "no such file"},
		{name: "directory", path: dirModule, want: "regular file"},
		{name: "symlink", path: symlink, want: "symbolic link"},
		{name: "unsafe char", path: filepath.Join(base, `bad"module.so`), want: "unsupported characters"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewExecRunner(ExecRunnerOptions{ModulePath: test.path})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("NewExecRunner error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestExecRunnerRejectsInvalidPathOptions(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	tests := []struct {
		name string
		opts ExecRunnerOptions
		want string
	}{
		{
			name: "relative install root",
			opts: ExecRunnerOptions{InstallRoot: "relative/install"},
			want: "must be absolute",
		},
		{
			name: "unclean install root",
			opts: ExecRunnerOptions{InstallRoot: base + "/sub/../install"},
			want: "must be a clean path",
		},
		{
			name: "relative nginx root",
			opts: ExecRunnerOptions{NginxRoot: "relative/nginx"},
			want: "must be absolute",
		},
		{
			name: "relative main config",
			opts: ExecRunnerOptions{MainConfigPath: "nginx.conf"},
			want: "must be absolute",
		},
		{
			name: "unsafe main config",
			opts: ExecRunnerOptions{MainConfigPath: filepath.Join(base, "bad name.conf")},
			want: "whitespace",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewExecRunner(test.opts)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("NewExecRunner error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestExecRunnerStagingFailureCleansWrapperAndReportsOutput(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	installRoot := filepath.Join(base, "install")
	modulePath := filepath.Join(base, "ngx_http_waf_module.so")
	writeRunnerTestFile(t, modulePath, "fake module\n", 0o644)
	prefix := filepath.Join(base, "stage")
	if err := os.MkdirAll(prefix, 0o750); err != nil {
		t.Fatalf("mkdir prefix: %v", err)
	}
	configPath := filepath.Join(prefix, "candidate.conf")
	writeRunnerTestFile(t, configPath, "waf_pack /tmp/demo.pack;\n", 0o640)

	fake := newFakeNginx(t, 7)
	runner := newTestExecRunner(t, ExecRunnerOptions{
		NginxBinary: fake.binary,
		NginxRoot:   filepath.Join(installRoot, "nginx"),
		InstallRoot: installRoot,
		ModulePath:  modulePath,
	})
	err := runner.Test(context.Background(), TestRequest{
		ConfigPath: configPath,
		Prefix:     prefix,
	})
	if err == nil || !strings.Contains(err.Error(), "nginx -t failed") ||
		!strings.Contains(err.Error(), "fake nginx failure") {
		t.Fatalf("Test error = %v, want captured fake nginx failure", err)
	}
	if _, statErr := os.Lstat(filepath.Join(prefix, "nginx-test.conf")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("staging wrapper left behind after failure: %v", statErr)
	}
}

func TestExecRunnerWrapperSafety(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	installRoot := filepath.Join(base, "install")
	nginxRoot := filepath.Join(installRoot, "nginx")
	modulePath := filepath.Join(base, "ngx_http_waf_module.so")
	writeRunnerTestFile(t, modulePath, "fake module\n", 0o644)
	prefix := filepath.Join(base, "stage")
	if err := os.MkdirAll(prefix, 0o750); err != nil {
		t.Fatalf("mkdir prefix: %v", err)
	}
	configPath := filepath.Join(prefix, "candidate.conf")
	writeRunnerTestFile(t, configPath, "waf_pack /tmp/demo.pack;\n", 0o640)
	activePath := filepath.Join(nginxRoot, "active.conf")
	writeRunnerTestFile(t, activePath, "waf_pack /tmp/active.pack;\n", 0o640)

	t.Run("rejects unsafe staging config path", func(t *testing.T) {
		t.Parallel()

		fake := newFakeNginx(t, 0)
		runner := newTestExecRunner(t, ExecRunnerOptions{
			NginxBinary: fake.binary,
			NginxRoot:   nginxRoot,
			InstallRoot: installRoot,
			ModulePath:  modulePath,
		})
		badPath := filepath.Join(prefix, "candidate\ninject.conf")
		err := runner.Test(context.Background(), TestRequest{
			ConfigPath: badPath,
			Prefix:     prefix,
		})
		if err == nil || !strings.Contains(err.Error(), "whitespace") {
			t.Fatalf("Test error = %v, want unsafe path rejection", err)
		}
		if _, statErr := os.Lstat(fake.argsPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("fake nginx executed for unsafe config path")
		}
	})

	t.Run("rejects symlink config", func(t *testing.T) {
		t.Parallel()

		realConfig := filepath.Join(base, "real.conf")
		writeRunnerTestFile(t, realConfig, "waf_pack /tmp/demo.pack;\n", 0o640)
		linkConfig := filepath.Join(base, "link.conf")
		if err := os.Symlink(realConfig, linkConfig); err != nil {
			t.Fatalf("symlink config: %v", err)
		}
		fake := newFakeNginx(t, 0)
		runner := newTestExecRunner(t, ExecRunnerOptions{
			NginxBinary: fake.binary,
			NginxRoot:   nginxRoot,
			InstallRoot: installRoot,
			ModulePath:  modulePath,
		})
		err := runner.Test(context.Background(), TestRequest{
			ConfigPath: linkConfig,
			Prefix:     prefix,
		})
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("Test error = %v, want symlink rejection", err)
		}
	})

	t.Run("rejects symlink prefix", func(t *testing.T) {
		t.Parallel()

		linkPrefix := filepath.Join(base, "prefix-link")
		if err := os.Symlink(prefix, linkPrefix); err != nil {
			t.Fatalf("symlink prefix: %v", err)
		}
		fake := newFakeNginx(t, 0)
		runner := newTestExecRunner(t, ExecRunnerOptions{
			NginxBinary: fake.binary,
			NginxRoot:   nginxRoot,
			InstallRoot: installRoot,
			ModulePath:  modulePath,
		})
		err := runner.Test(context.Background(), TestRequest{
			ConfigPath: configPath,
			Prefix:     linkPrefix,
		})
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("Test error = %v, want symlink prefix rejection", err)
		}
	})

	t.Run("rejects preexisting staging wrapper", func(t *testing.T) {
		t.Parallel()

		stage := filepath.Join(base, "stage-existing")
		if err := os.MkdirAll(stage, 0o750); err != nil {
			t.Fatalf("mkdir stage: %v", err)
		}
		stageConfig := filepath.Join(stage, "candidate.conf")
		writeRunnerTestFile(t, stageConfig, "waf_pack /tmp/demo.pack;\n", 0o640)
		sentinel := []byte("keep\n")
		wrapper := filepath.Join(stage, "nginx-test.conf")
		writeRunnerTestFile(t, wrapper, string(sentinel), 0o600)

		fake := newFakeNginx(t, 0)
		runner := newTestExecRunner(t, ExecRunnerOptions{
			NginxBinary: fake.binary,
			NginxRoot:   nginxRoot,
			InstallRoot: installRoot,
			ModulePath:  modulePath,
		})
		err := runner.Test(context.Background(), TestRequest{
			ConfigPath: stageConfig,
			Prefix:     stage,
		})
		if err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("Test error = %v, want existing wrapper rejection", err)
		}
		if got := mustReadFile(t, wrapper); string(got) != string(sentinel) {
			t.Fatalf("preexisting wrapper was overwritten: %q", got)
		}
	})

	t.Run("rejects symlink main config", func(t *testing.T) {
		t.Parallel()

		target := filepath.Join(base, "outside-main.conf")
		writeRunnerTestFile(t, target, "outside\n", 0o600)
		mainConfig := filepath.Join(nginxRoot, "nginx.conf")
		if err := os.Remove(mainConfig); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remove main config: %v", err)
		}
		if err := os.Symlink(target, mainConfig); err != nil {
			t.Fatalf("symlink main config: %v", err)
		}
		fake := newFakeNginx(t, 0)
		runner := newTestExecRunner(t, ExecRunnerOptions{
			NginxBinary: fake.binary,
			NginxRoot:   nginxRoot,
			InstallRoot: installRoot,
			ModulePath:  modulePath,
		})
		err := runner.Reload(context.Background())
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("Reload error = %v, want symlink main config rejection", err)
		}
		if got := mustReadFile(t, target); string(got) != "outside\n" {
			t.Fatalf("symlink target changed: %q", got)
		}
	})

	t.Run("rejects symlink active config", func(t *testing.T) {
		t.Parallel()

		base2 := t.TempDir()
		install2 := filepath.Join(base2, "install")
		nginxRoot2 := filepath.Join(install2, "nginx")
		realActive := filepath.Join(base2, "real-active.conf")
		writeRunnerTestFile(t, realActive, "waf_pack /tmp/a.pack;\n", 0o640)
		if err := os.MkdirAll(nginxRoot2, 0o750); err != nil {
			t.Fatalf("mkdir nginx root: %v", err)
		}
		active2 := filepath.Join(nginxRoot2, "active.conf")
		if err := os.Symlink(realActive, active2); err != nil {
			t.Fatalf("symlink active: %v", err)
		}
		fake := newFakeNginx(t, 0)
		runner := newTestExecRunner(t, ExecRunnerOptions{
			NginxBinary: fake.binary,
			NginxRoot:   nginxRoot2,
			InstallRoot: install2,
			ModulePath:  modulePath,
		})
		err := runner.Reload(context.Background())
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("Reload error = %v, want symlink active config rejection", err)
		}
	})
}

func TestExecRunnerLegacyModeWithoutModule(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	nginxRoot := filepath.Join(base, "nginx")
	prefix := filepath.Join(base, "stage")
	if err := os.MkdirAll(prefix, 0o750); err != nil {
		t.Fatalf("mkdir prefix: %v", err)
	}
	configPath := filepath.Join(prefix, "candidate.conf")
	writeRunnerTestFile(t, configPath, "server { listen 127.0.0.1:18080; }\n", 0o640)

	fake := newFakeNginx(t, 0)
	runner := newTestExecRunner(t, ExecRunnerOptions{
		NginxBinary: fake.binary,
		NginxRoot:   nginxRoot,
		InstallRoot: filepath.Join(base, "install"),
	})
	if err := runner.Test(context.Background(), TestRequest{
		ConfigPath: configPath,
		Prefix:     prefix,
	}); err != nil {
		t.Fatalf("Test: %v", err)
	}
	assertArgs(t, fake.args(t), []string{
		"-t", "-c", configPath, "-p", prefix,
	})
	if _, err := os.Lstat(filepath.Join(prefix, "nginx-test.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy mode wrote a staging wrapper: %v", err)
	}

	if err := runner.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	assertArgs(t, fake.args(t), []string{
		"-s", "reload", "-p", nginxRoot,
	})
	if _, err := os.Lstat(filepath.Join(nginxRoot, "nginx.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy reload wrote a main wrapper: %v", err)
	}
}

func TestExecRunnerRevalidatesModuleAtExecution(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	modulePath := filepath.Join(base, "ngx_http_waf_module.so")
	writeRunnerTestFile(t, modulePath, "fake module\n", 0o644)
	fake := newFakeNginx(t, 0)
	runner := newTestExecRunner(t, ExecRunnerOptions{
		NginxBinary: fake.binary,
		NginxRoot:   filepath.Join(base, "nginx"),
		InstallRoot: filepath.Join(base, "install"),
		ModulePath:  modulePath,
	})
	if err := os.Remove(modulePath); err != nil {
		t.Fatalf("remove module: %v", err)
	}
	if err := runner.Reload(context.Background()); err == nil {
		t.Fatal("Reload succeeded after configured module disappeared")
	}
	if _, err := os.Lstat(fake.argsPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fake nginx executed after module disappeared")
	}
}

func assertArgs(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("nginx argv = %q, want %q", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("nginx argv = %q, want %q", got, want)
		}
	}
}
