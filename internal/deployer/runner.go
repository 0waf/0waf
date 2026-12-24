package deployer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultNginxBinary                         = "nginx"
	defaultNginxStatusURL                      = "http://127.0.0.1/__waf/status"
	defaultNginxWorkerProcesses                = 1
	defaultNginxWorkerConnections              = 128
	maxRunnerOutputBytes                       = 8 << 10
	maxStatusResponseBytes                     = 64 << 10
	maxNginxWrapperBytes                       = 64 << 10
	defaultStatusClientTimeout                 = 5 * time.Second
	defaultStatusClientDialTimeout             = time.Second
	nginxWrapperFileMode           fs.FileMode = 0o640
	nginxWrapperDirMode            fs.FileMode = 0o750
)

// ExecRunnerOptions configures the production runner. Unit tests use a fake
// runner and never execute these commands.
type ExecRunnerOptions struct {
	NginxBinary string
	NginxRoot   string
	// TempRoot is the directory holding worker-writable temp paths rendered
	// into the persistent NGINX wrapper. Empty defaults to NginxRoot.
	TempRoot        string
	InstallRoot     string
	ModulePath      string
	MainConfigPath  string
	WorkerProcesses int
	StatusURL       string
	HTTPClient      *http.Client
}

// ExecRunner runs a fixed nginx binary for `-t` and `-s reload`, then reads
// observed state from a loopback `/__waf/status` endpoint.
type ExecRunner struct {
	nginxBinary       string
	nginxRoot         string
	tempRoot          string
	installRoot       string
	activeConfigPath  string
	siteConfigDir     string
	mainConfigPath    string
	modulePath        string
	workerProcesses   int
	workerConnections int
	statusReader      StatusReader
}

// NewExecRunner validates the local command and status endpoint settings.
func NewExecRunner(opts ExecRunnerOptions) (*ExecRunner, error) {
	if opts.NginxBinary == "" {
		opts.NginxBinary = defaultNginxBinary
	}
	if opts.InstallRoot == "" {
		opts.InstallRoot = DefaultInstallRoot
	}
	if err := validateWrapperPath("nginx install root", opts.InstallRoot); err != nil {
		return nil, err
	}
	opts.InstallRoot = filepath.Clean(opts.InstallRoot)

	if opts.NginxRoot == "" {
		opts.NginxRoot = filepath.Join(opts.InstallRoot, "nginx")
	}
	if err := validateWrapperPath("nginx root", opts.NginxRoot); err != nil {
		return nil, err
	}
	opts.NginxRoot = filepath.Clean(opts.NginxRoot)
	if opts.TempRoot == "" {
		opts.TempRoot = opts.NginxRoot
	}
	if err := validateWrapperPath("nginx temp root", opts.TempRoot); err != nil {
		return nil, err
	}
	opts.TempRoot = filepath.Clean(opts.TempRoot)

	mainConfigPath := opts.MainConfigPath
	if mainConfigPath == "" {
		mainConfigPath = filepath.Join(opts.InstallRoot, "nginx", "nginx.conf")
	}
	if err := validateWrapperPath("nginx main config path", mainConfigPath); err != nil {
		return nil, err
	}
	mainConfigPath = filepath.Clean(mainConfigPath)

	modulePath := ""
	if opts.ModulePath != "" {
		if err := validateWrapperPath("nginx module path", opts.ModulePath); err != nil {
			return nil, err
		}
		modulePath = filepath.Clean(opts.ModulePath)
		if err := validateModuleFile(modulePath); err != nil {
			return nil, err
		}
	}

	if opts.WorkerProcesses == 0 {
		opts.WorkerProcesses = defaultNginxWorkerProcesses
	}
	if opts.WorkerProcesses < 1 || opts.WorkerProcesses > 65535 {
		return nil, errors.New("nginx worker processes must be between 1 and 65535")
	}
	if opts.StatusURL == "" {
		opts.StatusURL = defaultNginxStatusURL
	}
	statusReader, err := NewHTTPStatusReader(opts.StatusURL, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	return &ExecRunner{
		nginxBinary:       opts.NginxBinary,
		nginxRoot:         opts.NginxRoot,
		tempRoot:          opts.TempRoot,
		installRoot:       opts.InstallRoot,
		activeConfigPath:  filepath.Join(opts.InstallRoot, "nginx", "active.conf"),
		siteConfigDir:     filepath.Join(opts.InstallRoot, "nginx", "sites"),
		mainConfigPath:    mainConfigPath,
		modulePath:        modulePath,
		workerProcesses:   opts.WorkerProcesses,
		workerConnections: defaultNginxWorkerConnections,
		statusReader:      statusReader,
	}, nil
}

// Test runs `nginx -t` against the staged candidate. When a dynamic module is
// configured, it first writes a temporary main wrapper inside req.Prefix that
// loads the module and includes the staged inner HTTP configuration.
func (r *ExecRunner) Test(ctx context.Context, req TestRequest) error {
	if r.modulePath == "" {
		if !filepath.IsAbs(req.ConfigPath) {
			return errors.New("nginx -t config path must be absolute")
		}
		if req.Prefix == "" || !filepath.IsAbs(req.Prefix) {
			return errors.New("nginx -t prefix must be an absolute path")
		}
		return r.run(ctx, "nginx -t", "-t", "-c", req.ConfigPath, "-p", req.Prefix)
	}

	if err := validateModuleFile(r.modulePath); err != nil {
		return err
	}
	if err := validateWrapperPath("nginx -t config path", req.ConfigPath); err != nil {
		return err
	}
	if err := validateWrapperPath("nginx -t prefix", req.Prefix); err != nil {
		return err
	}
	if err := rejectSymlinkComponents("nginx -t prefix", req.Prefix); err != nil {
		return err
	}
	prefixInfo, err := os.Lstat(req.Prefix)
	if err != nil {
		return fmt.Errorf("inspect nginx -t prefix: %w", err)
	}
	if prefixInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("nginx -t prefix must not be a symbolic link")
	}
	if !prefixInfo.IsDir() {
		return errors.New("nginx -t prefix must be a directory")
	}
	if _, err := requireRegularNoSymlink("nginx -t config", req.ConfigPath); err != nil {
		return err
	}
	hasSiteConfigs := false
	if req.SiteConfigDir != "" {
		if err := validateWrapperPath("nginx -t site config dir", req.SiteConfigDir); err != nil {
			return err
		}
		if err := rejectSymlinkComponents("nginx -t site config dir", req.SiteConfigDir); err != nil {
			return err
		}
		var err error
		hasSiteConfigs, err = directoryHasConfFiles(req.SiteConfigDir)
		if err != nil {
			return fmt.Errorf("inspect nginx -t site config dir: %w", err)
		}
	}

	if err := ensureWrapperTempDirs("nginx -t prefix", req.Prefix); err != nil {
		return err
	}

	wrapperPath := filepath.Join(req.Prefix, "nginx-test.conf")
	errorLogPath := filepath.Join(req.Prefix, "error.log")
	wrapper, err := renderNginxWrapper(
		r.modulePath,
		req.ConfigPath,
		filepath.Join(req.Prefix, "nginx.pid"),
		errorLogPath,
		req.Prefix,
		r.workerProcesses,
		r.workerConnections,
		siteConfigDirIfPresent(req.SiteConfigDir, hasSiteConfigs),
	)
	if err != nil {
		return err
	}
	if err := rejectSymlinkComponents("nginx -t wrapper", wrapperPath); err != nil {
		return err
	}
	if _, err := os.Lstat(wrapperPath); err == nil {
		return fmt.Errorf("nginx -t wrapper already exists: %s", wrapperPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect nginx -t wrapper: %w", err)
	}
	if err := writeExclusiveFile(wrapperPath, wrapper); err != nil {
		return fmt.Errorf("write nginx -t wrapper: %w", err)
	}
	defer func() {
		_ = os.Remove(wrapperPath)
		_ = os.Remove(errorLogPath)
	}()

	return r.run(ctx, "nginx -t", "-t", "-c", wrapperPath, "-p", req.Prefix)
}

// Reload sends the NGINX reload signal. When a dynamic module is configured it
// first ensures the persistent main wrapper points at active.conf, then runs
// `nginx -s reload` with that wrapper and prefix.
func (r *ExecRunner) Reload(ctx context.Context) error {
	if r.modulePath == "" {
		return r.run(ctx, "nginx reload", "-s", "reload", "-p", r.nginxRoot)
	}

	if err := validateModuleFile(r.modulePath); err != nil {
		return err
	}
	if _, err := requireRegularNoSymlink("active.conf", r.activeConfigPath); err != nil {
		return err
	}
	if err := ensureRealDir("nginx root", r.nginxRoot, nginxWrapperDirMode); err != nil {
		return err
	}
	if err := ensureWrapperTempDirs("nginx temp root", r.tempRoot); err != nil {
		return err
	}
	if err := ensureRealDir(
		"nginx main config directory",
		filepath.Dir(r.mainConfigPath),
		nginxWrapperDirMode,
	); err != nil {
		return err
	}
	hasSiteConfigs, err := directoryHasConfFiles(r.siteConfigDir)
	if err != nil {
		return fmt.Errorf("inspect nginx sites directory: %w", err)
	}

	wrapper, err := renderNginxWrapper(
		r.modulePath,
		r.activeConfigPath,
		filepath.Join(r.nginxRoot, "nginx.pid"),
		filepath.Join(r.nginxRoot, "error.log"),
		r.tempRoot,
		r.workerProcesses,
		r.workerConnections,
		siteConfigDirIfPresent(r.siteConfigDir, hasSiteConfigs),
	)
	if err != nil {
		return err
	}
	if err := writeWrapperAtomic(r.mainConfigPath, wrapper); err != nil {
		return fmt.Errorf("write persistent nginx wrapper: %w", err)
	}
	return r.run(
		ctx,
		"nginx reload",
		"-s",
		"reload",
		"-c",
		r.mainConfigPath,
		"-p",
		r.nginxRoot,
	)
}

// StatusReader returns the loopback status reader used to confirm observed
// state after reload.
func (r *ExecRunner) StatusReader() StatusReader {
	return r.statusReader
}

func (r *ExecRunner) run(ctx context.Context, operation string, args ...string) error {
	cmd := exec.CommandContext(ctx, r.nginxBinary, args...)
	output := &limitedBuffer{limit: maxRunnerOutputBytes}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Run(); err != nil {
		if text := strings.TrimSpace(output.String()); text != "" {
			return fmt.Errorf("%s failed: %w: %s", operation, err, text)
		}
		return fmt.Errorf("%s failed: %w", operation, err)
	}
	return nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return original, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.buf.Write(p)
	return original, nil
}

func (b *limitedBuffer) String() string {
	if b.truncated {
		return b.buf.String() + " (truncated)"
	}
	return b.buf.String()
}
