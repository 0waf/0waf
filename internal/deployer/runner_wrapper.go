package deployer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func renderNginxWrapper(
	modulePath string,
	configPath string,
	pidPath string,
	errorLogPath string,
	tempRoot string,
	workerProcesses int,
	workerConnections int,
	siteConfigDir string,
) ([]byte, error) {
	paths := []struct {
		field string
		value string
	}{
		{field: "nginx module path", value: modulePath},
		{field: "nginx config path", value: configPath},
		{field: "nginx pid path", value: pidPath},
		{field: "nginx error log path", value: errorLogPath},
		{field: "nginx temp root", value: tempRoot},
	}
	for _, candidate := range paths {
		if err := validateWrapperPath(candidate.field, candidate.value); err != nil {
			return nil, err
		}
	}
	if siteConfigDir != "" {
		if err := validateWrapperPath("nginx site config dir", siteConfigDir); err != nil {
			return nil, err
		}
	}
	if workerProcesses < 1 || workerProcesses > 65535 {
		return nil, errors.New("nginx worker processes must be between 1 and 65535")
	}
	if workerConnections < 1 || workerConnections > 1<<20 {
		return nil, errors.New("nginx worker connections must be valid")
	}

	tempDirectives := []struct {
		directive string
		name      string
	}{
		{directive: "client_body_temp_path", name: "client_body_temp"},
		{directive: "proxy_temp_path", name: "proxy_temp"},
		{directive: "fastcgi_temp_path", name: "fastcgi_temp"},
		{directive: "uwsgi_temp_path", name: "uwsgi_temp"},
		{directive: "scgi_temp_path", name: "scgi_temp"},
	}

	var builder strings.Builder
	fmt.Fprintf(&builder, "load_module \"%s\";\n", modulePath)
	fmt.Fprintf(&builder, "worker_processes %d;\n", workerProcesses)
	fmt.Fprintf(&builder, "pid \"%s\";\n", pidPath)
	fmt.Fprintf(&builder, "error_log \"%s\" info;\n", errorLogPath)
	builder.WriteString("events {\n")
	fmt.Fprintf(&builder, "    worker_connections %d;\n", workerConnections)
	builder.WriteString("}\n\nhttp {\n")
	for _, temp := range tempDirectives {
		fmt.Fprintf(
			&builder,
			"    %s \"%s\";\n",
			temp.directive,
			filepath.Join(tempRoot, temp.name),
		)
	}
	builder.WriteString("    client_body_buffer_size 1m;\n")
	builder.WriteString("    access_log off;\n")
	fmt.Fprintf(&builder, "    waf_config_file \"%s\";\n", configPath)
	if siteConfigDir != "" {
		fmt.Fprintf(&builder, "    waf_config_dir \"%s\";\n", siteConfigDir)
	}
	fmt.Fprintf(&builder, "    include \"%s\";\n", configPath)
	if siteConfigDir != "" {
		fmt.Fprintf(&builder, "    include \"%s/*.conf\";\n", siteConfigDir)
	}
	builder.WriteString("}\n")
	if builder.Len() > maxNginxWrapperBytes {
		return nil, fmt.Errorf(
			"nginx wrapper exceeds %d-byte cap (got %d bytes)",
			maxNginxWrapperBytes,
			builder.Len(),
		)
	}
	return []byte(builder.String()), nil
}

func siteConfigDirIfPresent(dir string, present bool) string {
	if !present {
		return ""
	}
	return dir
}

func writeExclusiveFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, nginxWrapperFileMode)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = file.Close()
			_ = os.Remove(path)
		}
	}()
	if err := writeAndCloseFile(file, nginxWrapperFileMode, func(file *os.File) error {
		_, err := file.Write(data)
		return err
	}); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeWrapperAtomic(path string, data []byte) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("nginx main config must not be a symbolic link: %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("nginx main config must be a regular file: %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect nginx main config: %w", err)
	}

	return atomicWriteFileWithCheck(path, nginxWrapperFileMode, func() error {
		if info, err := os.Lstat(path); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("nginx main config must be a regular non-symlink file: %s", path)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect nginx main config: %w", err)
		}
		return nil
	}, func(tmp *os.File) error {
		if _, err := tmp.Write(data); err != nil {
			return fmt.Errorf("write temporary nginx wrapper: %w", err)
		}
		return nil
	})
}
