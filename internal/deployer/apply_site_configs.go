package deployer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func stageSiteConfigs(
	root string,
	files []ConfigFileInstall,
	stagedDir string,
) error {
	for index, entry := range files {
		field := fmt.Sprintf("config_files[%d]", index)
		dstPath := filepath.Join(stagedDir, entry.Name)
		if err := stageArtifact(
			root,
			field,
			entry.Path,
			dstPath,
			defaultMaxConfigBytes,
			entry.SHA256,
		); err != nil {
			return err
		}
		info, err := os.Lstat(dstPath)
		if err != nil {
			return fmt.Errorf("inspect staged %s: %w", field, err)
		}
		if info.Size() != entry.SizeBytes {
			return fmt.Errorf(
				"%s size %d does not match declared size %d",
				field,
				info.Size(),
				entry.SizeBytes,
			)
		}
	}
	return nil
}

func readSiteConfigStates(
	sitesDir string,
	maxBytes int64,
) ([]siteConfigState, error) {
	if sitesDir == "" {
		return nil, nil
	}
	dirInfo, err := os.Lstat(sitesDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect previous nginx sites directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("previous nginx sites directory: %w", errArtifactSymlink)
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("previous nginx sites directory: %w", errArtifactNotRegular)
	}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return nil, fmt.Errorf("list previous nginx sites: %w", err)
	}
	total := int64(0)
	states := make([]siteConfigState, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".conf") {
			continue
		}
		path := filepath.Join(sitesDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("inspect previous site config %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("previous site config %q: %w", name, errArtifactSymlink)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("previous site config %q: %w", name, errArtifactNotRegular)
		}
		if info.Size() > maxBytes {
			return nil, fmt.Errorf("previous site config %q: %w", name, errArtifactTooLarge)
		}
		total += info.Size()
		if total > maxConfigBundleBytes {
			return nil, fmt.Errorf("previous site configs: %w", errArtifactTooLarge)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read previous site config %q: %w", name, err)
		}
		mode := info.Mode().Perm()
		if mode == 0 {
			mode = artifactFileMode
		}
		states = append(states, siteConfigState{name: name, data: data, mode: mode})
	}
	return states, nil
}

// syncSiteConfigs reconciles sitesDir with names: stale configs are removed,
// then each remaining entry is checked and written by write.
func syncSiteConfigs(
	sitesDir string,
	names []string,
	action string,
	write func(name string) error,
) error {
	desired := make(map[string]struct{}, len(names))
	for _, name := range names {
		desired[name] = struct{}{}
	}
	if err := ensureRealDir("nginx sites directory", sitesDir, installDirMode); err != nil {
		return err
	}
	if err := removeStaleSiteConfigs(sitesDir, desired); err != nil {
		return err
	}
	if len(names) == 0 {
		return syncDir(sitesDir)
	}
	for _, name := range names {
		path := filepath.Join(sitesDir, name)
		if info, err := os.Lstat(path); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%s site config %q: %w", action, name, errArtifactSymlink)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("%s site config %q: %w", action, name, errArtifactNotRegular)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect %s site config %q: %w", action, name, err)
		}
		if err := write(name); err != nil {
			return err
		}
	}
	return syncDir(sitesDir)
}

func installLiveSiteConfigs(
	sitesDir string,
	stagedDir string,
	files []ConfigFileInstall,
) error {
	names := make([]string, 0, len(files))
	for _, entry := range files {
		names = append(names, entry.Name)
	}
	byName := make(map[string]ConfigFileInstall, len(files))
	for _, entry := range files {
		byName[entry.Name] = entry
	}
	return syncSiteConfigs(sitesDir, names, "live", func(name string) error {
		entry := byName[name]
		return replaceFileAtomic(
			filepath.Join(stagedDir, name),
			filepath.Join(sitesDir, name),
			entry.SHA256,
			artifactFileMode,
		)
	})
}

func removeStaleSiteConfigs(
	sitesDir string,
	desired map[string]struct{},
) error {
	info, err := os.Lstat(sitesDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect nginx sites directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("nginx sites directory: %w", errArtifactSymlink)
	}
	if !info.IsDir() {
		return fmt.Errorf("nginx sites directory: %w", errArtifactNotRegular)
	}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return fmt.Errorf("list nginx sites directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".conf") {
			continue
		}
		if _, ok := desired[name]; ok {
			continue
		}
		path := filepath.Join(sitesDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect stale site config %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("stale site config %q: %w", name, errArtifactSymlink)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("stale site config %q: %w", name, errArtifactNotRegular)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove stale site config %q: %w", name, err)
		}
	}
	return nil
}

func restoreLiveSiteConfigs(
	sitesDir string,
	desired []siteConfigState,
) error {
	names := make([]string, 0, len(desired))
	byName := make(map[string]siteConfigState, len(desired))
	for _, site := range desired {
		names = append(names, site.name)
		byName[site.name] = site
	}
	return syncSiteConfigs(sitesDir, names, "restore", func(name string) error {
		site := byName[name]
		return writeFileAtomic(filepath.Join(sitesDir, name), site.data, site.mode)
	})
}
