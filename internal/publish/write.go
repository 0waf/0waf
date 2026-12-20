package publish

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/internal/safepath"
	"github.com/0waf/0waf/pkg/pack"
)

const artifactFileMode fs.FileMode = 0o640

// ValidateArtifactRoot checks that root is an absolute, clean, non-root path
// with the characters accepted by the publish artifact contract. It does not
// touch the filesystem.
func ValidateArtifactRoot(root string) (string, error) {
	return validateArtifactPath("artifact_root", root)
}

// EnsureArtifactRoot validates root and creates any missing directories. Every
// existing component must be a real directory, never a symbolic link. The
// returned path is the cleaned absolute root.
//
// Publish preview never calls this function; it is only used immediately before
// WritePlan so a preview remains free of filesystem writes.
func EnsureArtifactRoot(root string) (string, error) {
	cleanRoot, err := ValidateArtifactRoot(root)
	if err != nil {
		return "", err
	}
	if err := mkdirAllNoSymlink(cleanRoot); err != nil {
		return "", err
	}
	info, err := os.Lstat(cleanRoot)
	if err != nil {
		return "", fmt.Errorf("inspect artifact root %q: %w", cleanRoot, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", invalidf("artifact root %q must not be a symbolic link", cleanRoot)
	}
	if !info.IsDir() {
		return "", invalidf("artifact root %q must be a directory", cleanRoot)
	}
	return cleanRoot, nil
}

// Written describes the artifacts created by WritePlan. PackPath is the
// explicit installed pack path from the plan; ConfigPath and ManifestPath are
// content-addressed files under Root.
type Written struct {
	Root           string
	PackPath       string
	ConfigPath     string
	ConfigFiles    []WrittenConfigFile
	ManifestPath   string
	PackSHA256     string
	ConfigSHA256   string
	ManifestSHA256 string
}

// WrittenConfigFile is one content-addressed per-site configuration artifact.
type WrittenConfigFile struct {
	Name      string
	Path      string
	SHA256    string
	SizeBytes int64
}

// WritePlan atomically installs the pack at Plan.PackPath and writes the
// rendered configuration and manifest to content-addressed names directly under
// the artifact root. root must equal Plan.ArtifactRoot, exist as an absolute
// clean directory, and not be a symlink.
//
// Missing pack parent directories are created with mode 0750 only after every
// existing component is checked with Lstat and rejected if it is a symlink or
// not a directory. Existing pack, config, or manifest targets are never
// overwritten. A failure removes files and empty directories created by this
// call.
//
// WritePlan does not install or reload anything. It is intended for a
// caller-owned temporary or staging root.
func WritePlan(root string, plan Plan) (Written, error) {
	written, _, err := writePlan(root, plan, false)
	return written, err
}

// WritePlanReusingIdentical behaves like WritePlan except that an existing
// artifact whose exact bytes already match the plan is reused without being
// rewritten. Existing artifacts with different bytes, symlinks, or wrong file
// types still fail with ErrArtifactExists and are never overwritten. This lets
// rollback recomposition create a fresh apply plan over shared
// content-addressed artifacts without disturbing already-installed files.
//
// The returned newly-created slice contains only paths written by this call, so
// a caller can clean up on a later persistence failure without removing reused
// artifacts.
func WritePlanReusingIdentical(root string, plan Plan) (Written, []string, error) {
	return writePlan(root, plan, true)
}

type artifactTarget struct {
	path string
	data []byte
}

func writePlan(root string, plan Plan, reuseIdentical bool) (Written, []string, error) {
	cleanRoot, err := validateWriteRoot(root)
	if err != nil {
		return Written{}, nil, err
	}
	if err := validatePlan(plan); err != nil {
		return Written{}, nil, err
	}
	if plan.ArtifactRoot != cleanRoot {
		return Written{}, nil, invalidf(
			"write root %q does not match plan artifact root %q",
			cleanRoot,
			plan.ArtifactRoot,
		)
	}

	targets := []artifactTarget{
		{path: plan.PackPath, data: plan.PackBytes},
		{path: filepath.Join(cleanRoot, plan.ConfigName), data: plan.ConfigBytes},
	}
	seenTargets := map[string]struct{}{
		plan.PackPath: {},
		filepath.Join(cleanRoot, plan.ConfigName): {},
	}
	for _, site := range plan.SiteConfigs {
		path := filepath.Join(cleanRoot, site.ArtifactName)
		if _, exists := seenTargets[path]; exists {
			continue
		}
		seenTargets[path] = struct{}{}
		targets = append(targets, artifactTarget{path: path, data: site.Bytes})
	}
	for _, page := range plan.Pages {
		if _, exists := seenTargets[page.Path]; exists {
			continue
		}
		seenTargets[page.Path] = struct{}{}
		targets = append(targets, artifactTarget{path: page.Path, data: page.Bytes})
	}
	targets = append(targets, artifactTarget{
		path: filepath.Join(cleanRoot, plan.ManifestName),
		data: plan.ManifestBytes,
	})

	createdDirs, err := ensurePackParent(cleanRoot, plan.PackPath)
	if err != nil {
		removeDirs(createdDirs)
		return Written{}, nil, err
	}
	if len(plan.Pages) > 0 {
		pageDirs, err := ensurePathComponentsNoSymlink(
			cleanRoot,
			"pages",
			"page parent",
			0o750,
		)
		if err != nil {
			removeDirs(pageDirs)
			removeDirs(createdDirs)
			return Written{}, nil, err
		}
		createdDirs = append(createdDirs, pageDirs...)
	}

	created := make([]string, 0, len(targets))
	cleanup := func() {
		for index := len(created) - 1; index >= 0; index-- {
			path := created[index]
			_ = os.Remove(path)
		}
		removeDirs(createdDirs)
	}

	for _, target := range targets {
		if reuseIdentical {
			exists, err := existingFileMatches(target.path, target.data)
			if err != nil {
				cleanup()
				return Written{}, nil, err
			}
			if exists {
				continue
			}
		}
		if err := writeFileExclusive(target.path, target.data, artifactFileMode); err != nil {
			cleanup()
			return Written{}, nil, err
		}
		created = append(created, target.path)
	}

	written := Written{
		Root:           cleanRoot,
		PackPath:       plan.PackPath,
		ConfigPath:     filepath.Join(cleanRoot, plan.ConfigName),
		ConfigFiles:    make([]WrittenConfigFile, 0, len(plan.SiteConfigs)),
		ManifestPath:   filepath.Join(cleanRoot, plan.ManifestName),
		PackSHA256:     plan.PackSHA256,
		ConfigSHA256:   plan.ConfigSHA256,
		ManifestSHA256: plan.ManifestSHA256,
	}
	for _, site := range plan.SiteConfigs {
		written.ConfigFiles = append(written.ConfigFiles, WrittenConfigFile{
			Name:      site.Name,
			Path:      filepath.Join(cleanRoot, site.ArtifactName),
			SHA256:    site.SHA256,
			SizeBytes: int64(len(site.Bytes)),
		})
	}
	return written, created, nil
}

func existingFileMatches(path string, want []byte) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect artifact target %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %s", ErrArtifactExists, path)
	}
	if info.Size() != int64(len(want)) {
		return false, fmt.Errorf("%w: %s", ErrArtifactExists, path)
	}
	file, err := os.Open(path)
	if err != nil {
		return false, fmt.Errorf("open existing artifact %q: %w", path, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return false, fmt.Errorf("stat existing artifact %q: %w", path, err)
	}
	if !opened.Mode().IsRegular() || opened.Size() != info.Size() {
		return false, fmt.Errorf("%w: %s", ErrArtifactExists, path)
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(len(want))+1))
	if err != nil {
		return false, fmt.Errorf("read existing artifact %q: %w", path, err)
	}
	if !bytes.Equal(data, want) {
		return false, fmt.Errorf("%w: %s", ErrArtifactExists, path)
	}
	return true, nil
}

func validateWriteRoot(root string) (string, error) {
	cleanRoot, err := validateArtifactPath("root", root)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(cleanRoot)
	if err != nil {
		return "", fmt.Errorf("inspect write root %q: %w", cleanRoot, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", invalidf("write root %q must not be a symbolic link", cleanRoot)
	}
	if !info.IsDir() {
		return "", invalidf("write root %q must be a directory", cleanRoot)
	}
	return cleanRoot, nil
}

func mkdirAllNoSymlink(path string) error {
	volume := filepath.VolumeName(path)
	root := volume + string(os.PathSeparator)
	if volume == "" {
		root = string(os.PathSeparator)
	}
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return fmt.Errorf("%w: artifact root %q: %w", ErrInvalidInput, path, err)
	}
	if relative == "." {
		return nil
	}
	_, err = ensurePathComponentsNoSymlink(root, relative, "artifact root", 0o750)
	return err
}

func ensurePackParent(root, packPath string) ([]string, error) {
	parent := filepath.Dir(packPath)
	relative, err := filepath.Rel(root, parent)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: pack parent %q: %w",
			ErrInvalidInput,
			parent,
			ErrPathOutsideRoot,
		)
	}
	if relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf(
			"%w: pack parent %q: %w",
			ErrInvalidInput,
			parent,
			ErrPathOutsideRoot,
		)
	}
	if relative == "." {
		return nil, nil
	}
	return ensurePathComponentsNoSymlink(root, relative, "pack parent", 0o750)
}

func ensurePathComponentsNoSymlink(
	root string,
	relative string,
	label string,
	mode fs.FileMode,
) ([]string, error) {
	created, err := safepath.EnsureRealDirs(filepath.Join(root, relative), mode)
	if err != nil {
		switch {
		case errors.Is(err, safepath.ErrSymlink):
			return created, invalidf("%s must not contain a symbolic link: %v", label, err)
		case errors.Is(err, safepath.ErrNotDir):
			return created, invalidf("%s component must be a directory: %v", label, err)
		default:
			return created, fmt.Errorf("%s: %w", label, err)
		}
	}
	return created, nil
}

func removeDirs(dirs []string) {
	for index := len(dirs) - 1; index >= 0; index-- {
		_ = os.Remove(dirs[index])
	}
}

func validatePlan(plan Plan) error {
	if plan.Site.ID == "" && len(plan.Manifest.SiteIDs) > 0 {
		return invalidf("plan site id is empty")
	}
	if _, _, err := validateArtifactLocation(plan.ArtifactRoot, plan.PackPath); err != nil {
		return err
	}
	if plan.PackFormatVersion != pack.FormatVersionV2 {
		return invalidf(
			"plan pack format version is %d, want %d",
			plan.PackFormatVersion,
			pack.FormatVersionV2,
		)
	}
	if len(plan.PackBytes) == 0 {
		return invalidf("plan pack bytes are empty")
	}
	if len(plan.ConfigBytes) == 0 {
		return invalidf("plan config bytes are empty")
	}
	if len(plan.ManifestBytes) == 0 {
		return invalidf("plan manifest bytes are empty")
	}

	if got := digest(plan.PackBytes); got != plan.PackSHA256 {
		return invalidf("plan pack sha256 is %q, computed %q", plan.PackSHA256, got)
	}
	nginxFiles, err := validatePlanSiteConfigs(plan)
	if err != nil {
		return err
	}
	if got := nginxconf.ConfigSHA256(plan.ConfigBytes, nginxFiles); got != plan.ConfigSHA256 {
		return invalidf("plan config sha256 is %q, computed %q", plan.ConfigSHA256, got)
	}
	totalPageBytes := 0
	if len(plan.Pages) > 0 {
		if len(plan.Pages) > blockpage.MaxUniquePageFiles {
			return invalidf("plan pages exceed %d unique files", blockpage.MaxUniquePageFiles)
		}
		for index, page := range plan.Pages {
			if err := validatePageArtifact(plan, page, index); err != nil {
				return err
			}
			totalPageBytes += len(page.Bytes)
			if totalPageBytes > blockpage.MaxUniquePageBytes {
				return invalidf("plan pages total size exceeds %d bytes", blockpage.MaxUniquePageBytes)
			}
		}
	}
	if got := digest(plan.ManifestBytes); got != plan.ManifestSHA256 {
		return invalidf(
			"plan manifest sha256 is %q, computed %q",
			plan.ManifestSHA256,
			got,
		)
	}

	if want := contentName(plan.PackSHA256, ".pack"); plan.PackName != want {
		return invalidf("plan pack name is %q, want %q", plan.PackName, want)
	}
	if want := contentName(plan.ConfigSHA256, ".conf"); plan.ConfigName != want {
		return invalidf("plan config name is %q, want %q", plan.ConfigName, want)
	}
	if want := contentName(plan.ManifestSHA256, ".json"); plan.ManifestName != want {
		return invalidf("plan manifest name is %q, want %q", plan.ManifestName, want)
	}
	return validatePlanManifest(plan)
}

func validatePlanManifest(plan Plan) error {
	manifestBytes, err := marshalManifest(plan.Manifest)
	if err != nil {
		return err
	}
	if !bytes.Equal(manifestBytes, plan.ManifestBytes) {
		return invalidf("plan manifest bytes do not match the manifest fields")
	}
	if plan.Manifest.SchemaVersion != PlanSchemaVersion {
		return invalidf(
			"plan manifest schema version is %d, want %d",
			plan.Manifest.SchemaVersion,
			PlanSchemaVersion,
		)
	}
	if err := validateManifestSiteIDs(plan.Manifest.SiteIDs); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	hasPlanSite := len(plan.Manifest.SiteIDs) == 0 && plan.Site.ID == ""
	for _, siteID := range plan.Manifest.SiteIDs {
		if siteID == plan.Site.ID {
			hasPlanSite = true
		}
	}
	if !hasPlanSite {
		return invalidf(
			"plan manifest site ids %v do not include target site %q",
			plan.Manifest.SiteIDs,
			plan.Site.ID,
		)
	}
	if plan.Manifest.PackPath != plan.PackPath {
		return invalidf("plan manifest pack path does not match the plan")
	}
	if plan.Manifest.PackSHA256 != plan.PackSHA256 ||
		plan.Manifest.ConfigSHA256 != plan.ConfigSHA256 {
		return invalidf("plan manifest hashes do not match the plan")
	}
	if plan.Manifest.PackSizeBytes != len(plan.PackBytes) ||
		plan.Manifest.ConfigSizeBytes != len(plan.ConfigBytes) {
		return invalidf("plan manifest sizes do not match the artifacts")
	}
	if len(plan.Manifest.ConfigFiles) != 1+len(plan.SiteConfigs) {
		return invalidf(
			"plan manifest config file count %d does not match %d",
			len(plan.Manifest.ConfigFiles),
			1+len(plan.SiteConfigs),
		)
	}
	activeManifest := plan.Manifest.ConfigFiles[0]
	if activeManifest.Name != "active.conf" ||
		activeManifest.Path != filepath.Join(plan.ArtifactRoot, plan.ConfigName) ||
		activeManifest.SHA256 != digest(plan.ConfigBytes) ||
		activeManifest.SizeBytes != int64(len(plan.ConfigBytes)) {
		return invalidf("plan manifest active.conf entry does not match the plan")
	}
	for index, site := range plan.SiteConfigs {
		entry := plan.Manifest.ConfigFiles[index+1]
		if entry.Name != "sites/"+site.Name ||
			entry.Path != filepath.Join(plan.ArtifactRoot, site.ArtifactName) ||
			entry.SHA256 != site.SHA256 ||
			entry.SizeBytes != int64(len(site.Bytes)) {
			return invalidf(
				"plan manifest config file %d does not match site config %q",
				index+1,
				site.Name,
			)
		}
	}
	return validatePlanReferences(plan)
}

func validatePlanReferences(plan Plan) error {
	allConfig := plan.ConfigBytes
	for _, site := range plan.SiteConfigs {
		allConfig = append(append([]byte(nil), allConfig...), site.Bytes...)
	}
	pagePaths := make(map[string]struct{}, len(plan.Pages))
	for _, page := range plan.Pages {
		pagePaths[page.Path] = struct{}{}
	}
	referencedPages := make(map[string]struct{}, len(plan.Pages))
	for _, site := range plan.SiteConfigs {
		for _, line := range strings.Split(string(site.Bytes), "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "waf_block_page ") {
				continue
			}
			fields := strings.Fields(strings.TrimSuffix(trimmed, ";"))
			if len(fields) != 3 {
				return invalidf(
					"site config %q has malformed waf_block_page directive",
					site.Name,
				)
			}
			if _, ok := pagePaths[fields[2]]; !ok {
				return invalidf(
					"site config %q references unplanned block page %q",
					site.Name,
					fields[2],
				)
			}
			referencedPages[fields[2]] = struct{}{}
		}
	}
	for _, page := range plan.Pages {
		if _, ok := referencedPages[page.Path]; !ok {
			return invalidf("plan block page %q is not referenced by any site", page.Name)
		}
	}
	if err := validateManifestCertificates(plan.Manifest.Certificates); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	for _, entry := range plan.Manifest.Certificates {
		if !bytes.Contains(
			allConfig,
			[]byte("ssl_certificate "+entry.TargetCertificatePath+";"),
		) {
			return invalidf(
				"plan configuration does not reference certificate target %q",
				entry.TargetCertificatePath,
			)
		}
		if !bytes.Contains(
			allConfig,
			[]byte("ssl_certificate_key "+entry.TargetKeyPath+";"),
		) {
			return invalidf(
				"plan configuration does not reference certificate key target %q",
				entry.TargetKeyPath,
			)
		}
	}
	if !bytes.Contains(plan.ConfigBytes, []byte("waf_pack "+plan.PackPath+";")) {
		return invalidf(
			"plan configuration does not reference the installed pack path %q",
			plan.PackPath,
		)
	}
	return nil
}

func validatePlanSiteConfigs(plan Plan) ([]nginxconf.ConfigFile, error) {
	nginxFiles := make([]nginxconf.ConfigFile, 0, len(plan.SiteConfigs))
	for index, site := range plan.SiteConfigs {
		configFile := nginxconf.ConfigFile{
			Name:   site.Name,
			SiteID: site.SiteID,
			Body:   site.Bytes,
		}
		if err := nginxconf.ValidateConfigFile(configFile); err != nil {
			return nil, fmt.Errorf("%w: plan site configs[%d]: %w", ErrInvalidInput, index, err)
		}
		if index > 0 && plan.SiteConfigs[index-1].Name >= site.Name {
			return nil, invalidf("plan site configs must be sorted by unique file name")
		}
		if got := digest(site.Bytes); got != site.SHA256 {
			return nil, invalidf(
				"plan site config %q sha256 is %q, computed %q",
				site.Name,
				site.SHA256,
				got,
			)
		}
		if want := contentName(site.SHA256, ".conf"); site.ArtifactName != want {
			return nil, invalidf(
				"plan site config %q artifact name is %q, want %q",
				site.Name,
				site.ArtifactName,
				want,
			)
		}
		nginxFiles = append(nginxFiles, configFile)
	}
	return nginxFiles, nil
}

func writeFileExclusive(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%w: %s", ErrArtifactExists, path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect artifact target %q: %w", path, err)
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary artifact for %q: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set mode on temporary artifact for %q: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary artifact for %q: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary artifact for %q: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary artifact for %q: %w", path, err)
	}

	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s", ErrArtifactExists, path)
		}
		return fmt.Errorf("install artifact %q: %w", path, err)
	}
	return nil
}
