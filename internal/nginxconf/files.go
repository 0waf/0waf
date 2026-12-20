package nginxconf

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// BundleMagic is the domain separator used by the composite configuration
// digest shared with the NGINX module's waf_config_dir handling.
const BundleMagic = "waf-nginx-config-v1\n"

// ConfigFile is one generated per-site NGINX configuration included inside
// the main wrapper's http block. Name is the basename under nginx/sites/.
type ConfigFile struct {
	Name   string
	SiteID string
	Body   []byte
}

// RenderedFiles is the split NGINX configuration emitted for deployment:
// Active holds the global directives and diagnostics server in active.conf;
// Sites holds one standalone snippet per protected site.
type RenderedFiles struct {
	Active []byte
	Sites  []ConfigFile
}

// RenderFiles validates spec and renders the split configuration: active.conf
// plus one file per site. The bytes are deterministic and contain no
// timestamps or hostnames.
func RenderFiles(spec Spec) (RenderedFiles, error) {
	return renderFilesWithOptions(spec, RenderOptions{})
}

// renderFilesWithOptions is RenderFiles with a configurable aggregate size
// cap applied to active.conf plus every per-site file, including framing.
func renderFilesWithOptions(
	spec Spec,
	options RenderOptions,
) (RenderedFiles, error) {
	maxBytes := effectiveMaxConfigBytes(options)

	prepared, err := prepare(spec)
	if err != nil {
		return RenderedFiles{}, err
	}

	var active strings.Builder
	active.WriteString("    waf_pack ")
	active.WriteString(prepared.packPath)
	active.WriteString(";\n")
	active.WriteString("    waf_metrics_zone waf_metrics 1m;\n")
	writeRuntimeDirectives(&active, prepared.runtime)
	writeConnectionUpgradeMap(&active)
	for _, listener := range prepared.listeners {
		if len(prepared.sitesByListener[listener.id]) == 0 {
			writePlaceholderServer(&active, listener)
		}
	}
	writeDiagnosticsServer(&active, prepared.diagnostics)
	if active.Len() > maxBytes {
		return RenderedFiles{}, renderedSizeError(maxBytes, active.Len())
	}

	sites := make([]ConfigFile, 0, len(prepared.sites))
	total := active.Len()
	for _, site := range prepared.sites {
		body := renderSiteFileBody(site, prepared.listeners)
		total += len(body)
		if total > maxBytes {
			return RenderedFiles{}, renderedSizeError(maxBytes, total)
		}
		sites = append(sites, ConfigFile{
			Name:   site.id + ".conf",
			SiteID: site.id,
			Body:   []byte(body),
		})
	}

	return RenderedFiles{
		Active: []byte(active.String()),
		Sites:  sites,
	}, nil
}

// RenderSiteFile validates and renders the standalone per-site NGINX file for
// one site and the supplied listener definitions. The bytes match the site
// file emitted by RenderFiles.
func RenderSiteFile(site Site, listeners []Listener) ([]byte, error) {
	preparedListeners, listenerByID, err := prepareListeners(listeners)
	if err != nil {
		return nil, err
	}
	preparedSites, _, err := prepareSites([]Site{site}, listenerByID)
	if err != nil {
		return nil, err
	}
	return []byte(renderSiteFileBody(preparedSites[0], preparedListeners)), nil
}

func renderSiteFileBody(site preparedSite, listeners []preparedListener) string {
	var body strings.Builder
	bound := false
	for _, listener := range listeners {
		if siteBindsListener(site, listener.id) {
			bound = true
			break
		}
	}
	if !bound {
		body.WriteString("# site ")
		body.WriteString(site.id)
		body.WriteString(" has no listeners bound\n")
	} else {
		writeUpstream(&body, site.upstream)
	}
	for _, listener := range listeners {
		if !siteBindsListener(site, listener.id) {
			continue
		}
		writeSiteServer(&body, listener, site)
	}
	return body.String()
}

// ConfigSHA256 returns the composite configuration identity reported by the
// NGINX module's /__waf/status endpoint.
//
// With no site files the digest is the SHA-256 of active.conf alone, matching
// the legacy single-file path. With one or more site files it is the SHA-256
// over BundleMagic followed by length-framed entries in sorted order:
// "active.conf" and "sites/<site file name>".
func ConfigSHA256(active []byte, sites []ConfigFile) string {
	if len(sites) == 0 {
		sum := sha256.Sum256(active)
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	sorted := make([]ConfigFile, len(sites))
	copy(sorted, sites)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Name < sorted[j].Name
	})

	hasher := sha256.New()
	_, _ = hasher.Write([]byte(BundleMagic))
	writeBundleEntry(hasher, "active.conf", active)
	for _, site := range sorted {
		writeBundleEntry(hasher, "sites/"+site.Name, site.Body)
	}
	return "sha256:" + hex.EncodeToString(hasher.Sum(nil))
}

// ValidateConfigFile checks one per-site file name and non-empty body.
func ValidateConfigFile(file ConfigFile) error {
	if !strings.HasSuffix(file.Name, ".conf") {
		return errors.New("site config file name must end with .conf")
	}
	siteID := strings.TrimSuffix(file.Name, ".conf")
	if err := validateIdentifier("site config file", siteID); err != nil {
		return err
	}
	if file.SiteID != "" && file.SiteID != siteID {
		return fmt.Errorf(
			"site config file %q does not match site id %q",
			file.Name,
			file.SiteID,
		)
	}
	if len(file.Body) == 0 {
		return fmt.Errorf("site config file %q is empty", file.Name)
	}
	return nil
}

func siteBindsListener(site preparedSite, listenerID string) bool {
	for _, id := range site.listenerIDs {
		if id == listenerID {
			return true
		}
	}
	return false
}

func writeBundleEntry(
	writer interface{ Write([]byte) (int, error) },
	name string,
	data []byte,
) {
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(name)))
	_, _ = writer.Write(prefix[:])
	_, _ = writer.Write([]byte(name))

	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(data)))
	_, _ = writer.Write(length[:])
	_, _ = writer.Write(data)
}
