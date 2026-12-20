package publish

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/nginxconf"
)

// PageArtifact is one deduplicated, content-addressed HTML page artifact
// written directly under <ArtifactRoot>/pages/.
type PageArtifact struct {
	Name   string
	Path   string
	SHA256 string
	Bytes  []byte
}

type pageCollector struct {
	artifactRoot string
	rootChecked  bool
	pages        map[string]PageArtifact
	totalBytes   int
}

func newPageCollector(artifactRoot string) *pageCollector {
	return &pageCollector{
		artifactRoot: artifactRoot,
		pages:        make(map[string]PageArtifact),
	}
}

func (c *pageCollector) pathsFor(
	effective map[string]string,
) (*nginxconf.BlockPagePaths, error) {
	if len(effective) == 0 {
		return nil, nil
	}
	if !c.rootChecked {
		if _, err := validateArtifactPath("artifact_root", c.artifactRoot); err != nil {
			return nil, err
		}
		c.rootChecked = true
	}
	paths := &nginxconf.BlockPagePaths{}
	for _, scene := range []string{
		blockpage.SceneDefault,
		blockpage.SceneBan,
		blockpage.SceneCC,
	} {
		html, ok := effective[scene]
		if !ok {
			continue
		}
		if len(html) == 0 || len(html) > blockpage.MaxPageBytes {
			return nil, invalidf(
				"block page scene %q has invalid size %d",
				scene,
				len(html),
			)
		}
		sum := sha256.Sum256([]byte(html))
		hexSum := hex.EncodeToString(sum[:])
		name := contentName("sha256:"+hexSum, ".html")
		rawPath := filepath.Join(c.artifactRoot, "pages", name)
		_, cleanPath, err := validateArtifactLocation(c.artifactRoot, rawPath)
		if err != nil {
			return nil, err
		}
		if existing, exists := c.pages[name]; exists {
			if !bytes.Equal(existing.Bytes, []byte(html)) {
				return nil, invalidf("page hash collision for %q", name)
			}
		} else {
			if len(c.pages) >= blockpage.MaxUniquePageFiles {
				return nil, invalidf(
					"block pages exceed %d unique files",
					blockpage.MaxUniquePageFiles,
				)
			}
			if c.totalBytes+len(html) > blockpage.MaxUniquePageBytes {
				return nil, invalidf(
					"block pages total size exceeds %d bytes",
					blockpage.MaxUniquePageBytes,
				)
			}
			c.pages[name] = PageArtifact{
				Name:   name,
				Path:   cleanPath,
				SHA256: "sha256:" + hexSum,
				Bytes:  []byte(html),
			}
			c.totalBytes += len(html)
		}
		switch scene {
		case blockpage.SceneDefault:
			paths.Default = cleanPath
		case blockpage.SceneBan:
			paths.Ban = cleanPath
		case blockpage.SceneCC:
			paths.CC = cleanPath
		}
	}
	return paths, nil
}

func (c *pageCollector) artifacts() []PageArtifact {
	out := make([]PageArtifact, 0, len(c.pages))
	for _, page := range c.pages {
		out = append(out, page)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func validatePageArtifact(plan Plan, page PageArtifact, index int) error {
	field := fmt.Sprintf("pages[%d]", index)
	if page.Name == "" {
		return invalidf("%s.name must not be empty", field)
	}
	wantName := contentName(digest(page.Bytes), ".html")
	if page.Name != wantName {
		return invalidf(
			"%s.name %q does not match content hash %q",
			field,
			page.Name,
			wantName,
		)
	}
	if index > 0 && plan.Pages[index-1].Name >= page.Name {
		return invalidf("plan pages must be sorted by unique name")
	}
	if page.SHA256 != digest(page.Bytes) {
		return invalidf("%s.sha256 does not match its bytes", field)
	}
	if len(page.Bytes) == 0 || len(page.Bytes) > blockpage.MaxPageBytes {
		return invalidf("%s size %d is outside 1..%d", field, len(page.Bytes), blockpage.MaxPageBytes)
	}
	wantPath := filepath.Join(plan.ArtifactRoot, "pages", page.Name)
	if page.Path != wantPath {
		return invalidf("%s.path %q, want %q", field, page.Path, wantPath)
	}
	return nil
}
