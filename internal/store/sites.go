package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Site is the stable identity of one protected site. Runtime behavior lives in
// the site's immutable config revisions; ActiveRevision points at the revision
// whose configuration is currently active.
type Site struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	ActiveRevision int    `json:"active_revision"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

// SiteRevision is one immutable complete site configuration.
type SiteRevision struct {
	SiteID     string `json:"site_id"`
	Revision   int    `json:"revision"`
	ConfigJSON string `json:"-"`
	SHA256     string `json:"sha256"`
	CreatedAt  string `json:"created_at"`
}

// ActiveSite bundles a site identity with its active config revision.
type ActiveSite struct {
	Site     Site
	Revision SiteRevision
}

const (
	siteColumns         = "id, name, active_revision, created_at, updated_at"
	siteRevisionColumns = "site_id, revision, config_json, sha256, created_at"
	activeSiteColumns   = "s.id, s.name, s.active_revision, s.created_at, s.updated_at, " +
		"r.site_id, r.revision, r.config_json, r.sha256, r.created_at"
)

func scanSite(row rowScanner) (Site, error) {
	var site Site
	err := row.Scan(
		&site.ID,
		&site.Name,
		&site.ActiveRevision,
		&site.CreatedAt,
		&site.UpdatedAt,
	)
	return site, err
}

func scanSiteRevision(row rowScanner) (SiteRevision, error) {
	var revision SiteRevision
	err := row.Scan(
		&revision.SiteID,
		&revision.Revision,
		&revision.ConfigJSON,
		&revision.SHA256,
		&revision.CreatedAt,
	)
	return revision, err
}

func scanActiveSite(row rowScanner) (ActiveSite, error) {
	var item ActiveSite
	err := row.Scan(
		&item.Site.ID,
		&item.Site.Name,
		&item.Site.ActiveRevision,
		&item.Site.CreatedAt,
		&item.Site.UpdatedAt,
		&item.Revision.SiteID,
		&item.Revision.Revision,
		&item.Revision.ConfigJSON,
		&item.Revision.SHA256,
		&item.Revision.CreatedAt,
	)
	return item, err
}

// CreateSiteWithRevision inserts a new site together with its first immutable
// config revision and marks that revision active. It is called only after the
// candidate configuration has been confirmed active by the deployer.
func (s *Store) CreateSiteWithRevision(
	ctx context.Context,
	site Site,
	configJSON string,
	sha256Hex string,
	createdAt string,
	apply *ApplyRecord,
) (Site, SiteRevision, error) {
	if strings.TrimSpace(site.ID) == "" {
		return Site{}, SiteRevision{}, fmt.Errorf("%w: site id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(site.Name) == "" {
		return Site{}, SiteRevision{}, fmt.Errorf("%w: site name is required", ErrInvalidInput)
	}
	if configJSON == "" {
		return Site{}, SiteRevision{}, fmt.Errorf("%w: config JSON is required", ErrInvalidInput)
	}
	actualHash, err := resolveDocumentHash(
		configJSON,
		sha256Hex,
		"sha256 does not match config JSON",
	)
	if err != nil {
		return Site{}, SiteRevision{}, err
	}
	if createdAt == "" {
		createdAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(createdAt)
		if err != nil {
			return Site{}, SiteRevision{}, err
		}
		createdAt = normalized
	}
	site.ActiveRevision = 1
	site.CreatedAt = createdAt
	site.UpdatedAt = createdAt
	revision := SiteRevision{
		SiteID:     site.ID,
		Revision:   1,
		ConfigJSON: configJSON,
		SHA256:     actualHash,
		CreatedAt:  createdAt,
	}
	err = s.withTx(ctx, "site create", apply, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO sites (id, name, active_revision, created_at, updated_at)
			VALUES (?, ?, 1, ?, ?)
		`, site.ID, site.Name, createdAt, createdAt); err != nil {
			if isUniqueViolation(err) {
				return fmt.Errorf("%w: site id or name already exists", ErrConflict)
			}
			return fmt.Errorf("insert site: %w", err)
		}
		return insertSiteRevision(ctx, tx, revision)
	})
	if err != nil {
		return Site{}, SiteRevision{}, err
	}
	return site, revision, nil
}

// GetSite returns one site or ErrNotFound.
func (s *Store) GetSite(ctx context.Context, id string) (Site, error) {
	return getSite(ctx, s.db, id)
}

// GetSiteByName returns one site by unique name or ErrNotFound.
func (s *Store) GetSiteByName(ctx context.Context, name string) (Site, error) {
	site, err := scanSite(s.db.QueryRowContext(ctx, `
		SELECT `+siteColumns+`
		FROM sites
		WHERE name = ?
	`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Site{}, fmt.Errorf("%w: site name %q", ErrNotFound, name)
	}
	if err != nil {
		return Site{}, fmt.Errorf("get site by name: %w", err)
	}
	return site, nil
}

// ListSites returns all sites in stable creation order.
func (s *Store) ListSites(ctx context.Context) ([]Site, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+siteColumns+`
		FROM sites
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list sites: %w", err)
	}
	defer rows.Close()

	sites := make([]Site, 0)
	for rows.Next() {
		site, err := scanSite(rows)
		if err != nil {
			return nil, fmt.Errorf("scan site: %w", err)
		}
		sites = append(sites, site)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list sites: %w", err)
	}
	return sites, nil
}

// ListSiteRevisions returns every immutable config revision for a site in
// ascending revision order.
func (s *Store) ListSiteRevisions(ctx context.Context, siteID string) ([]SiteRevision, error) {
	if err := requireSite(ctx, s.db, siteID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+siteRevisionColumns+`
		FROM site_config_revisions
		WHERE site_id = ?
		ORDER BY revision ASC
	`, siteID)
	if err != nil {
		return nil, fmt.Errorf("list site revisions: %w", err)
	}
	defer rows.Close()

	revisions := make([]SiteRevision, 0)
	for rows.Next() {
		revision, err := scanSiteRevision(rows)
		if err != nil {
			return nil, fmt.Errorf("scan site revision: %w", err)
		}
		revisions = append(revisions, revision)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list site revisions: %w", err)
	}
	return revisions, nil
}

// GetSiteRevision returns one immutable config revision for a site.
func (s *Store) GetSiteRevision(
	ctx context.Context,
	siteID string,
	revision int,
) (SiteRevision, error) {
	if revision < 1 {
		return SiteRevision{}, fmt.Errorf(
			"%w: site revision must be at least 1",
			ErrInvalidInput,
		)
	}
	return getSiteRevision(ctx, s.db, siteID, revision)
}

// ListActiveSiteConfigs returns every site whose active revision is set,
// ordered by site ID so global composition is deterministic.
func (s *Store) ListActiveSiteConfigs(ctx context.Context) ([]ActiveSite, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+activeSiteColumns+`
		FROM sites s
		JOIN site_config_revisions r
		  ON r.site_id = s.id AND r.revision = s.active_revision
		WHERE s.active_revision >= 1
		ORDER BY s.id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list active site configs: %w", err)
	}
	defer rows.Close()

	active := make([]ActiveSite, 0)
	for rows.Next() {
		item, err := scanActiveSite(rows)
		if err != nil {
			return nil, fmt.Errorf("scan active site config: %w", err)
		}
		active = append(active, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list active site configs: %w", err)
	}
	return active, nil
}

// SaveSiteRevision appends a new immutable config revision and moves the
// site's active revision to it in one transaction. expectedActiveRevision must
// match the current active revision, preventing a stale save from overwriting
// a concurrent change. An empty name keeps the current site name; a non-empty
// name renames the site in the same transaction.
func (s *Store) SaveSiteRevision(
	ctx context.Context,
	siteID string,
	expectedActiveRevision int,
	name string,
	configJSON string,
	sha256Hex string,
	createdAt string,
	apply *ApplyRecord,
) (Site, SiteRevision, error) {
	if name != "" && strings.TrimSpace(name) == "" {
		return Site{}, SiteRevision{}, fmt.Errorf("%w: site name is required", ErrInvalidInput)
	}
	if configJSON == "" {
		return Site{}, SiteRevision{}, fmt.Errorf("%w: config JSON is required", ErrInvalidInput)
	}
	actualHash, err := resolveDocumentHash(
		configJSON,
		sha256Hex,
		"sha256 does not match config JSON",
	)
	if err != nil {
		return Site{}, SiteRevision{}, err
	}
	if createdAt == "" {
		createdAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(createdAt)
		if err != nil {
			return Site{}, SiteRevision{}, err
		}
		createdAt = normalized
	}
	var site Site
	var revision SiteRevision
	err = s.withTx(ctx, "site revision save", apply, func(tx *sql.Tx) error {
		current, err := getSite(ctx, tx, siteID)
		if err != nil {
			return err
		}
		if current.ActiveRevision != expectedActiveRevision {
			return fmt.Errorf(
				"%w: site %q active revision is %d, expected %d",
				ErrVersionConflict,
				siteID,
				current.ActiveRevision,
				expectedActiveRevision,
			)
		}
		var nextRevision int
		if err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(MAX(revision), 0) + 1
			FROM site_config_revisions
			WHERE site_id = ?
		`, siteID).Scan(&nextRevision); err != nil {
			return fmt.Errorf("read next site revision: %w", err)
		}
		revision = SiteRevision{
			SiteID:     siteID,
			Revision:   nextRevision,
			ConfigJSON: configJSON,
			SHA256:     actualHash,
			CreatedAt:  createdAt,
		}
		if err := insertSiteRevision(ctx, tx, revision); err != nil {
			return err
		}
		nextName := current.Name
		if name != "" {
			nextName = name
		}
		result, err := tx.ExecContext(ctx, `
			UPDATE sites
			SET name = ?, active_revision = ?, updated_at = ?
			WHERE id = ? AND active_revision = ?
		`, nextName, nextRevision, createdAt, siteID, expectedActiveRevision)
		if err != nil {
			if isUniqueViolation(err) {
				return fmt.Errorf("%w: site name %q already exists", ErrConflict, nextName)
			}
			return fmt.Errorf("update site active revision: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read site update count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf(
				"%w: site %q changed while saving",
				ErrVersionConflict,
				siteID,
			)
		}
		site = current
		site.Name = nextName
		site.ActiveRevision = nextRevision
		site.UpdatedAt = createdAt
		return nil
	})
	if err != nil {
		return Site{}, SiteRevision{}, err
	}
	return site, revision, nil
}

// UpdateSiteName changes a site's display name without creating a new config
// revision. expectedActiveRevision guards against concurrent config changes.
func (s *Store) UpdateSiteName(
	ctx context.Context,
	siteID string,
	expectedActiveRevision int,
	name string,
	updatedAt string,
) (Site, error) {
	if strings.TrimSpace(name) == "" {
		return Site{}, fmt.Errorf("%w: site name is required", ErrInvalidInput)
	}
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(updatedAt)
		if err != nil {
			return Site{}, err
		}
		updatedAt = normalized
	}
	var site Site
	err := s.withTx(ctx, "site rename", nil, func(tx *sql.Tx) error {
		current, err := getSite(ctx, tx, siteID)
		if err != nil {
			return err
		}
		if current.ActiveRevision != expectedActiveRevision {
			return fmt.Errorf(
				"%w: site %q active revision is %d, expected %d",
				ErrVersionConflict,
				siteID,
				current.ActiveRevision,
				expectedActiveRevision,
			)
		}
		result, err := tx.ExecContext(ctx, `
			UPDATE sites
			SET name = ?, updated_at = ?
			WHERE id = ? AND active_revision = ?
		`, name, updatedAt, siteID, expectedActiveRevision)
		if err != nil {
			if isUniqueViolation(err) {
				return fmt.Errorf("%w: site name %q already exists", ErrConflict, name)
			}
			return fmt.Errorf("update site name: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read site rename count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: site %q changed while renaming", ErrVersionConflict, siteID)
		}
		site = current
		site.Name = name
		site.UpdatedAt = updatedAt
		return nil
	})
	if err != nil {
		return Site{}, err
	}
	return site, nil
}

// DeleteSite removes a site and, through ON DELETE CASCADE, all of its config
// revisions. Callers invoke it after the deployer confirms the site is no
// longer part of the active runtime configuration.
func (s *Store) DeleteSite(
	ctx context.Context,
	siteID string,
	expectedActiveRevision int,
) error {
	return s.DeleteSiteWithApply(ctx, siteID, expectedActiveRevision, nil)
}

// DeleteSiteWithApply deletes a site and optionally records the successful
// runtime apply in the same transaction.
func (s *Store) DeleteSiteWithApply(
	ctx context.Context,
	siteID string,
	expectedActiveRevision int,
	apply *ApplyRecord,
) error {
	return s.withTx(ctx, "site delete", apply, func(tx *sql.Tx) error {
		current, err := getSite(ctx, tx, siteID)
		if err != nil {
			return err
		}
		if current.ActiveRevision != expectedActiveRevision {
			return fmt.Errorf(
				"%w: site %q active revision is %d, expected %d",
				ErrVersionConflict,
				siteID,
				current.ActiveRevision,
				expectedActiveRevision,
			)
		}
		if err := deleteBanRuntimeStatesForSiteTx(ctx, tx, siteID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `
			DELETE FROM sites
			WHERE id = ? AND active_revision = ?
		`, siteID, expectedActiveRevision)
		if err != nil {
			return fmt.Errorf("delete site: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read site delete count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: site %q changed while deleting", ErrVersionConflict, siteID)
		}
		return nil
	})
}

func getSite(ctx context.Context, queryer queryer, id string) (Site, error) {
	site, err := scanSite(queryer.QueryRowContext(ctx, `
		SELECT `+siteColumns+`
		FROM sites
		WHERE id = ?
	`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Site{}, fmt.Errorf("%w: site %q", ErrNotFound, id)
	}
	if err != nil {
		return Site{}, fmt.Errorf("get site: %w", err)
	}
	return site, nil
}

func getSiteRevision(
	ctx context.Context,
	queryer queryer,
	siteID string,
	revision int,
) (SiteRevision, error) {
	out, err := scanSiteRevision(queryer.QueryRowContext(ctx, `
		SELECT `+siteRevisionColumns+`
		FROM site_config_revisions
		WHERE site_id = ? AND revision = ?
	`, siteID, revision))
	if errors.Is(err, sql.ErrNoRows) {
		return SiteRevision{}, fmt.Errorf(
			"%w: site revision %d for site %q",
			ErrNotFound,
			revision,
			siteID,
		)
	}
	if err != nil {
		return SiteRevision{}, fmt.Errorf("get site revision: %w", err)
	}
	return out, nil
}

func insertSiteRevision(ctx context.Context, tx *sql.Tx, revision SiteRevision) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO site_config_revisions (site_id, revision, config_json, sha256, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, revision.SiteID, revision.Revision, revision.ConfigJSON, revision.SHA256, revision.CreatedAt); err != nil {
		return fmt.Errorf("insert site config revision: %w", err)
	}
	return nil
}
