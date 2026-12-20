package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestCertificateAPIKeyStore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if _, err := st.GetCertificateAPIKey(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("initial GetCertificateAPIKey error = %v, want ErrNotFound", err)
	}

	hashOne := strings.Repeat("a", 64)
	hashTwo := strings.Repeat("b", 64)
	if _, err := st.SetCertificateAPIKey(ctx, "not-a-hash", "2026-12-15T10:00:00Z"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid hash error = %v, want ErrInvalidInput", err)
	}
	first, err := st.SetCertificateAPIKey(ctx, hashOne, "2026-12-15T10:00:00Z")
	if err != nil {
		t.Fatalf("SetCertificateAPIKey first: %v", err)
	}
	if first.KeyHash != hashOne || first.UpdatedAt != "2026-12-15T10:00:00.000000000Z" {
		t.Fatalf("first record = %+v", first)
	}
	got, err := st.GetCertificateAPIKey(ctx)
	if err != nil || got != first {
		t.Fatalf("GetCertificateAPIKey = %+v, %v; want %+v", got, err, first)
	}

	second, err := st.SetCertificateAPIKey(ctx, hashTwo, "2026-12-15T10:05:00Z")
	if err != nil {
		t.Fatalf("SetCertificateAPIKey second: %v", err)
	}
	if second.KeyHash != hashTwo || second.UpdatedAt != "2026-12-15T10:05:00.000000000Z" {
		t.Fatalf("second record = %+v", second)
	}
	var count int
	if err := st.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM certificate_api_key").Scan(&count); err != nil {
		t.Fatalf("count certificate_api_key: %v", err)
	}
	if count != 1 {
		t.Fatalf("certificate_api_key rows = %d, want 1", count)
	}

	if err := st.DeleteCertificateAPIKey(ctx); err != nil {
		t.Fatalf("DeleteCertificateAPIKey: %v", err)
	}
	if _, err := st.GetCertificateAPIKey(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCertificateAPIKey after delete error = %v, want ErrNotFound", err)
	}
	if err := st.DeleteCertificateAPIKey(ctx); err != nil {
		t.Fatalf("idempotent DeleteCertificateAPIKey: %v", err)
	}
}
