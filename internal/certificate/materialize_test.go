package certificate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMaterializePermissionsContentAndIdempotency(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	root := filepath.Join(parent, "certs")
	certPEM := []byte("-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----\n")
	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\nKEYDATA\n-----END PRIVATE KEY-----\n")

	materialized, err := Materialize(root, "cert_abc", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if materialized.Dir != filepath.Join(root, "cert_abc") ||
		materialized.CertificatePath != filepath.Join(root, "cert_abc", "fullchain.pem") ||
		materialized.KeyPath != filepath.Join(root, "cert_abc", "key.pem") {
		t.Fatalf("materialized paths = %+v", materialized)
	}
	certSum := sha256.Sum256(certPEM)
	keySum := sha256.Sum256(keyPEM)
	if materialized.CertificateSHA256 != hex.EncodeToString(certSum[:]) ||
		materialized.KeySHA256 != hex.EncodeToString(keySum[:]) {
		t.Fatalf("materialized hashes = %+v", materialized)
	}

	assertMode(t, root, 0o750)
	assertMode(t, materialized.Dir, 0o750)
	assertMode(t, materialized.CertificatePath, 0o644)
	assertMode(t, materialized.KeyPath, 0o600)

	gotCert, err := os.ReadFile(materialized.CertificatePath)
	if err != nil {
		t.Fatalf("read fullchain: %v", err)
	}
	if !bytes.Equal(gotCert, certPEM) {
		t.Fatalf("fullchain content = %q", gotCert)
	}
	gotKey, err := os.ReadFile(materialized.KeyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if !bytes.Equal(gotKey, keyPEM) {
		t.Fatalf("key content mismatch")
	}

	// Identical content is accepted without overwriting.
	again, err := Materialize(root, "cert_abc", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("idempotent Materialize: %v", err)
	}
	if again != materialized {
		t.Fatalf("idempotent result = %+v, want %+v", again, materialized)
	}

	// Different content is refused and the existing files stay intact.
	otherKey := []byte("-----BEGIN PRIVATE KEY-----\nDIFFERENT\n-----END PRIVATE KEY-----\n")
	if _, err := Materialize(root, "cert_abc", certPEM, otherKey); !errors.Is(err, ErrMaterializeConflict) {
		t.Fatalf("conflicting Materialize error = %v, want ErrMaterializeConflict", err)
	}
	gotKey, err = os.ReadFile(materialized.KeyPath)
	if err != nil {
		t.Fatalf("read key after conflict: %v", err)
	}
	if !bytes.Equal(gotKey, keyPEM) {
		t.Fatal("conflicting materialization overwrote existing key")
	}
	entries, err := os.ReadDir(materialized.Dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("certificate directory entries = %v, want only key and fullchain", entries)
	}
}

func TestMaterializeRefusesSymlinksAndUnsafePaths(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	certPEM := []byte("cert-pem")
	keyPEM := []byte("key-pem")

	t.Run("symlink root", func(t *testing.T) {
		realRoot := filepath.Join(base, "real-root")
		if err := os.Mkdir(realRoot, 0o750); err != nil {
			t.Fatalf("mkdir real root: %v", err)
		}
		linkRoot := filepath.Join(base, "link-root")
		if err := os.Symlink(realRoot, linkRoot); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		_, err := Materialize(linkRoot, "cert_x", certPEM, keyPEM)
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Materialize through symlink root error = %v, want ErrUnsafePath", err)
		}
		if _, err := os.Stat(filepath.Join(realRoot, "cert_x")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("materialization wrote through symlink root: %v", err)
		}
	})

	t.Run("symlink parent component", func(t *testing.T) {
		realDir := filepath.Join(base, "real-parent")
		if err := os.Mkdir(realDir, 0o750); err != nil {
			t.Fatalf("mkdir real parent: %v", err)
		}
		linkDir := filepath.Join(base, "link-parent")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		_, err := Materialize(filepath.Join(linkDir, "certs"), "cert_x", certPEM, keyPEM)
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Materialize through symlink parent error = %v, want ErrUnsafePath", err)
		}
	})

	t.Run("symlink certificate directory", func(t *testing.T) {
		root := filepath.Join(base, "root-dir-link")
		if err := os.Mkdir(root, 0o750); err != nil {
			t.Fatalf("mkdir root: %v", err)
		}
		target := filepath.Join(base, "target-dir")
		if err := os.Mkdir(target, 0o750); err != nil {
			t.Fatalf("mkdir target: %v", err)
		}
		if err := os.Symlink(target, filepath.Join(root, "cert_x")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := Materialize(root, "cert_x", certPEM, keyPEM); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Materialize symlink cert dir error = %v, want ErrUnsafePath", err)
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			t.Fatalf("ReadDir target: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("materialization wrote into symlink target: %v", entries)
		}
	})

	t.Run("symlink key file", func(t *testing.T) {
		root := filepath.Join(base, "root-file-link")
		if err := os.Mkdir(root, 0o750); err != nil {
			t.Fatalf("mkdir root: %v", err)
		}
		certDir := filepath.Join(root, "cert_x")
		if err := os.Mkdir(certDir, 0o750); err != nil {
			t.Fatalf("mkdir cert dir: %v", err)
		}
		if err := os.Chmod(certDir, 0o750); err != nil {
			t.Fatalf("chmod cert dir: %v", err)
		}
		target := filepath.Join(base, "target-key")
		if err := os.WriteFile(target, keyPEM, 0o600); err != nil {
			t.Fatalf("write target key: %v", err)
		}
		if err := os.WriteFile(filepath.Join(certDir, "fullchain.pem"), certPEM, 0o644); err != nil {
			t.Fatalf("write fullchain: %v", err)
		}
		if err := os.Symlink(target, filepath.Join(certDir, "key.pem")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := Materialize(root, "cert_x", certPEM, keyPEM); !errors.Is(err, ErrMaterializeConflict) {
			t.Fatalf("Materialize symlink key error = %v, want ErrMaterializeConflict", err)
		}
		data, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(data, keyPEM) {
			t.Fatalf("symlink target modified: %q, %v", data, err)
		}
	})

	if _, err := Materialize("", "cert_x", certPEM, keyPEM); err == nil {
		t.Fatal("Materialize accepted empty root")
	}
	for _, invalidRoot := range []string{"relative/certs", "/tmp/../tmp/certs", "/"} {
		if _, err := Materialize(invalidRoot, "cert_x", certPEM, keyPEM); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Materialize(%q) error = %v, want ErrUnsafePath", invalidRoot, err)
		}
	}
	for _, invalidID := range []string{"", ".", "..", "../escape", "cert/x", "cert x"} {
		root := filepath.Join(base, "id-root")
		if _, err := Materialize(root, invalidID, certPEM, keyPEM); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Materialize invalid id %q error = %v, want ErrUnsafePath", invalidID, err)
		}
		if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("Materialize invalid id %q created root: %v", invalidID, err)
		}
	}
}

func TestMaterializeCleansUpPartialFilesOnFailure(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "fresh", "certs")
	certPEM := []byte("cert-pem")
	keyPEM := []byte("key-pem")

	calls := 0
	ops := materializeOps{
		link: func(oldname, newname string) error {
			calls++
			if calls == 2 {
				return errors.New("simulated link failure")
			}
			return os.Link(oldname, newname)
		},
	}
	if _, err := materialize(root, "cert_cleanup", certPEM, keyPEM, ops); err == nil ||
		!strings.Contains(err.Error(), "simulated link failure") {
		t.Fatalf("materialize error = %v, want simulated failure", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "fresh")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("partial directories were not cleaned up: %v", err)
	}

	// Failure while installing the first file also leaves no directories.
	ops.link = func(string, string) error { return errors.New("simulated first failure") }
	if _, err := materialize(root, "cert_cleanup", certPEM, keyPEM, ops); err == nil {
		t.Fatal("materialize succeeded with failing link op")
	}
	if _, err := os.Lstat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("root remained after failed materialization: %v", err)
	}
}

func TestRemoveMaterializedDirSafety(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "certs")
	certPEM := []byte("cert-pem")
	keyPEM := []byte("key-pem")
	materialized, err := Materialize(root, "cert_remove", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	if err := CheckMaterializedRemoval(root, "cert_remove", materialized.Dir); err != nil {
		t.Fatalf("CheckMaterializedRemoval: %v", err)
	}
	if err := RemoveMaterializedDir(root, "cert_remove", materialized.Dir); err != nil {
		t.Fatalf("RemoveMaterializedDir: %v", err)
	}
	if _, err := os.Lstat(materialized.Dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("certificate dir still exists: %v", err)
	}
	if err := RemoveMaterializedDir(root, "cert_remove", materialized.Dir); err != nil {
		t.Fatalf("RemoveMaterializedDir missing dir: %v", err)
	}

	// Extra entries are refused and preserved.
	materialized, err = Materialize(root, "cert_extra", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("Materialize extra: %v", err)
	}
	extraPath := filepath.Join(materialized.Dir, "extra.txt")
	if err := os.WriteFile(extraPath, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write extra: %v", err)
	}
	if err := CheckMaterializedRemoval(root, "cert_extra", materialized.Dir); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("extra entry check error = %v, want ErrUnsafePath", err)
	}
	if err := RemoveMaterializedDir(root, "cert_extra", materialized.Dir); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("extra entry remove error = %v, want ErrUnsafePath", err)
	}
	if _, err := os.Stat(extraPath); err != nil {
		t.Fatalf("extra entry was removed: %v", err)
	}

	// Wrong directory path is refused.
	if err := RemoveMaterializedDir(root, "cert_other", materialized.Dir); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("wrong dir error = %v, want ErrUnsafePath", err)
	}

	// A symlinked certificate directory is refused and its target untouched.
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o750); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	targetFile := filepath.Join(target, "fullchain.pem")
	if err := os.WriteFile(targetFile, certPEM, 0o644); err != nil {
		t.Fatalf("write target file: %v", err)
	}
	linkDir := filepath.Join(root, "cert_link")
	if err := os.Symlink(target, linkDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := CheckMaterializedRemoval(root, "cert_link", linkDir); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink dir check error = %v, want ErrUnsafePath", err)
	}
	if err := RemoveMaterializedDir(root, "cert_link", linkDir); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink dir remove error = %v, want ErrUnsafePath", err)
	}
	if _, err := os.Stat(targetFile); err != nil {
		t.Fatalf("symlink target was modified: %v", err)
	}
}

func TestEnsureMaterializedIdempotentAndRepairs(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "certs")
	certID := "cert_ensure"
	certPEM := []byte("-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----\n")
	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\nKEYDATA\n-----END PRIVATE KEY-----\n")

	materialized, err := EnsureMaterialized(root, certID, certPEM, keyPEM)
	if err != nil {
		t.Fatalf("EnsureMaterialized: %v", err)
	}
	if materialized.Dir != filepath.Join(root, certID) ||
		materialized.CertificatePath != filepath.Join(root, certID, "fullchain.pem") ||
		materialized.KeyPath != filepath.Join(root, certID, "key.pem") {
		t.Fatalf("materialized paths = %+v", materialized)
	}
	assertMode(t, materialized.Dir, 0o750)
	assertMode(t, materialized.CertificatePath, 0o644)
	assertMode(t, materialized.KeyPath, 0o600)

	certInfoBefore, err := os.Stat(materialized.CertificatePath)
	if err != nil {
		t.Fatalf("Stat fullchain: %v", err)
	}
	keyInfoBefore, err := os.Stat(materialized.KeyPath)
	if err != nil {
		t.Fatalf("Stat key: %v", err)
	}

	// A second ensure does not rewrite either file.
	if _, err := EnsureMaterialized(root, certID, certPEM, keyPEM); err != nil {
		t.Fatalf("idempotent EnsureMaterialized: %v", err)
	}
	certInfoAfter, err := os.Stat(materialized.CertificatePath)
	if err != nil {
		t.Fatalf("Stat fullchain after idempotent ensure: %v", err)
	}
	keyInfoAfter, err := os.Stat(materialized.KeyPath)
	if err != nil {
		t.Fatalf("Stat key after idempotent ensure: %v", err)
	}
	if !os.SameFile(certInfoBefore, certInfoAfter) ||
		!os.SameFile(keyInfoBefore, keyInfoAfter) {
		t.Fatal("idempotent ensure rewrote existing files")
	}

	// Missing key is recreated without rewriting fullchain.
	if err := os.Remove(materialized.KeyPath); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	if _, err := EnsureMaterialized(root, certID, certPEM, keyPEM); err != nil {
		t.Fatalf("EnsureMaterialized missing key: %v", err)
	}
	checkFileBytesAndMode(t, materialized.KeyPath, keyPEM, 0o600)
	checkFileBytesAndMode(t, materialized.CertificatePath, certPEM, 0o644)
	certInfoAfter, err = os.Stat(materialized.CertificatePath)
	if err != nil {
		t.Fatalf("Stat fullchain after key repair: %v", err)
	}
	if !os.SameFile(certInfoBefore, certInfoAfter) {
		t.Fatal("key repair rewrote existing fullchain")
	}
	keyInfoBefore, err = os.Stat(materialized.KeyPath)
	if err != nil {
		t.Fatalf("Stat repaired key: %v", err)
	}

	// Missing fullchain is recreated without rewriting key.
	if err := os.Remove(materialized.CertificatePath); err != nil {
		t.Fatalf("remove fullchain: %v", err)
	}
	if _, err := EnsureMaterialized(root, certID, certPEM, keyPEM); err != nil {
		t.Fatalf("EnsureMaterialized missing fullchain: %v", err)
	}
	checkFileBytesAndMode(t, materialized.CertificatePath, certPEM, 0o644)
	checkFileBytesAndMode(t, materialized.KeyPath, keyPEM, 0o600)
	keyInfoAfter, err = os.Stat(materialized.KeyPath)
	if err != nil {
		t.Fatalf("Stat key after fullchain repair: %v", err)
	}
	if !os.SameFile(keyInfoBefore, keyInfoAfter) {
		t.Fatal("fullchain repair rewrote existing key")
	}

	// Missing directory is recreated with both files and required modes.
	if err := os.RemoveAll(materialized.Dir); err != nil {
		t.Fatalf("remove certificate dir: %v", err)
	}
	if _, err := EnsureMaterialized(root, certID, certPEM, keyPEM); err != nil {
		t.Fatalf("EnsureMaterialized missing dir: %v", err)
	}
	assertMode(t, materialized.Dir, 0o750)
	checkFileBytesAndMode(t, materialized.CertificatePath, certPEM, 0o644)
	checkFileBytesAndMode(t, materialized.KeyPath, keyPEM, 0o600)
	entries, err := os.ReadDir(materialized.Dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("certificate directory entries = %v, want 2", entries)
	}
}

func TestEnsureMaterializedConflictsWithoutOverwrite(t *testing.T) {
	t.Parallel()

	certPEM := []byte("-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----\n")
	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\nKEYDATA\n-----END PRIVATE KEY-----\n")
	otherKey := []byte("-----BEGIN PRIVATE KEY-----\nOTHERKEY\n-----END PRIVATE KEY-----\n")

	setup := func(t *testing.T) (string, string, Materialized) {
		t.Helper()
		root := filepath.Join(t.TempDir(), "certs")
		id := "cert_conflict"
		materialized, err := EnsureMaterialized(root, id, certPEM, keyPEM)
		if err != nil {
			t.Fatalf("EnsureMaterialized setup: %v", err)
		}
		return root, id, materialized
	}

	t.Run("different content", func(t *testing.T) {
		root, id, m := setup(t)
		if err := os.WriteFile(m.KeyPath, otherKey, 0o600); err != nil {
			t.Fatalf("write different key: %v", err)
		}
		if _, err := EnsureMaterialized(root, id, certPEM, keyPEM); !errors.Is(err, ErrMaterializeConflict) {
			t.Fatalf("different content error = %v, want ErrMaterializeConflict", err)
		}
		checkFileBytesAndMode(t, m.KeyPath, otherKey, 0o600)
		checkFileBytesAndMode(t, m.CertificatePath, certPEM, 0o644)
	})

	t.Run("wrong file mode", func(t *testing.T) {
		root, id, m := setup(t)
		if err := os.Chmod(m.KeyPath, 0o644); err != nil {
			t.Fatalf("chmod key: %v", err)
		}
		if _, err := EnsureMaterialized(root, id, certPEM, keyPEM); !errors.Is(err, ErrMaterializeConflict) {
			t.Fatalf("wrong mode error = %v, want ErrMaterializeConflict", err)
		}
		assertMode(t, m.KeyPath, 0o644)
		checkFileBytesAndMode(t, m.CertificatePath, certPEM, 0o644)
	})

	t.Run("wrong directory mode", func(t *testing.T) {
		root, id, m := setup(t)
		if err := os.Chmod(m.Dir, 0o700); err != nil {
			t.Fatalf("chmod dir: %v", err)
		}
		if _, err := EnsureMaterialized(root, id, certPEM, keyPEM); !errors.Is(err, ErrMaterializeConflict) {
			t.Fatalf("wrong dir mode error = %v, want ErrMaterializeConflict", err)
		}
		assertMode(t, m.Dir, 0o700)
	})

	t.Run("symlink file", func(t *testing.T) {
		root, id, m := setup(t)
		target := filepath.Join(t.TempDir(), "target-key.pem")
		if err := os.WriteFile(target, otherKey, 0o600); err != nil {
			t.Fatalf("write symlink target: %v", err)
		}
		if err := os.Remove(m.KeyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		if err := os.Symlink(target, m.KeyPath); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := EnsureMaterialized(root, id, certPEM, keyPEM); !errors.Is(err, ErrUnsafePath) ||
			!errors.Is(err, ErrMaterializeConflict) {
			t.Fatalf("symlink error = %v, want ErrUnsafePath and ErrMaterializeConflict", err)
		}
		checkFileBytesAndMode(t, target, otherKey, 0o600)
		checkFileBytesAndMode(t, m.CertificatePath, certPEM, 0o644)
	})

	t.Run("symlink directory", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "certs")
		if err := os.MkdirAll(root, 0o750); err != nil {
			t.Fatalf("mkdir root: %v", err)
		}
		targetDir := filepath.Join(t.TempDir(), "target-dir")
		if err := os.Mkdir(targetDir, 0o750); err != nil {
			t.Fatalf("mkdir target: %v", err)
		}
		if err := os.Symlink(targetDir, filepath.Join(root, "cert_link")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := EnsureMaterialized(root, "cert_link", certPEM, keyPEM); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("symlink dir error = %v, want ErrUnsafePath", err)
		}
		entries, err := os.ReadDir(targetDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("symlink target modified: %v, %v", entries, err)
		}
	})

	t.Run("non-regular file", func(t *testing.T) {
		root, id, m := setup(t)
		if err := os.Remove(m.KeyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		if err := os.Mkdir(m.KeyPath, 0o700); err != nil {
			t.Fatalf("mkdir key path: %v", err)
		}
		if _, err := EnsureMaterialized(root, id, certPEM, keyPEM); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("non-regular file error = %v, want ErrUnsafePath", err)
		}
		if info, err := os.Lstat(m.KeyPath); err != nil || !info.IsDir() {
			t.Fatalf("non-regular entry was modified: %v, %v", info, err)
		}
		checkFileBytesAndMode(t, m.CertificatePath, certPEM, 0o644)
	})

	t.Run("unexpected entry", func(t *testing.T) {
		root, id, m := setup(t)
		extra := filepath.Join(m.Dir, "extra.txt")
		if err := os.WriteFile(extra, []byte("keep"), 0o600); err != nil {
			t.Fatalf("write extra: %v", err)
		}
		if _, err := EnsureMaterialized(root, id, certPEM, keyPEM); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("unexpected entry error = %v, want ErrUnsafePath", err)
		}
		if data, err := os.ReadFile(extra); err != nil || string(data) != "keep" {
			t.Fatalf("unexpected entry modified: %q, %v", data, err)
		}
		checkFileBytesAndMode(t, m.CertificatePath, certPEM, 0o644)
		checkFileBytesAndMode(t, m.KeyPath, keyPEM, 0o600)
	})

	t.Run("missing file does not get created beside conflict", func(t *testing.T) {
		root, id, m := setup(t)
		if err := os.Remove(m.KeyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		if err := os.Chmod(m.CertificatePath, 0o600); err != nil {
			t.Fatalf("chmod fullchain: %v", err)
		}
		if _, err := EnsureMaterialized(root, id, certPEM, keyPEM); !errors.Is(err, ErrMaterializeConflict) {
			t.Fatalf("conflict error = %v, want ErrMaterializeConflict", err)
		}
		if _, err := os.Lstat(m.KeyPath); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("missing key was created despite conflicting fullchain: %v", err)
		}
		assertMode(t, m.CertificatePath, 0o600)
	})
}

func TestEnsureMaterializedCleansUpPartialFilesOnFailure(t *testing.T) {
	t.Parallel()

	certPEM := []byte("cert-pem")
	keyPEM := []byte("key-pem")

	t.Run("new directory", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "fresh", "certs")
		calls := 0
		ops := materializeOps{
			link: func(oldname, newname string) error {
				calls++
				if calls == 2 {
					return errors.New("simulated ensure link failure")
				}
				return os.Link(oldname, newname)
			},
		}
		if _, err := ensureMaterialized(root, "cert_cleanup", certPEM, keyPEM, ops); err == nil ||
			!strings.Contains(err.Error(), "simulated ensure link failure") {
			t.Fatalf("ensure error = %v, want simulated failure", err)
		}
		if _, err := os.Lstat(filepath.Join(base, "fresh")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("partial directories were not cleaned up: %v", err)
		}
	})

	t.Run("existing directory with missing file", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "certs")
		materialized, err := EnsureMaterialized(root, "cert_cleanup", certPEM, keyPEM)
		if err != nil {
			t.Fatalf("EnsureMaterialized setup: %v", err)
		}
		if err := os.Remove(materialized.KeyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		fullchainInfo, err := os.Stat(materialized.CertificatePath)
		if err != nil {
			t.Fatalf("Stat fullchain: %v", err)
		}
		ops := materializeOps{
			link: func(string, string) error { return errors.New("simulated repair failure") },
		}
		if _, err := ensureMaterialized(root, "cert_cleanup", certPEM, keyPEM, ops); err == nil ||
			!strings.Contains(err.Error(), "simulated repair failure") {
			t.Fatalf("ensure error = %v, want simulated failure", err)
		}
		checkFileBytesAndMode(t, materialized.CertificatePath, certPEM, 0o644)
		fullchainAfter, err := os.Stat(materialized.CertificatePath)
		if err != nil || !os.SameFile(fullchainInfo, fullchainAfter) {
			t.Fatalf("existing fullchain changed on failed repair: %v", err)
		}
		if _, err := os.Lstat(materialized.KeyPath); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("partial key left behind: %v", err)
		}
		entries, err := os.ReadDir(materialized.Dir)
		if err != nil || len(entries) != 1 || entries[0].Name() != FullchainFilename {
			t.Fatalf("unexpected entries after failed repair: %v, %v", entries, err)
		}
	})
}

func TestRotateMaterializedReplacementCommitAndRollback(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "certs")
	certID := "cert_rotate"
	oldCert := []byte("old-cert")
	oldKey := []byte("old-key")
	firstCert := []byte("first-cert")
	firstKey := []byte("first-key")
	secondCert := []byte("second-cert")
	secondKey := []byte("second-key")

	if _, err := EnsureMaterialized(root, certID, oldCert, oldKey); err != nil {
		t.Fatalf("EnsureMaterialized setup: %v", err)
	}

	rotation, err := RotateMaterialized(root, certID, firstCert, firstKey)
	if err != nil {
		t.Fatalf("RotateMaterialized: %v", err)
	}
	assertMode(t, rotation.Dir, 0o750)
	checkFileBytesAndMode(t, rotation.CertificatePath, firstCert, 0o644)
	checkFileBytesAndMode(t, rotation.KeyPath, firstKey, 0o600)
	if rotation.Dir != filepath.Join(root, certID) {
		t.Fatalf("rotation dir = %q", rotation.Dir)
	}
	if err := rotation.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	rootEntries, err := os.ReadDir(root)
	if err != nil || len(rootEntries) != 1 || rootEntries[0].Name() != certID {
		t.Fatalf("root entries after commit = %v, %v", rootEntries, err)
	}
	dirEntries, err := os.ReadDir(rotation.Dir)
	if err != nil || len(dirEntries) != 2 {
		t.Fatalf("certificate dir entries after commit = %v, %v", dirEntries, err)
	}

	// Rotate again, then roll back to the previous committed materialization.
	rotation, err = RotateMaterialized(root, certID, secondCert, secondKey)
	if err != nil {
		t.Fatalf("second RotateMaterialized: %v", err)
	}
	checkFileBytesAndMode(t, rotation.CertificatePath, secondCert, 0o644)
	checkFileBytesAndMode(t, rotation.KeyPath, secondKey, 0o600)
	if err := rotation.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	assertMode(t, rotation.Dir, 0o750)
	checkFileBytesAndMode(t, rotation.CertificatePath, firstCert, 0o644)
	checkFileBytesAndMode(t, rotation.KeyPath, firstKey, 0o600)
	rootEntries, err = os.ReadDir(root)
	if err != nil || len(rootEntries) != 1 || rootEntries[0].Name() != certID {
		t.Fatalf("root entries after rollback = %v, %v", rootEntries, err)
	}

	// Rotate when the certificate directory is missing, then roll back.
	if err := RemoveMaterializedDir(root, certID, filepath.Join(root, certID)); err != nil {
		t.Fatalf("RemoveMaterializedDir: %v", err)
	}
	rotation, err = RotateMaterialized(root, certID, oldCert, oldKey)
	if err != nil {
		t.Fatalf("RotateMaterialized missing dir: %v", err)
	}
	if err := rotation.Rollback(); err != nil {
		t.Fatalf("Rollback missing dir rotation: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, certID)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("rollback left directory after missing-dir rotation: %v", err)
	}
}

func TestRotateMaterializedRejectsUnsafeExistingEntries(t *testing.T) {
	t.Parallel()

	oldCert := []byte("old-cert")
	oldKey := []byte("old-key")
	newCert := []byte("new-cert")
	newKey := []byte("new-key")

	setup := func(t *testing.T) (string, string, Materialized) {
		t.Helper()
		root := filepath.Join(t.TempDir(), "certs")
		id := "cert_unsafe_rotate"
		materialized, err := EnsureMaterialized(root, id, oldCert, oldKey)
		if err != nil {
			t.Fatalf("EnsureMaterialized setup: %v", err)
		}
		return root, id, materialized
	}

	t.Run("unexpected entry", func(t *testing.T) {
		root, id, m := setup(t)
		extra := filepath.Join(m.Dir, "extra.txt")
		if err := os.WriteFile(extra, []byte("keep"), 0o600); err != nil {
			t.Fatalf("write extra: %v", err)
		}
		if _, err := RotateMaterialized(root, id, newCert, newKey); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("unexpected entry error = %v, want ErrUnsafePath", err)
		}
		if data, err := os.ReadFile(extra); err != nil || string(data) != "keep" {
			t.Fatalf("unexpected entry modified: %q, %v", data, err)
		}
		checkFileBytesAndMode(t, m.CertificatePath, oldCert, 0o644)
		checkFileBytesAndMode(t, m.KeyPath, oldKey, 0o600)
		assertRootEntriesOnlyCertDir(t, root, id)
	})

	t.Run("symlink key", func(t *testing.T) {
		root, id, m := setup(t)
		target := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(target, []byte("target-key"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if err := os.Remove(m.KeyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		if err := os.Symlink(target, m.KeyPath); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := RotateMaterialized(root, id, newCert, newKey); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("symlink key error = %v, want ErrUnsafePath", err)
		}
		checkFileBytesAndMode(t, target, []byte("target-key"), 0o600)
		checkFileBytesAndMode(t, m.CertificatePath, oldCert, 0o644)
		assertRootEntriesOnlyCertDir(t, root, id)
	})

	t.Run("non-regular key", func(t *testing.T) {
		root, id, m := setup(t)
		if err := os.Remove(m.KeyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		if err := os.Mkdir(m.KeyPath, 0o700); err != nil {
			t.Fatalf("mkdir key path: %v", err)
		}
		if _, err := RotateMaterialized(root, id, newCert, newKey); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("non-regular key error = %v, want ErrUnsafePath", err)
		}
		if info, err := os.Lstat(m.KeyPath); err != nil || !info.IsDir() {
			t.Fatalf("non-regular key modified: %v, %v", info, err)
		}
		checkFileBytesAndMode(t, m.CertificatePath, oldCert, 0o644)
		assertRootEntriesOnlyCertDir(t, root, id)
	})

	t.Run("symlink certificate directory", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "certs")
		if err := os.MkdirAll(root, 0o750); err != nil {
			t.Fatalf("mkdir root: %v", err)
		}
		targetDir := filepath.Join(t.TempDir(), "target-dir")
		if err := os.Mkdir(targetDir, 0o750); err != nil {
			t.Fatalf("mkdir target: %v", err)
		}
		if err := os.Symlink(targetDir, filepath.Join(root, "cert_link")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := RotateMaterialized(root, "cert_link", newCert, newKey); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("symlink dir error = %v, want ErrUnsafePath", err)
		}
		entries, err := os.ReadDir(targetDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("symlink target modified: %v, %v", entries, err)
		}
		assertRootEntriesOnlyCertDir(t, root, "cert_link")
	})
}

func TestRotateMaterializedCleanupOnInjectedFailure(t *testing.T) {
	t.Parallel()

	oldCert := []byte("old-cert")
	oldKey := []byte("old-key")
	newCert := []byte("new-cert")
	newKey := []byte("new-key")

	setup := func(t *testing.T) (string, string, Materialized) {
		t.Helper()
		root := filepath.Join(t.TempDir(), "certs")
		id := "cert_fail_rotate"
		m := Materialized{
			Dir:             filepath.Join(root, id),
			CertificatePath: filepath.Join(root, id, FullchainFilename),
			KeyPath:         filepath.Join(root, id, PrivateKeyFilename),
		}
		if _, err := EnsureMaterialized(root, id, oldCert, oldKey); err != nil {
			t.Fatalf("EnsureMaterialized setup: %v", err)
		}
		return root, id, m
	}

	t.Run("staging link failure", func(t *testing.T) {
		root, id, m := setup(t)
		calls := 0
		ops := materializeOps{
			link: func(oldname, newname string) error {
				calls++
				if calls == 2 {
					return errors.New("simulated staging link failure")
				}
				return os.Link(oldname, newname)
			},
		}
		if _, err := rotateMaterialized(root, id, newCert, newKey, ops); err == nil ||
			!strings.Contains(err.Error(), "simulated staging link failure") {
			t.Fatalf("rotate error = %v, want simulated staging failure", err)
		}
		checkFileBytesAndMode(t, m.CertificatePath, oldCert, 0o644)
		checkFileBytesAndMode(t, m.KeyPath, oldKey, 0o600)
		assertOnlyCertDir(t, root, id)
	})

	t.Run("backup rename failure", func(t *testing.T) {
		root, id, m := setup(t)
		ops := materializeOps{
			rename: func(string, string) error {
				return errors.New("simulated backup rename failure")
			},
		}
		if _, err := rotateMaterialized(root, id, newCert, newKey, ops); err == nil ||
			!strings.Contains(err.Error(), "simulated backup rename failure") {
			t.Fatalf("rotate error = %v, want simulated backup rename failure", err)
		}
		checkFileBytesAndMode(t, m.CertificatePath, oldCert, 0o644)
		checkFileBytesAndMode(t, m.KeyPath, oldKey, 0o600)
		assertOnlyCertDir(t, root, id)
	})

	t.Run("install rename failure restores previous directory", func(t *testing.T) {
		root, id, m := setup(t)
		oldDirInfo, err := os.Stat(m.Dir)
		if err != nil {
			t.Fatalf("Stat old dir: %v", err)
		}
		calls := 0
		ops := materializeOps{
			rename: func(oldname, newname string) error {
				calls++
				if calls == 2 {
					return errors.New("simulated install rename failure")
				}
				return os.Rename(oldname, newname)
			},
		}
		if _, err := rotateMaterialized(root, id, newCert, newKey, ops); err == nil ||
			!strings.Contains(err.Error(), "simulated install rename failure") {
			t.Fatalf("rotate error = %v, want simulated install rename failure", err)
		}
		dirInfoAfter, err := os.Stat(m.Dir)
		if err != nil {
			t.Fatalf("Stat restored dir: %v", err)
		}
		if !os.SameFile(oldDirInfo, dirInfoAfter) {
			t.Fatal("restored directory is not the previous directory")
		}
		checkFileBytesAndMode(t, m.CertificatePath, oldCert, 0o644)
		checkFileBytesAndMode(t, m.KeyPath, oldKey, 0o600)
		assertOnlyCertDir(t, root, id)
	})
}

func TestValidateMaterializedPaths(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "certs")
	id := "cert_path_check"
	dir := filepath.Join(root, id)
	certPath := filepath.Join(dir, FullchainFilename)
	keyPath := filepath.Join(dir, PrivateKeyFilename)

	if err := ValidateMaterializedPaths(root, id, dir, certPath, keyPath); err != nil {
		t.Fatalf("ValidateMaterializedPaths valid paths: %v", err)
	}
	if err := ValidateMaterializedPaths(filepath.Join(t.TempDir(), "other"), id, dir, certPath, keyPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("changed root error = %v, want ErrUnsafePath", err)
	}
	if err := ValidateMaterializedPaths(root, id, dir, filepath.Join(dir, "other.pem"), keyPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("wrong certificate path error = %v, want ErrUnsafePath", err)
	}
	if err := ValidateMaterializedPaths(root, id, dir, certPath, filepath.Join(dir, "other.key")); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("wrong key path error = %v, want ErrUnsafePath", err)
	}
	if err := ValidateMaterializedPaths(root, "cert_other", dir, certPath, keyPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("wrong certificate id error = %v, want ErrUnsafePath", err)
	}
	if err := ValidateMaterializedPaths("relative/certs", id, dir, certPath, keyPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("relative root error = %v, want ErrUnsafePath", err)
	}
}

func assertOnlyCertDir(t *testing.T, root, certID string) {
	t.Helper()
	assertRootEntriesOnlyCertDir(t, root, certID)
	dirEntries, err := os.ReadDir(filepath.Join(root, certID))
	if err != nil {
		t.Fatalf("ReadDir cert dir: %v", err)
	}
	if len(dirEntries) != 2 {
		names := make([]string, 0, len(dirEntries))
		for _, entry := range dirEntries {
			names = append(names, entry.Name())
		}
		t.Fatalf("certificate directory entries = %v, want fullchain.pem and key.pem", names)
	}
}

func assertRootEntriesOnlyCertDir(t *testing.T, root, certID string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", root, err)
	}
	if len(entries) != 1 || entries[0].Name() != certID {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("root entries = %v, want only %q", names, certID)
	}
}

func checkFileBytesAndMode(t *testing.T, path string, want []byte, wantMode fs.FileMode) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("%s content = %q, want %q", path, data, want)
	}
	assertMode(t, path, wantMode)
}

func assertMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("%s is a symlink", path)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %04o, want %04o", path, got, want)
	}
}
