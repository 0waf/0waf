package deployer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
)

type certApplyFixture struct {
	t               *testing.T
	base            string
	artifacts       string
	installRoot     string
	materializeRoot string
	certID          string
	sourceCertPath  string
	sourceKeyPath   string
	certBytes       []byte
	keyBytes        []byte
	certSHA         string
	keySHA          string
	targetDir       string
	targetCert      string
	targetKey       string
	activePath      string
	req             Request
	runner          *fakeRunner
	applier         *Applier
}

func newCertApplyFixture(t *testing.T) *certApplyFixture {
	t.Helper()

	base := t.TempDir()
	artifacts := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	materializeRoot := filepath.Join(base, "materialized-certs")
	mustMkdir(t, artifacts)

	certID := "cert_apply_deploy"
	certBytes := []byte(
		"-----BEGIN CERTIFICATE-----\nTESTCERT-" + certID +
			"\n-----END CERTIFICATE-----\n",
	)
	keyBytes := []byte(
		"-----BEGIN PRIVATE KEY-----\nTESTKEY-" + certID +
			"\n-----END PRIVATE KEY-----\n",
	)
	sourceDir := filepath.Join(materializeRoot, certID)
	mustMkdir(t, sourceDir)
	if err := os.Chmod(sourceDir, 0o750); err != nil {
		t.Fatalf("chmod source dir: %v", err)
	}
	sourceCertPath := filepath.Join(sourceDir, certificate.FullchainFilename)
	sourceKeyPath := filepath.Join(sourceDir, certificate.PrivateKeyFilename)
	mustWriteFile(t, sourceCertPath, certBytes, 0o644)
	mustWriteFile(t, sourceKeyPath, keyBytes, 0o600)

	targetDir := filepath.Join(installRoot, "certs", certID)
	targetCert := filepath.Join(targetDir, certificate.FullchainFilename)
	targetKey := filepath.Join(targetDir, certificate.PrivateKeyFilename)
	certSHA := sha256ForBytes(certBytes)
	keySHA := sha256ForBytes(keyBytes)

	packBytes := []byte("WAF_PACK-test-pack\n")
	configBytes := []byte(fmt.Sprintf(
		"waf_pack /tmp/test.pack;\nserver {\n    listen 8443 ssl;\n    ssl_certificate %s;\n    ssl_certificate_key %s;\n}\n",
		targetCert,
		targetKey,
	))
	configPath := filepath.Join(artifacts, "config.conf")
	packPath := filepath.Join(artifacts, "pack.pack")
	mustWriteFile(t, configPath, configBytes, 0o600)
	mustWriteFile(t, packPath, packBytes, 0o600)

	req := Request{
		Generation:   7,
		ConfigPath:   configPath,
		ConfigSHA256: sha256ForBytes(configBytes),
		PackPath:     packPath,
		PackID:       sha256ForBytes(packBytes),
		ApplyID:      "apply_cert_apply",
		Certificates: []CertificateInstall{{
			CertificateID:         certID,
			SourceCertificatePath: sourceCertPath,
			SourceKeyPath:         sourceKeyPath,
			TargetCertificatePath: targetCert,
			TargetKeyPath:         targetKey,
			CertificateSHA256:     certSHA,
			CertificateSizeBytes:  int64(len(certBytes)),
			KeySHA256:             keySHA,
			KeySizeBytes:          int64(len(keyBytes)),
		}},
	}

	runner := &fakeRunner{}
	applier, err := NewApplier(ApplierOptions{
		ArtifactsRoot:              artifacts,
		InstallRoot:                installRoot,
		CertificateMaterializeRoot: materializeRoot,
		ObserveTimeout:             50 * time.Millisecond,
		ObserveInterval:            -1,
		RollbackTimeout:            time.Second,
	}, runner, nil)
	if err != nil {
		t.Fatalf("NewApplier: %v", err)
	}

	return &certApplyFixture{
		t:               t,
		base:            base,
		artifacts:       artifacts,
		installRoot:     installRoot,
		materializeRoot: materializeRoot,
		certID:          certID,
		sourceCertPath:  sourceCertPath,
		sourceKeyPath:   sourceKeyPath,
		certBytes:       certBytes,
		keyBytes:        keyBytes,
		certSHA:         certSHA,
		keySHA:          keySHA,
		targetDir:       targetDir,
		targetCert:      targetCert,
		targetKey:       targetKey,
		activePath:      filepath.Join(installRoot, "nginx", "active.conf"),
		req:             req,
		runner:          runner,
		applier:         applier,
	}
}

func (f *certApplyFixture) seedInstalledCertificate(certBytes, keyBytes []byte) {
	f.t.Helper()
	mustMkdir(f.t, f.targetDir)
	if err := os.Chmod(f.targetDir, 0o750); err != nil {
		f.t.Fatalf("chmod previous target dir: %v", err)
	}
	mustWriteFile(f.t, f.targetCert, certBytes, 0o644)
	mustWriteFile(f.t, f.targetKey, keyBytes, 0o600)
	if err := os.Chmod(f.targetCert, 0o644); err != nil {
		f.t.Fatalf("chmod previous cert: %v", err)
	}
	if err := os.Chmod(f.targetKey, 0o600); err != nil {
		f.t.Fatalf("chmod previous key: %v", err)
	}
}

func TestApplyInstallsCertificatesBeforeNginxTestAndCleansUp(t *testing.T) {
	t.Parallel()

	f := newCertApplyFixture(t)
	inspecting := &inspectingRunner{
		fakeRunner: f.runner,
		inspect: func() error {
			info, err := os.Lstat(f.targetDir)
			if err != nil {
				return fmt.Errorf("target cert dir missing before nginx -t: %w", err)
			}
			if !info.IsDir() || info.Mode().Perm() != 0o750 {
				return fmt.Errorf("target cert dir mode = %04o, want 0750", info.Mode().Perm())
			}
			certInfo, err := os.Lstat(f.targetCert)
			if err != nil {
				return fmt.Errorf("installed fullchain missing before nginx -t: %w", err)
			}
			if !certInfo.Mode().IsRegular() || certInfo.Mode().Perm() != 0o644 {
				return fmt.Errorf("installed fullchain mode = %04o, want 0644", certInfo.Mode().Perm())
			}
			keyInfo, err := os.Lstat(f.targetKey)
			if err != nil {
				return fmt.Errorf("installed key missing before nginx -t: %w", err)
			}
			if !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm() != 0o600 {
				return fmt.Errorf("installed key mode = %04o, want 0600", keyInfo.Mode().Perm())
			}
			if got := mustReadFile(t, f.targetCert); string(got) != string(f.certBytes) {
				return fmt.Errorf("installed fullchain content mismatch before nginx -t")
			}
			if got := mustReadFile(t, f.targetKey); string(got) != string(f.keyBytes) {
				return fmt.Errorf("installed key content mismatch before nginx -t")
			}
			return nil
		},
	}
	applier, err := NewApplier(ApplierOptions{
		ArtifactsRoot:              f.artifacts,
		InstallRoot:                f.installRoot,
		CertificateMaterializeRoot: f.materializeRoot,
		ObserveTimeout:             50 * time.Millisecond,
		ObserveInterval:            -1,
		RollbackTimeout:            time.Second,
	}, inspecting, nil)
	if err != nil {
		t.Fatalf("NewApplier inspecting: %v", err)
	}

	result, err := applier.Apply(context.Background(), f.req)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if result.State != StateActive || result.RolledBack {
		t.Fatalf("result = %+v", result)
	}
	assertRegularFileContent(
		t,
		f.targetCert,
		f.certBytes,
		0o644,
		false,
	)
	assertRegularFileContent(
		t,
		f.targetKey,
		f.keyBytes,
		0o600,
		true,
	)
	assertDirectoryMode(t, filepath.Join(f.installRoot, "certs"), 0o750)
	assertDirectoryMode(t, f.targetDir, 0o750)
	assertNoCertificateTransactionDirs(t, filepath.Join(f.installRoot, "certs"))
}

func TestApplyCertificateRollbackRestoresPreviousSet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		configureRunner  func(f *certApplyFixture)
		wantCode         string
		wantReloadCalls  int
		wantObserveCalls int
	}{
		{
			name: "nginx test failure",
			configureRunner: func(f *certApplyFixture) {
				f.runner.testErr = errors.New("nginx: [emerg] invalid certificate")
			},
			wantCode:         ErrorCodeNginxTestFailed,
			wantReloadCalls:  1,
			wantObserveCalls: 0,
		},
		{
			name: "reload failure",
			configureRunner: func(f *certApplyFixture) {
				f.runner.reloadErrs = []error{errors.New("nginx reload failed")}
			},
			wantCode:         ErrorCodeReloadFailed,
			wantReloadCalls:  2,
			wantObserveCalls: 0,
		},
		{
			name: "observed state mismatch",
			configureRunner: func(f *certApplyFixture) {
				wrong := ObservedState{
					ConfigSHA256: f.req.ConfigSHA256,
					PackID:       "sha256:" + strings.Repeat("0", 64),
				}
				f.runner.statusOverride = &wrong
			},
			wantCode:         ErrorCodeObservedMismatch,
			wantReloadCalls:  2,
			wantObserveCalls: 1,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := newCertApplyFixture(t)
			previousCert := []byte("previous installed certificate\n")
			previousKey := []byte("previous installed private key\n")
			f.seedInstalledCertificate(previousCert, previousKey)
			previousActive := []byte("server { listen 80; } # previous\n")
			mustWriteFile(t, f.activePath, previousActive, 0o640)
			tt.configureRunner(f)

			result, err := f.applier.Apply(context.Background(), f.req)
			if err == nil {
				t.Fatal("Apply unexpectedly succeeded")
			}
			if result.State != StateFailed ||
				result.ErrorCode != tt.wantCode ||
				!result.RolledBack {
				t.Fatalf("result = %+v, want failed %s with rollback", result, tt.wantCode)
			}
			assertRegularFileContent(t, f.targetCert, previousCert, 0o644, false)
			assertRegularFileContent(t, f.targetKey, previousKey, 0o600, true)
			assertDirectoryMode(t, f.targetDir, 0o750)
			if got := mustReadFile(t, f.activePath); string(got) != string(previousActive) {
				t.Fatalf("active.conf = %q, want previous content", got)
			}
			_, reloadCalls, observeCalls := f.runner.counts()
			if reloadCalls != tt.wantReloadCalls || observeCalls != tt.wantObserveCalls {
				t.Fatalf(
					"runner calls reload=%d observe=%d, want %d/%d",
					reloadCalls,
					observeCalls,
					tt.wantReloadCalls,
					tt.wantObserveCalls,
				)
			}
			assertNoCertificateTransactionDirs(
				t,
				filepath.Join(f.installRoot, "certs"),
			)
		})
	}
}

func TestApplyCertificateFailureRemovesNewlyCreatedDirectories(t *testing.T) {
	t.Parallel()

	f := newCertApplyFixture(t)
	f.runner.testErr = errors.New("nginx: [emerg] invalid certificate")

	result, err := f.applier.Apply(context.Background(), f.req)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed ||
		result.ErrorCode != ErrorCodeNginxTestFailed ||
		result.RolledBack {
		t.Fatalf("result = %+v", result)
	}
	if _, err := os.Lstat(f.targetDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed apply left new certificate dir: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(f.installRoot, "certs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed apply left newly created certs root: %v", err)
	}
	assertNoCertificateTransactionDirs(
		t,
		filepath.Join(f.installRoot, "certs"),
	)
}

func TestApplyRejectsInvalidCertificateRequestBeforeTouchingFilesystem(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(f *certApplyFixture, req *Request)
	}{
		{
			name: "target outside install root",
			mutate: func(f *certApplyFixture, req *Request) {
				req.Certificates[0].TargetCertificatePath = filepath.Join(
					f.base,
					"outside",
					f.certID,
					"fullchain.pem",
				)
				req.Certificates[0].TargetKeyPath = filepath.Join(
					f.base,
					"outside",
					f.certID,
					"key.pem",
				)
			},
		},
		{
			name: "target wrong filename",
			mutate: func(f *certApplyFixture, req *Request) {
				req.Certificates[0].TargetCertificatePath = filepath.Join(
					filepath.Dir(req.Certificates[0].TargetCertificatePath),
					"wrong.pem",
				)
			},
		},
		{
			name: "source outside materialize root",
			mutate: func(f *certApplyFixture, req *Request) {
				req.Certificates[0].SourceCertificatePath = filepath.Join(
					f.base,
					"outside-source",
					f.certID,
					"fullchain.pem",
				)
			},
		},
		{
			name: "source wrong layout",
			mutate: func(f *certApplyFixture, req *Request) {
				req.Certificates[0].SourceKeyPath = filepath.Join(
					f.materializeRoot,
					"other-cert",
					"key.pem",
				)
			},
		},
		{
			name: "duplicate certificate id",
			mutate: func(f *certApplyFixture, req *Request) {
				req.Certificates = append(req.Certificates, req.Certificates[0])
			},
		},
		{
			name: "invalid certificate hash",
			mutate: func(_ *certApplyFixture, req *Request) {
				req.Certificates[0].CertificateSHA256 = "not-a-digest"
			},
		},
		{
			name: "oversized certificate declaration",
			mutate: func(_ *certApplyFixture, req *Request) {
				req.Certificates[0].CertificateSizeBytes = maxCertificateBytes + 1
			},
		},
		{
			name: "invalid certificate id",
			mutate: func(_ *certApplyFixture, req *Request) {
				req.Certificates[0].CertificateID = "../escape"
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := newCertApplyFixture(t)
			f.req.Certificates = append([]CertificateInstall(nil), f.req.Certificates...)
			tt.mutate(f, &f.req)
			result, err := f.applier.Apply(context.Background(), f.req)
			if err == nil {
				t.Fatal("Apply unexpectedly succeeded")
			}
			if result.State != StateRejected || result.ErrorCode != ErrorCodeInvalidRequest {
				t.Fatalf("result = %+v, want rejected invalid_request", result)
			}
			if _, err := os.Lstat(f.installRoot); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid request touched install root: %v", err)
			}
			testCalls, reloadCalls, observeCalls := f.runner.counts()
			if testCalls != 0 || reloadCalls != 0 || observeCalls != 0 {
				t.Fatalf(
					"runner called for invalid certificate request: test=%d reload=%d observe=%d",
					testCalls,
					reloadCalls,
					observeCalls,
				)
			}
		})
	}
}

func TestApplyRejectsUnsafeOrTamperedCertificateSources(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		mutate   func(f *certApplyFixture)
		wantCode string
	}{
		{
			name: "missing source",
			mutate: func(f *certApplyFixture) {
				if err := os.Remove(f.sourceCertPath); err != nil {
					f.t.Fatalf("remove source cert: %v", err)
				}
			},
			wantCode: ErrorCodeArtifactInvalid,
		},
		{
			name: "symlink source",
			mutate: func(f *certApplyFixture) {
				outside := filepath.Join(f.base, "outside-source.pem")
				mustWriteFile(f.t, outside, f.certBytes, 0o644)
				if err := os.Remove(f.sourceCertPath); err != nil {
					f.t.Fatalf("remove source cert: %v", err)
				}
				if err := os.Symlink(outside, f.sourceCertPath); err != nil {
					f.t.Fatalf("symlink source cert: %v", err)
				}
			},
			wantCode: ErrorCodeArtifactSymlink,
		},
		{
			name: "non-regular source",
			mutate: func(f *certApplyFixture) {
				if err := os.Remove(f.sourceCertPath); err != nil {
					f.t.Fatalf("remove source cert: %v", err)
				}
				mustMkdir(f.t, f.sourceCertPath)
			},
			wantCode: ErrorCodeArtifactNotRegular,
		},
		{
			name: "tampered source content",
			mutate: func(f *certApplyFixture) {
				tampered := append([]byte(nil), f.certBytes...)
				tampered[0] ^= 0xff
				mustWriteFile(f.t, f.sourceCertPath, tampered, 0o644)
			},
			wantCode: ErrorCodeArtifactHashMismatch,
		},
		{
			name: "tampered source size",
			mutate: func(f *certApplyFixture) {
				mustWriteFile(
					f.t,
					f.sourceCertPath,
					append(append([]byte(nil), f.certBytes...), 'x'),
					0o644,
				)
			},
			wantCode: ErrorCodeArtifactInvalid,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := newCertApplyFixture(t)
			f.seedInstalledCertificate([]byte("previous-cert"), []byte("previous-key"))
			previousActive := []byte("server { listen 80; } # previous\n")
			mustWriteFile(t, f.activePath, previousActive, 0o640)
			tt.mutate(f)

			result, err := f.applier.Apply(context.Background(), f.req)
			if err == nil {
				t.Fatal("Apply unexpectedly succeeded")
			}
			if result.State != StateRejected || result.ErrorCode != tt.wantCode {
				t.Fatalf("result = %+v, want rejected %s", result, tt.wantCode)
			}
			assertRegularFileContent(t, f.targetCert, []byte("previous-cert"), 0o644, false)
			assertRegularFileContent(t, f.targetKey, []byte("previous-key"), 0o600, true)
			if got := mustReadFile(t, f.activePath); string(got) != string(previousActive) {
				t.Fatalf("active.conf changed after rejected certificate source: %q", got)
			}
			testCalls, reloadCalls, observeCalls := f.runner.counts()
			if testCalls != 0 || reloadCalls != 0 || observeCalls != 0 {
				t.Fatalf(
					"runner called for rejected certificate source: test=%d reload=%d observe=%d",
					testCalls,
					reloadCalls,
					observeCalls,
				)
			}
			assertNoCertificateTransactionDirs(
				t,
				filepath.Join(f.installRoot, "certs"),
			)
		})
	}
}

func TestApplyRejectsUnsafeCertificateDestinations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		setup    func(f *certApplyFixture)
		wantCode string
	}{
		{
			name: "target directory is symlink",
			setup: func(f *certApplyFixture) {
				outside := filepath.Join(f.base, "outside-target")
				mustMkdir(f.t, outside)
				mustWriteFile(
					f.t,
					filepath.Join(outside, certificate.FullchainFilename),
					[]byte("outside-cert"),
					0o644,
				)
				mustMkdir(f.t, filepath.Dir(f.targetDir))
				if err := os.Symlink(outside, f.targetDir); err != nil {
					f.t.Fatalf("symlink target dir: %v", err)
				}
			},
			wantCode: ErrorCodeArtifactSymlink,
		},
		{
			name: "target file is symlink",
			setup: func(f *certApplyFixture) {
				outside := filepath.Join(f.base, "outside-cert.pem")
				mustWriteFile(f.t, outside, []byte("outside-cert"), 0o644)
				f.seedInstalledCertificate([]byte("previous"), []byte("previous-key"))
				if err := os.Remove(f.targetCert); err != nil {
					f.t.Fatalf("remove target cert: %v", err)
				}
				if err := os.Symlink(outside, f.targetCert); err != nil {
					f.t.Fatalf("symlink target cert: %v", err)
				}
			},
			wantCode: ErrorCodeArtifactSymlink,
		},
		{
			name: "target directory is regular file",
			setup: func(f *certApplyFixture) {
				mustMkdir(f.t, filepath.Dir(f.targetDir))
				mustWriteFile(f.t, f.targetDir, []byte("not-a-dir"), 0o600)
			},
			wantCode: ErrorCodeArtifactNotRegular,
		},
		{
			name: "target directory has special entry",
			setup: func(f *certApplyFixture) {
				f.seedInstalledCertificate([]byte("previous"), []byte("previous-key"))
				mustMkdir(f.t, filepath.Join(f.targetDir, "nested"))
			},
			wantCode: ErrorCodeArtifactNotRegular,
		},
		{
			name: "target directory has unexpected regular file",
			setup: func(f *certApplyFixture) {
				f.seedInstalledCertificate([]byte("previous"), []byte("previous-key"))
				mustWriteFile(
					f.t,
					filepath.Join(f.targetDir, "extra.txt"),
					[]byte("unexpected"),
					0o600,
				)
			},
			wantCode: ErrorCodeArtifactInvalid,
		},
		{
			name: "certs root is symlink",
			setup: func(f *certApplyFixture) {
				outside := filepath.Join(f.base, "outside-certs-root")
				mustMkdir(f.t, outside)
				mustMkdir(f.t, f.installRoot)
				if err := os.Symlink(
					outside,
					filepath.Join(f.installRoot, "certs"),
				); err != nil {
					f.t.Fatalf("symlink certs root: %v", err)
				}
			},
			wantCode: ErrorCodeArtifactSymlink,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := newCertApplyFixture(t)
			previousActive := []byte("server { listen 80; } # previous\n")
			mustWriteFile(t, f.activePath, previousActive, 0o640)
			tt.setup(f)

			result, err := f.applier.Apply(context.Background(), f.req)
			if err == nil {
				t.Fatal("Apply unexpectedly succeeded")
			}
			if result.State != StateRejected || result.ErrorCode != tt.wantCode {
				t.Fatalf("result = %+v, want rejected %s", result, tt.wantCode)
			}
			if got := mustReadFile(t, f.activePath); string(got) != string(previousActive) {
				t.Fatalf("active.conf changed after unsafe destination: %q", got)
			}
			testCalls, reloadCalls, observeCalls := f.runner.counts()
			if testCalls != 0 || reloadCalls != 0 || observeCalls != 0 {
				t.Fatalf(
					"runner called for unsafe destination: test=%d reload=%d observe=%d",
					testCalls,
					reloadCalls,
					observeCalls,
				)
			}
			assertNoCertificateTransactionDirs(
				t,
				filepath.Join(f.installRoot, "certs"),
			)
		})
	}
}

func TestApplyWithoutCertificatesDoesNotCreateCertificatesRoot(t *testing.T) {
	t.Parallel()

	f := newCertApplyFixture(t)
	f.req.Certificates = nil
	if _, err := f.applier.Apply(context.Background(), f.req); err != nil {
		t.Fatalf("Apply without certificates: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(f.installRoot, "certs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("certificate-free apply created certificates root: %v", err)
	}
}

type inspectingRunner struct {
	*fakeRunner
	inspect func() error
}

func (r *inspectingRunner) Test(ctx context.Context, req TestRequest) error {
	if err := r.inspect(); err != nil {
		return err
	}
	return r.fakeRunner.Test(ctx, req)
}

func assertRegularFileContent(
	t *testing.T,
	path string,
	want []byte,
	wantMode fs.FileMode,
	privateKey bool,
) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		t.Fatalf("%s is not a regular non-symlink file: %v", path, info.Mode())
	}
	if info.Mode().Perm() != wantMode {
		t.Fatalf("%s mode = %04o, want %04o", path, info.Mode().Perm(), wantMode)
	}
	if got := mustReadFile(t, path); string(got) != string(want) {
		t.Fatalf("%s content mismatch", path)
	}
	if os.Geteuid() == 0 {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if ok {
			wantGID := uint32(0)
			if !privateKey {
				if gid, found := lookupWafGroupID(); found {
					wantGID = uint32(gid)
				}
			}
			if stat.Uid != 0 || stat.Gid != wantGID {
				t.Fatalf(
					"%s ownership = %d:%d, want 0:%d",
					path,
					stat.Uid,
					stat.Gid,
					wantGID,
				)
			}
		}
	}
}

func assertDirectoryMode(t *testing.T, path string, wantMode fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		t.Fatalf("%s is not a real directory: %v", path, info.Mode())
	}
	if info.Mode().Perm() != wantMode {
		t.Fatalf("%s mode = %04o, want %04o", path, info.Mode().Perm(), wantMode)
	}
	if os.Geteuid() == 0 {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if ok {
			wantGID := uint32(0)
			if gid, found := lookupWafGroupID(); found {
				wantGID = uint32(gid)
			}
			if stat.Uid != 0 || stat.Gid != wantGID {
				t.Fatalf(
					"%s ownership = %d:%d, want 0:%d",
					path,
					stat.Uid,
					stat.Gid,
					wantGID,
				)
			}
		}
	}
}

func assertNoCertificateTransactionDirs(t *testing.T, certsRoot string) {
	t.Helper()
	entries, err := os.ReadDir(certsRoot)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatalf("read certs root %s: %v", certsRoot, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".wafd-cert-apply-") {
			t.Fatalf("stale certificate transaction directory remains: %s", entry.Name())
		}
	}
}
