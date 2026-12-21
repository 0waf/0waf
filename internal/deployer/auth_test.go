package deployer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testDeployerSecret(seed byte) []byte {
	return bytes.Repeat([]byte{seed}, AuthSecretBytes)
}

func TestLoadAuthSecretFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	raw := testDeployerSecret(0x5a)
	hexPath := filepath.Join(dir, "secret.hex")
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(raw)+"\n"), 0o640); err != nil {
		t.Fatalf("write hex secret: %v", err)
	}
	if err := os.Chmod(hexPath, 0o640); err != nil {
		t.Fatalf("chmod hex secret: %v", err)
	}
	loaded, err := LoadAuthSecretFile(hexPath)
	if err != nil {
		t.Fatalf("LoadAuthSecretFile(hex): %v", err)
	}
	if !bytes.Equal(loaded, raw) {
		t.Fatalf("loaded hex secret mismatch")
	}

	base64Path := filepath.Join(dir, "secret.b64")
	if err := os.WriteFile(
		base64Path,
		[]byte(base64.StdEncoding.EncodeToString(raw)+"\n"),
		0o600,
	); err != nil {
		t.Fatalf("write base64 secret: %v", err)
	}
	if err := os.Chmod(base64Path, 0o600); err != nil {
		t.Fatalf("chmod base64 secret: %v", err)
	}
	if _, err := LoadAuthSecretFile(base64Path); err != nil {
		t.Fatalf("LoadAuthSecretFile(base64): %v", err)
	}

	badCases := []struct {
		name    string
		prepare func(t *testing.T) string
	}{
		{
			name: "relative path",
			prepare: func(t *testing.T) string {
				return "secret.hex"
			},
		},
		{
			name: "missing file",
			prepare: func(t *testing.T) string {
				return filepath.Join(dir, "missing.secret")
			},
		},
		{
			name: "symlink",
			prepare: func(t *testing.T) string {
				link := filepath.Join(dir, "link.secret")
				if err := os.Symlink(hexPath, link); err != nil {
					t.Fatalf("symlink: %v", err)
				}
				return link
			},
		},
		{
			name: "world readable",
			prepare: func(t *testing.T) string {
				path := filepath.Join(dir, "world.secret")
				if err := os.WriteFile(path, []byte(hex.EncodeToString(raw)+"\n"), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatalf("chmod: %v", err)
				}
				return path
			},
		},
		{
			name: "group writable",
			prepare: func(t *testing.T) string {
				path := filepath.Join(dir, "group.secret")
				if err := os.WriteFile(path, []byte(hex.EncodeToString(raw)+"\n"), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				if err := os.Chmod(path, 0o660); err != nil {
					t.Fatalf("chmod: %v", err)
				}
				return path
			},
		},
		{
			name: "wrong key length",
			prepare: func(t *testing.T) string {
				path := filepath.Join(dir, "short.secret")
				if err := os.WriteFile(path, []byte("00112233\n"), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				return path
			},
		},
	}
	for _, test := range badCases {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := LoadAuthSecretFile(test.prepare(t)); err == nil {
				t.Fatal("LoadAuthSecretFile accepted invalid input")
			}
		})
	}
}

func TestDeployerResponseAuthentication(t *testing.T) {
	t.Parallel()

	secret := testDeployerSecret(0x11)
	other := testDeployerSecret(0x22)
	resp := Response{
		Status:               string(StateActive),
		ApplyID:              "apply_test",
		Generation:           7,
		DesiredConfigSHA256:  "sha256:" + strings.Repeat("a", 64),
		DesiredPackID:        "sha256:" + strings.Repeat("b", 64),
		ObservedConfigSHA256: "sha256:" + strings.Repeat("a", 64),
		ObservedPackID:       "sha256:" + strings.Repeat("b", 64),
	}
	signed, err := signResponse(resp, secret)
	if err != nil {
		t.Fatalf("signResponse: %v", err)
	}
	if signed.ServerAuth == "" {
		t.Fatal("signed response has empty server authentication")
	}
	if err := verifyResponseAuth(signed, secret); err != nil {
		t.Fatalf("verifyResponseAuth(secret): %v", err)
	}
	if err := verifyResponseAuth(signed, other); err == nil {
		t.Fatal("wrong secret verified the response")
	}
	if err := verifyResponseAuth(resp, secret); err == nil {
		t.Fatal("unsigned response verified")
	}
	tampered := signed
	tampered.ObservedPackID = "sha256:" + strings.Repeat("c", 64)
	if err := verifyResponseAuth(tampered, secret); err == nil {
		t.Fatal("tampered response verified")
	}
	malformed := signed
	malformed.ServerAuth = "not-hex"
	if err := verifyResponseAuth(malformed, secret); err == nil {
		t.Fatal("malformed server authentication verified")
	}
}

func TestDeployerClientRejectsForgedServer(t *testing.T) {
	t.Parallel()

	secret := testDeployerSecret(0x33)
	wrongSecret := testDeployerSecret(0x44)
	artifacts := filepath.Join(t.TempDir(), "artifacts")
	mustMkdir(t, artifacts)
	req, _, _ := writeValidArtifacts(t, artifacts)

	unsigned := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
		writeFakeDeployerResponse(conn, activeResponseFor(got))
	})
	client, err := NewClient(ClientOptions{
		SocketPath:    unsigned.socketPath,
		ArtifactsRoot: artifacts,
		AuthSecret:    secret,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.Apply(t.Context(), req); !IsUnavailable(err) {
		t.Fatalf("unsigned fake server error = %v, want unavailable", err)
	} else if !strings.Contains(err.Error(), "server authentication") {
		t.Fatalf("unsigned fake server error = %v, want authentication detail", err)
	}

	wronglySigned := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
		signed, signErr := signResponse(activeResponseFor(got), wrongSecret)
		if signErr != nil {
			panic(signErr)
		}
		writeFakeDeployerResponse(conn, signed)
	})
	client, err = NewClient(ClientOptions{
		SocketPath:    wronglySigned.socketPath,
		ArtifactsRoot: artifacts,
		AuthSecret:    secret,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.Apply(t.Context(), req); !IsUnavailable(err) {
		t.Fatalf("wrongly signed fake server error = %v, want unavailable", err)
	}

	correctlySigned := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
		signed, signErr := signResponse(activeResponseFor(got), secret)
		if signErr != nil {
			panic(signErr)
		}
		writeFakeDeployerResponse(conn, signed)
	})
	client, err = NewClient(ClientOptions{
		SocketPath:    correctlySigned.socketPath,
		ArtifactsRoot: artifacts,
		AuthSecret:    secret,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	resp, err := client.Apply(t.Context(), req)
	if err != nil {
		t.Fatalf("signed fake server Apply: %v", err)
	}
	if resp.Status != string(StateActive) {
		t.Fatalf("signed fake server response = %+v", resp)
	}
}

func TestDeployerClientRejectsUnknownServerUIDAndUnsafeSocket(t *testing.T) {
	t.Parallel()

	artifacts := filepath.Join(t.TempDir(), "artifacts")
	mustMkdir(t, artifacts)
	req, _, _ := writeValidArtifacts(t, artifacts)
	fake := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
		writeFakeDeployerResponse(conn, activeResponseFor(got))
	})

	currentUID := uint32(os.Geteuid())
	client, err := NewClient(ClientOptions{
		SocketPath:        fake.socketPath,
		ArtifactsRoot:     artifacts,
		AllowedServerUIDs: []uint32{currentUID + 1},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("disallowed server uid error = %v, want ErrUnavailable", err)
	}

	client, err = NewClient(ClientOptions{
		SocketPath:        fake.socketPath,
		ArtifactsRoot:     artifacts,
		AllowedServerUIDs: []uint32{currentUID},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.Apply(t.Context(), req); err != nil {
		t.Fatalf("allowed server uid Apply: %v", err)
	}

	if err := os.Chmod(fake.socketPath, 0o666); err != nil {
		t.Fatalf("chmod socket: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(fake.socketPath, 0o660)
	})
	if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unsafe socket mode error = %v, want ErrUnavailable", err)
	}
}

func TestDeployerResponseSigningEndToEnd(t *testing.T) {
	t.Parallel()

	secret := testDeployerSecret(0x55)
	base := t.TempDir()
	artifacts := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	mustMkdir(t, artifacts)
	req, _, _ := writeValidArtifacts(t, artifacts)
	socket := filepath.Join(base, "run", "deployer.sock")

	srv, err := Listen(Options{
		SocketPath:      socket,
		ArtifactsRoot:   artifacts,
		InstallRoot:     installRoot,
		AuthSecret:      secret,
		Runner:          &fakeRunner{},
		ApplyTimeout:    5 * time.Second,
		ObserveInterval: -1,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-serveDone:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("Serve did not stop")
		}
	})

	client, err := NewClient(ClientOptions{
		SocketPath:    socket,
		ArtifactsRoot: artifacts,
		InstallRoot:   installRoot,
		AuthSecret:    secret,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	resp, err := client.Apply(t.Context(), req)
	if err != nil {
		t.Fatalf("Apply with matching secret: %v", err)
	}
	if resp.Status != string(StateActive) {
		t.Fatalf("Apply response = %+v", resp)
	}

	wrongClient, err := NewClient(ClientOptions{
		SocketPath:    socket,
		ArtifactsRoot: artifacts,
		InstallRoot:   installRoot,
		AuthSecret:    testDeployerSecret(0x66),
	})
	if err != nil {
		t.Fatalf("NewClient(wrong secret): %v", err)
	}
	if _, err := wrongClient.Apply(t.Context(), req); !errors.Is(err, ErrProtocol) {
		t.Fatalf("Apply with wrong client secret error = %v, want ErrProtocol", err)
	}
}

func TestDeployerAuthSecretLengthValidation(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	artifacts := filepath.Join(base, "artifacts")
	mustMkdir(t, artifacts)
	if _, err := NewClient(ClientOptions{
		SocketPath:    filepath.Join(base, "deployer.sock"),
		ArtifactsRoot: artifacts,
		AuthSecret:    []byte{1, 2, 3},
	}); err == nil {
		t.Fatal("NewClient accepted short auth secret")
	}
	if _, err := Listen(Options{
		SocketPath:    filepath.Join(base, "deployer.sock"),
		ArtifactsRoot: artifacts,
		AuthSecret:    []byte{1, 2, 3},
	}); err == nil {
		t.Fatal("Listen accepted short auth secret")
	}
}
