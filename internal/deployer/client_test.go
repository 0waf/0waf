package deployer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClientDeployer struct {
	mu           sync.Mutex
	socketPath   string
	listener     *net.UnixListener
	handler      func(conn *net.UnixConn, req Request)
	requests     []Request
	connections  int
	decodeErrors []error
	wg           sync.WaitGroup
}

func startFakeClientDeployer(
	t *testing.T,
	handler func(conn *net.UnixConn, req Request),
) *fakeClientDeployer {
	t.Helper()

	dir, err := os.MkdirTemp("", "wafd-client-")
	if err != nil {
		t.Fatalf("create socket temp dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	socket := filepath.Join(dir, "deployer.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	if err := os.Chmod(socket, 0o660); err != nil {
		_ = listener.Close()
		t.Fatalf("chmod unix socket: %v", err)
	}

	fake := &fakeClientDeployer{
		socketPath: socket,
		listener:   listener,
		handler:    handler,
	}
	fake.wg.Add(1)
	go func() {
		defer fake.wg.Done()
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			fake.mu.Lock()
			fake.connections++
			fake.mu.Unlock()

			fake.wg.Add(1)
			go func(c *net.UnixConn) {
				defer fake.wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))

				decoder := json.NewDecoder(c)
				decoder.DisallowUnknownFields()
				var req Request
				if err := decoder.Decode(&req); err != nil {
					if !errors.Is(err, io.EOF) {
						fake.mu.Lock()
						fake.decodeErrors = append(fake.decodeErrors, err)
						fake.mu.Unlock()
					}
					return
				}
				fake.mu.Lock()
				fake.requests = append(fake.requests, req)
				fake.mu.Unlock()
				if fake.handler != nil {
					fake.handler(c, req)
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		_ = os.Remove(socket)
		fake.wg.Wait()
	})
	return fake
}

func (f *fakeClientDeployer) snapshot() (int, []Request, []error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connections, append([]Request(nil), f.requests...), append([]error(nil), f.decodeErrors...)
}

func writeFakeDeployerResponse(conn net.Conn, resp Response) {
	_ = json.NewEncoder(conn).Encode(resp)
}

func activeResponseFor(req Request) Response {
	return Response{
		Status:               string(StateActive),
		ApplyID:              req.ApplyID,
		Generation:           req.Generation,
		DesiredConfigSHA256:  req.ConfigSHA256,
		DesiredPackID:        req.PackID,
		ObservedConfigSHA256: req.ConfigSHA256,
		ObservedPackID:       req.PackID,
	}
}

func TestClientApplyRoundTripOneRequestPerConnection(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	artifacts := filepath.Join(base, "artifacts")
	mustMkdir(t, artifacts)
	req, _, _ := writeValidArtifacts(t, artifacts)

	fake := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
		writeFakeDeployerResponse(conn, activeResponseFor(got))
	})
	client, err := NewClient(ClientOptions{
		SocketPath:    fake.socketPath,
		ArtifactsRoot: artifacts,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if client.SocketPath() != fake.socketPath {
		t.Fatalf("SocketPath = %q, want %q", client.SocketPath(), fake.socketPath)
	}

	resp, err := client.Apply(t.Context(), req)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if resp.Status != string(StateActive) ||
		resp.ApplyID != req.ApplyID ||
		resp.Generation != req.Generation ||
		resp.ObservedConfigSHA256 != req.ConfigSHA256 ||
		resp.ObservedPackID != req.PackID {
		t.Fatalf("response = %+v", resp)
	}

	connections, requests, decodeErrors := fake.snapshot()
	if connections != 1 || len(requests) != 1 || len(decodeErrors) != 0 {
		t.Fatalf("connections=%d requests=%d decodeErrors=%v", connections, len(requests), decodeErrors)
	}
	if !reflect.DeepEqual(requests[0], req) {
		t.Fatalf("request = %+v, want %+v", requests[0], req)
	}
}

func TestClientApplyCertificateRequestValidationAndRoundTrip(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	artifacts := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	materializeRoot := filepath.Join(base, "materialized-certs")
	mustMkdir(t, artifacts)
	req, _, _ := writeValidArtifacts(t, artifacts)
	certID := "cert_client_roundtrip"
	req.Certificates = []CertificateInstall{{
		CertificateID:         certID,
		SourceCertificatePath: filepath.Join(materializeRoot, certID, "fullchain.pem"),
		SourceKeyPath:         filepath.Join(materializeRoot, certID, "key.pem"),
		TargetCertificatePath: filepath.Join(installRoot, "certs", certID, "fullchain.pem"),
		TargetKeyPath:         filepath.Join(installRoot, "certs", certID, "key.pem"),
		CertificateSHA256:     "sha256:" + strings.Repeat("a", 64),
		CertificateSizeBytes:  100,
		KeySHA256:             "sha256:" + strings.Repeat("b", 64),
		KeySizeBytes:          50,
	}}

	fake := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
		writeFakeDeployerResponse(conn, activeResponseFor(got))
	})
	client, err := NewClient(ClientOptions{
		SocketPath:                 fake.socketPath,
		ArtifactsRoot:              artifacts,
		InstallRoot:                installRoot,
		CertificateMaterializeRoot: materializeRoot,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.Apply(t.Context(), req); err != nil {
		t.Fatalf("Apply valid certificate request: %v", err)
	}
	_, requests, decodeErrors := fake.snapshot()
	if len(requests) != 1 || len(decodeErrors) != 0 {
		t.Fatalf("requests=%d decodeErrors=%v", len(requests), decodeErrors)
	}
	if !reflect.DeepEqual(requests[0], req) {
		t.Fatalf("request = %+v, want %+v", requests[0], req)
	}

	invalid := []struct {
		name   string
		mutate func(*Request)
	}{
		{
			name: "source outside materialize root",
			mutate: func(r *Request) {
				r.Certificates[0].SourceCertificatePath = filepath.Join(
					base,
					"outside",
					certID,
					"fullchain.pem",
				)
			},
		},
		{
			name: "target outside install root",
			mutate: func(r *Request) {
				r.Certificates[0].TargetKeyPath = filepath.Join(
					base,
					"outside",
					certID,
					"key.pem",
				)
			},
		},
	}
	for _, tc := range invalid {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			bad := req
			bad.Certificates = append([]CertificateInstall(nil), req.Certificates...)
			tc.mutate(&bad)
			if _, err := client.Apply(t.Context(), bad); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("Apply error = %v, want ErrInvalidRequest", err)
			}
		})
	}
	_, requests, _ = fake.snapshot()
	if len(requests) != 1 {
		t.Fatalf("invalid certificate request opened socket: requests=%d", len(requests))
	}
}

func TestClientReturnsFailureAndRollbackResponses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		response func(req Request) Response
	}{
		{
			name: "nginx test failure",
			response: func(req Request) Response {
				return Response{
					Status:               string(StateFailed),
					ErrorCode:            ErrorCodeNginxTestFailed,
					Detail:               "NGINX test failed",
					Error:                "nginx: [emerg] invalid directive",
					ApplyID:              req.ApplyID,
					Generation:           req.Generation,
					DesiredConfigSHA256:  req.ConfigSHA256,
					DesiredPackID:        req.PackID,
					ObservedConfigSHA256: req.ConfigSHA256,
					ObservedPackID:       req.PackID,
					RolledBack:           true,
				}
			},
		},
		{
			name: "reload observed mismatch",
			response: func(req Request) Response {
				return Response{
					Status:               string(StateFailed),
					ErrorCode:            ErrorCodeObservedMismatch,
					Detail:               "observed runtime state did not confirm the deployment",
					ApplyID:              req.ApplyID,
					Generation:           req.Generation,
					DesiredConfigSHA256:  req.ConfigSHA256,
					DesiredPackID:        req.PackID,
					ObservedConfigSHA256: req.ConfigSHA256,
					ObservedPackID:       "sha256:" + strings.Repeat("0", 64),
					RolledBack:           true,
				}
			},
		},
		{
			name: "rollback failed",
			response: func(req Request) Response {
				return Response{
					Status:     string(StateFailed),
					ErrorCode:  ErrorCodeRollbackFailed,
					Detail:     "reload failed; rollback failed",
					Error:      "restore previous active.conf: permission denied",
					ApplyID:    req.ApplyID,
					Generation: req.Generation,
				}
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			base := t.TempDir()
			artifacts := filepath.Join(base, "artifacts")
			mustMkdir(t, artifacts)
			req, _, _ := writeValidArtifacts(t, artifacts)

			fake := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
				writeFakeDeployerResponse(conn, tt.response(got))
			})
			client, err := NewClient(ClientOptions{
				SocketPath:    fake.socketPath,
				ArtifactsRoot: artifacts,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			resp, err := client.Apply(t.Context(), req)
			if err != nil {
				t.Fatalf("Apply returned transport error for deployer response: %v", err)
			}
			want := tt.response(req)
			if resp.Status != want.Status ||
				resp.ErrorCode != want.ErrorCode ||
				resp.RolledBack != want.RolledBack ||
				resp.ObservedConfigSHA256 != want.ObservedConfigSHA256 ||
				resp.ObservedPackID != want.ObservedPackID {
				t.Fatalf("response = %+v, want %+v", resp, want)
			}
		})
	}
}

func TestClientUnavailableAndPeerAuthorizationErrors(t *testing.T) {
	t.Parallel()

	t.Run("missing socket", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		artifacts := filepath.Join(base, "artifacts")
		mustMkdir(t, artifacts)
		req, _, _ := writeValidArtifacts(t, artifacts)
		socket := filepath.Join(base, "run", "missing.sock")
		client, err := NewClient(ClientOptions{
			SocketPath:    socket,
			ArtifactsRoot: artifacts,
			DialTimeout:   time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if err := client.Available(t.Context()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Available error = %v, want ErrUnavailable", err)
		}
		if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrUnavailable) || !IsUnavailable(err) {
			t.Fatalf("Apply error = %v, want unavailable", err)
		}
	})

	t.Run("regular file at socket path", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		artifacts := filepath.Join(base, "artifacts")
		mustMkdir(t, artifacts)
		req, _, _ := writeValidArtifacts(t, artifacts)
		socket := filepath.Join(base, "deployer.sock")
		mustWriteFile(t, socket, []byte("not a socket"), 0o600)
		client, err := NewClient(ClientOptions{
			SocketPath:    socket,
			ArtifactsRoot: artifacts,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if err := client.Available(t.Context()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Available error = %v, want ErrUnavailable", err)
		}
		if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply error = %v, want ErrUnavailable", err)
		}
	})

	t.Run("peer rejected as unauthorized", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		artifacts := filepath.Join(base, "artifacts")
		mustMkdir(t, artifacts)
		req, _, _ := writeValidArtifacts(t, artifacts)
		fake := startFakeClientDeployer(t, func(conn *net.UnixConn, _ Request) {
			writeFakeDeployerResponse(conn, Response{
				Status:    "rejected",
				ErrorCode: ErrorCodePeerUnauthorized,
				Error:     "peer uid/gid is not allowed",
			})
		})
		client, err := NewClient(ClientOptions{
			SocketPath:    fake.socketPath,
			ArtifactsRoot: artifacts,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		_, err = client.Apply(t.Context(), req)
		if !errors.Is(err, ErrUnavailable) || !IsUnavailable(err) {
			t.Fatalf("Apply error = %v, want unavailable peer rejection", err)
		}
	})

	t.Run("socket permission denied", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("root bypasses socket permission checks")
		}

		base := t.TempDir()
		artifacts := filepath.Join(base, "artifacts")
		mustMkdir(t, artifacts)
		req, _, _ := writeValidArtifacts(t, artifacts)
		fake := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
			writeFakeDeployerResponse(conn, activeResponseFor(got))
		})
		if err := os.Chmod(fake.socketPath, 0o000); err != nil {
			t.Fatalf("chmod socket: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(fake.socketPath, 0o660)
		})

		client, err := NewClient(ClientOptions{
			SocketPath:    fake.socketPath,
			ArtifactsRoot: artifacts,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if err := client.Available(t.Context()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Available error = %v, want ErrUnavailable", err)
		}
		if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrUnavailable) || !IsUnavailable(err) {
			t.Fatalf("Apply error = %v, want unavailable permission error", err)
		}
	})

	t.Run("invalid client configuration", func(t *testing.T) {
		t.Parallel()

		if _, err := NewClient(ClientOptions{
			SocketPath:    "relative/deployer.sock",
			ArtifactsRoot: "/tmp/artifacts",
		}); err == nil {
			t.Fatal("NewClient accepted relative socket path")
		}
		if _, err := NewClient(ClientOptions{
			SocketPath:    "/tmp/deployer.sock",
			ArtifactsRoot: "relative/artifacts",
		}); err == nil {
			t.Fatal("NewClient accepted relative artifacts root")
		}
		if _, err := NewClient(ClientOptions{
			SocketPath:    "/tmp/../tmp/deployer.sock",
			ArtifactsRoot: "/tmp/artifacts",
		}); err == nil {
			t.Fatal("NewClient accepted unclean socket path")
		}
	})
}

func TestClientDeadlinesAndBounds(t *testing.T) {
	t.Parallel()

	t.Run("response timeout", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		artifacts := filepath.Join(base, "artifacts")
		mustMkdir(t, artifacts)
		req, _, _ := writeValidArtifacts(t, artifacts)

		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unblock()

		fake := startFakeClientDeployer(t, func(_ *net.UnixConn, _ Request) {
			<-release
		})
		client, err := NewClient(ClientOptions{
			SocketPath:      fake.socketPath,
			ArtifactsRoot:   artifacts,
			ResponseTimeout: 30 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		_, err = client.Apply(t.Context(), req)
		if !errors.Is(err, ErrTimeout) || !IsUnavailable(err) {
			t.Fatalf("Apply error = %v, want timeout", err)
		}
		unblock()
	})

	t.Run("oversized response", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		artifacts := filepath.Join(base, "artifacts")
		mustMkdir(t, artifacts)
		req, _, _ := writeValidArtifacts(t, artifacts)
		fake := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
			resp := activeResponseFor(got)
			resp.Detail = strings.Repeat("x", 256)
			writeFakeDeployerResponse(conn, resp)
		})
		client, err := NewClient(ClientOptions{
			SocketPath:       fake.socketPath,
			ArtifactsRoot:    artifacts,
			MaxResponseBytes: 128,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrProtocol) || !IsUnavailable(err) {
			t.Fatalf("Apply error = %v, want protocol bound error", err)
		}
	})

	t.Run("malformed and multiple JSON responses", func(t *testing.T) {
		t.Parallel()

		for _, name := range []string{"malformed", "multiple"} {
			name := name
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				base := t.TempDir()
				artifacts := filepath.Join(base, "artifacts")
				mustMkdir(t, artifacts)
				req, _, _ := writeValidArtifacts(t, artifacts)
				fake := startFakeClientDeployer(t, func(conn *net.UnixConn, got Request) {
					if name == "malformed" {
						_, _ = conn.Write([]byte("{not-json\n"))
						return
					}
					_ = json.NewEncoder(conn).Encode(activeResponseFor(got))
					_ = json.NewEncoder(conn).Encode(activeResponseFor(got))
				})
				client, err := NewClient(ClientOptions{
					SocketPath:    fake.socketPath,
					ArtifactsRoot: artifacts,
				})
				if err != nil {
					t.Fatalf("NewClient: %v", err)
				}
				if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrProtocol) || !IsUnavailable(err) {
					t.Fatalf("Apply error = %v, want ErrProtocol", err)
				}
			})
		}
	})

	t.Run("request bounds and path traversal rejected before dialing", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		artifacts := filepath.Join(base, "artifacts")
		mustMkdir(t, artifacts)
		fake := startFakeClientDeployer(t, nil)

		request := defaultClientRequest(t, artifacts)
		client, err := NewClient(ClientOptions{
			SocketPath:      fake.socketPath,
			ArtifactsRoot:   artifacts,
			MaxRequestBytes: 16,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if _, err := client.Apply(t.Context(), request); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("small request bound error = %v, want ErrInvalidRequest", err)
		}

		client, err = NewClient(ClientOptions{
			SocketPath:    fake.socketPath,
			ArtifactsRoot: artifacts,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		req, _, _ := writeValidArtifacts(t, artifacts)
		req.ConfigPath = filepath.Join(artifacts, "..", "outside.conf")
		if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("traversal error = %v, want ErrInvalidRequest", err)
		}

		req, _, _ = writeValidArtifacts(t, artifacts)
		req.PackPath = filepath.Join(base, "outside.pack")
		if _, err := client.Apply(t.Context(), req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("outside root error = %v, want ErrInvalidRequest", err)
		}

		connections, requests, _ := fake.snapshot()
		if connections != 0 || len(requests) != 0 {
			t.Fatalf("invalid requests opened socket: connections=%d requests=%d", connections, len(requests))
		}
	})
}

func defaultClientRequest(t *testing.T, artifacts string) Request {
	t.Helper()
	req, _, _ := writeValidArtifacts(t, artifacts)
	return req
}

func TestClientAvailableAgainstRealDeployerServer(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	artifacts := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	mustMkdir(t, artifacts)
	req, _, _ := writeValidArtifacts(t, artifacts)

	dir, err := os.MkdirTemp("", "wafd-server-")
	if err != nil {
		t.Fatalf("create socket temp dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	socket := filepath.Join(dir, "deployer.sock")

	runner := &fakeRunner{}
	srv := startTestServer(t, socket, artifacts, installRoot, runner)
	client, err := NewClient(ClientOptions{
		SocketPath:    socket,
		ArtifactsRoot: artifacts,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Available(t.Context()); err != nil {
		t.Fatalf("Available: %v", err)
	}
	if status := srv.Status(); status.State != StateIdle || status.ErrorCode != "" {
		t.Fatalf("liveness probe changed server status: %+v", status)
	}

	resp, err := client.Apply(t.Context(), req)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if resp.Status != string(StateActive) ||
		resp.ObservedConfigSHA256 != req.ConfigSHA256 ||
		resp.ObservedPackID != req.PackID {
		t.Fatalf("response = %+v", resp)
	}
	if status := srv.Status(); status.State != StateActive {
		t.Fatalf("server status = %+v", status)
	}
}

func TestClientPeerRejectionFromRealDeployerServerIsUnavailable(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	artifacts := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	mustMkdir(t, artifacts)
	req, _, _ := writeValidArtifacts(t, artifacts)

	dir, err := os.MkdirTemp("", "wafd-peer-")
	if err != nil {
		t.Fatalf("create socket temp dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	socket := filepath.Join(dir, "deployer.sock")

	disallowedUID := uint32(os.Geteuid() + 1)
	srv, err := Listen(Options{
		SocketPath:    socket,
		ArtifactsRoot: artifacts,
		InstallRoot:   installRoot,
		AllowedUIDs:   []uint32{disallowedUID},
		Runner:        &fakeRunner{},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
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
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.Apply(t.Context(), req)
	if !errors.Is(err, ErrUnavailable) || !IsUnavailable(err) {
		t.Fatalf("Apply error = %v, want unavailable peer rejection", err)
	}
}
