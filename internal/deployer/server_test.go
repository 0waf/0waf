package deployer

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeployerAppliesAndReportsActive(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	socket := filepath.Join(base, "run", "deployer.sock")
	mustMkdir(t, root)

	req, configBytes, _ := writeValidArtifacts(t, root)
	runner := &fakeRunner{}
	srv := startTestServer(t, socket, root, installRoot, runner)

	if status := srv.Status(); status.State != StateIdle || status.Applying {
		t.Fatalf("initial status = %+v", status)
	}

	info, err := os.Stat(socket)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %o, want 660", info.Mode().Perm())
	}

	resp := roundTrip(t, socket, req)
	if resp.Status != string(StateActive) || resp.Applying {
		t.Fatalf("apply response = %+v", resp)
	}
	if resp.Error != "" || resp.ErrorCode != "" {
		t.Fatalf("apply response error = %+v", resp)
	}
	if !strings.Contains(resp.Detail, "observed") {
		t.Fatalf("response detail = %q", resp.Detail)
	}
	if resp.ApplyID != req.ApplyID || resp.Generation != req.Generation {
		t.Fatalf("response does not echo request identity: %+v", resp)
	}
	if resp.DesiredConfigSHA256 != req.ConfigSHA256 || resp.DesiredPackID != req.PackID {
		t.Fatalf("response desired state = %+v", resp)
	}
	if resp.ObservedConfigSHA256 != req.ConfigSHA256 || resp.ObservedPackID != req.PackID {
		t.Fatalf("response observed state = %+v", resp)
	}

	active := filepath.Join(installRoot, "nginx", "active.conf")
	if got := mustReadFile(t, active); string(got) != string(configBytes) {
		t.Fatalf("active.conf = %q", got)
	}
	status := srv.Status()
	if status.State != StateActive || status.Applying {
		t.Fatalf("final status = %+v", status)
	}
	if status.ObservedConfigSHA256 != req.ConfigSHA256 || status.ObservedPackID != req.PackID {
		t.Fatalf("final status observed state = %+v", status)
	}

	testCalls, reloadCalls, observeCalls := runner.counts()
	if testCalls != 1 || reloadCalls != 1 || observeCalls != 1 {
		t.Fatalf("runner calls test=%d reload=%d observe=%d", testCalls, reloadCalls, observeCalls)
	}
}

func TestDeployerRejectsInvalidRequests(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	socket := filepath.Join(base, "deployer.sock")
	mustMkdir(t, root)

	req, _, _ := writeValidArtifacts(t, root)
	runner := &fakeRunner{}
	srv := startTestServer(t, socket, root, installRoot, runner)

	req.PackID = "not-a-hash"
	resp := roundTrip(t, socket, req)
	if resp.Status != string(StateRejected) || !strings.Contains(resp.Error, "pack_id") {
		t.Fatalf("invalid hash response = %+v", resp)
	}
	if resp.ErrorCode != ErrorCodeInvalidRequest {
		t.Fatalf("invalid hash error code = %q", resp.ErrorCode)
	}
	if status := srv.Status(); status.State != StateRejected {
		t.Fatalf("status after invalid request = %+v", status)
	}

	req, _, _ = writeValidArtifacts(t, root)
	req.ConfigPath = filepath.Join(base, "outside.conf")
	resp = roundTrip(t, socket, req)
	if resp.Status != string(StateRejected) || !strings.Contains(resp.Error, "outside artifacts_root") {
		t.Fatalf("outside root response = %+v", resp)
	}
	if testCalls, reloadCalls, observeCalls := runner.counts(); testCalls != 0 || reloadCalls != 0 || observeCalls != 0 {
		t.Fatalf("runner called for rejected requests: test=%d reload=%d observe=%d",
			testCalls, reloadCalls, observeCalls)
	}
}

func TestDeployerRejectsSymlinkArtifact(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	socket := filepath.Join(base, "deployer.sock")
	mustMkdir(t, root)

	req, _, _ := writeValidArtifacts(t, root)
	target := filepath.Join(base, "outside.conf")
	mustWriteFile(t, target, []byte("outside"), 0o600)
	configPath := filepath.Join(root, "config.conf")
	if err := os.Remove(configPath); err != nil {
		t.Fatalf("remove config: %v", err)
	}
	if err := os.Symlink(target, configPath); err != nil {
		t.Fatalf("symlink config: %v", err)
	}
	req.ConfigPath = configPath
	req.ConfigSHA256 = sha256ForBytes([]byte("outside"))

	runner := &fakeRunner{}
	startTestServer(t, socket, root, installRoot, runner)

	resp := roundTrip(t, socket, req)
	if resp.Status != string(StateRejected) || resp.ErrorCode != ErrorCodeArtifactSymlink {
		t.Fatalf("symlink response = %+v", resp)
	}
	if testCalls, reloadCalls, observeCalls := runner.counts(); testCalls != 0 || reloadCalls != 0 || observeCalls != 0 {
		t.Fatalf("runner called for symlink: test=%d reload=%d observe=%d",
			testCalls, reloadCalls, observeCalls)
	}
}

func TestDeployerRejectsDisallowedPeer(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	socket := filepath.Join(base, "deployer.sock")
	mustMkdir(t, root)
	req, _, _ := writeValidArtifacts(t, root)

	disallowedUID := uint32(os.Geteuid() + 1)
	srv, err := Listen(Options{
		SocketPath:    socket,
		ArtifactsRoot: root,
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

	resp := roundTripRejectedPeer(t, socket, req)
	if resp.Status != string(StateRejected) || !strings.Contains(resp.Error, "uid/gid") {
		t.Fatalf("disallowed peer response = %+v", resp)
	}
}

func TestListenTimeoutDefaultsAndConfiguration(t *testing.T) {
	t.Parallel()

	t.Run("defaults", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		root := filepath.Join(base, "artifacts")
		installRoot := filepath.Join(base, "install")
		mustMkdir(t, root)

		srv, err := Listen(Options{
			SocketPath:    filepath.Join(base, "deployer.sock"),
			ArtifactsRoot: root,
			InstallRoot:   installRoot,
			Runner:        &fakeRunner{},
		})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		t.Cleanup(func() {
			if err := srv.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})

		if srv.opts.ApplyTimeout != DefaultApplyTimeout ||
			srv.opts.ObserveTimeout != DefaultObserveTimeout ||
			srv.opts.RollbackTimeout != DefaultRollbackTimeout {
			t.Fatalf("server timeouts = apply %s observe %s rollback %s",
				srv.opts.ApplyTimeout, srv.opts.ObserveTimeout, srv.opts.RollbackTimeout)
		}
		if srv.applier.opts.ObserveTimeout != DefaultObserveTimeout ||
			srv.applier.opts.ObserveInterval != defaultObserveInterval ||
			srv.applier.opts.RollbackTimeout != DefaultRollbackTimeout {
			t.Fatalf("applier options = %+v", srv.applier.opts)
		}
	})

	t.Run("configured", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		root := filepath.Join(base, "artifacts")
		installRoot := filepath.Join(base, "install")
		mustMkdir(t, root)

		srv, err := Listen(Options{
			SocketPath:      filepath.Join(base, "deployer.sock"),
			ArtifactsRoot:   root,
			InstallRoot:     installRoot,
			ObserveTimeout:  7 * time.Second,
			ObserveInterval: 250 * time.Millisecond,
			ApplyTimeout:    45 * time.Second,
			RollbackTimeout: 3 * time.Second,
			Runner:          &fakeRunner{},
		})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		t.Cleanup(func() {
			if err := srv.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})

		if srv.opts.ApplyTimeout != 45*time.Second ||
			srv.opts.ObserveTimeout != 7*time.Second ||
			srv.opts.RollbackTimeout != 3*time.Second {
			t.Fatalf("server timeouts = apply %s observe %s rollback %s",
				srv.opts.ApplyTimeout, srv.opts.ObserveTimeout, srv.opts.RollbackTimeout)
		}
		if srv.applier.opts.ObserveTimeout != 7*time.Second ||
			srv.applier.opts.ObserveInterval != 250*time.Millisecond ||
			srv.applier.opts.RollbackTimeout != 3*time.Second {
			t.Fatalf("applier options = %+v", srv.applier.opts)
		}
	})
}

func TestDeployerApplyTimeoutDuringObserveReportsObservedMismatch(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	socket := filepath.Join(base, "deployer.sock")
	mustMkdir(t, root)
	req, _, _ := writeValidArtifacts(t, root)
	active := filepath.Join(installRoot, "nginx", "active.conf")
	previous := []byte("server { listen 80; } # previous\n")
	mustWriteFile(t, active, previous, 0o640)

	wrongObserved := ObservedState{
		ConfigSHA256: req.ConfigSHA256,
		PackID:       "sha256:" + strings.Repeat("0", 64),
	}
	runner := &fakeRunner{statusOverride: &wrongObserved}
	srv, err := Listen(Options{
		SocketPath:    socket,
		ArtifactsRoot: root,
		InstallRoot:   installRoot,
		Runner:        runner,
		// Leave enough headroom for staging and reload under -race so this
		// timeout reliably fires during observation instead of racing reload.
		ApplyTimeout:    2 * time.Second,
		ObserveTimeout:  10 * time.Second,
		ObserveInterval: 5 * time.Millisecond,
		RollbackTimeout: time.Second,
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

	resp := roundTrip(t, socket, req)
	if resp.Status != string(StateFailed) || resp.ErrorCode != ErrorCodeObservedMismatch {
		t.Fatalf("apply response = %+v, want failed observed_mismatch", resp)
	}
	if !resp.RolledBack {
		t.Fatalf("apply response did not report rollback: %+v", resp)
	}
	if got := mustReadFile(t, active); string(got) != string(previous) {
		t.Fatalf("active.conf = %q, want previous content", got)
	}
}

func startTestServer(t *testing.T, socket, artifactsRoot, installRoot string, runner Runner) *Server {
	t.Helper()
	srv, err := Listen(Options{
		SocketPath:      socket,
		ArtifactsRoot:   artifactsRoot,
		InstallRoot:     installRoot,
		Runner:          runner,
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
	return srv
}

func roundTrip(t *testing.T, socket string, req Request) Response {
	t.Helper()

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		t.Fatalf("encode request: %v", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp
}

func roundTripRejectedPeer(t *testing.T, socket string, req Request) Response {
	t.Helper()

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	// The server intentionally rejects the peer before reading the request,
	// so the write may race with the server closing its side of the socket.
	encodeErr := json.NewEncoder(conn).Encode(req)
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		if encodeErr != nil {
			t.Fatalf("encode request: %v (and decode response: %v)", encodeErr, err)
		}
		t.Fatalf("decode response: %v", err)
	}
	return resp
}
