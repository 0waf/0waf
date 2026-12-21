package banadmin

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestClientVerifiesAllowedServerUID(t *testing.T) {
	t.Parallel()

	module := startFakeModule(t)
	currentUID := uint32(os.Geteuid())
	client := NewClientWithOptions(module.path, ClientOptions{
		AllowedServerUIDs: []uint32{currentUID + 1},
	})
	if _, err := client.Hello(context.Background()); !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("disallowed server uid error = %v, want ErrServerIdentity", err)
	}

	client = NewClientWithOptions(module.path, ClientOptions{
		AllowedServerUIDs: []uint32{currentUID},
	})
	if _, err := client.Hello(context.Background()); err != nil {
		t.Fatalf("allowed server uid Hello: %v", err)
	}
}

func TestClientVerifiesTrustedMasterPID(t *testing.T) {
	t.Parallel()

	module := startFakeModule(t)
	pidFile := filepath.Join(t.TempDir(), "nginx-master.pid")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatalf("write pid file: %v", err)
	}
	client := NewClientWithOptions(module.path, ClientOptions{MasterPIDFile: pidFile})
	if _, err := client.Hello(context.Background()); err != nil {
		t.Fatalf("trusted master pid Hello: %v", err)
	}

	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getppid())+"\n"), 0o600); err != nil {
		t.Fatalf("rewrite pid file: %v", err)
	}
	if _, err := NewClientWithOptions(module.path, ClientOptions{
		MasterPIDFile: pidFile,
	}).Hello(context.Background()); !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("untrusted master pid error = %v, want ErrServerIdentity", err)
	}
}

func TestClientRejectsForgedChildProcessSocket(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "forged.sock")
	cmd := exec.Command(os.Args[0], "-test.run=^TestBanAdminHelperProcess$")
	cmd.Env = append(os.Environ(),
		"GO_WANT_BANADMIN_HELPER=1",
		"BANADMIN_HELPER_SOCKET="+socket,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	reader := bufio.NewReader(stdout)
	ready := make(chan error, 1)
	go func() {
		line, readErr := reader.ReadString('\n')
		if readErr == nil && line != "ready\n" {
			readErr = fmt.Errorf("unexpected helper line %q", line)
		}
		ready <- readErr
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatalf("helper did not become ready: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for helper socket")
	}

	pidFile := filepath.Join(t.TempDir(), "nginx-master.pid")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getppid())+"\n"), 0o600); err != nil {
		t.Fatalf("write pid file: %v", err)
	}
	client := NewClientWithOptions(socket, ClientOptions{MasterPIDFile: pidFile})
	if _, err := client.Hello(context.Background()); !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("forged child process error = %v, want ErrServerIdentity", err)
	}
}

func TestBanAdminHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_BANADMIN_HELPER") != "1" {
		return
	}
	path := os.Getenv("BANADMIN_HELPER_SOCKET")
	ln, err := net.Listen("unix", path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer ln.Close()
	if err := os.Chmod(path, 0o660); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stdout, "ready")
	time.Sleep(5 * time.Second)
	os.Exit(0)
}

func TestClientRejectsUnsafeBanSocketMetadata(t *testing.T) {
	t.Parallel()

	module := startFakeModule(t)
	client := NewClient(module.path)

	if err := os.Chmod(module.path, 0o666); err != nil {
		t.Fatalf("chmod socket: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(module.path, 0o660)
	})
	if _, err := client.Hello(context.Background()); !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("world-writable socket error = %v, want ErrServerIdentity", err)
	}
	if err := os.Chmod(module.path, 0o660); err != nil {
		t.Fatalf("restore socket mode: %v", err)
	}

	dir := filepath.Dir(module.path)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatalf("chmod socket dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
	})
	if _, err := client.Hello(context.Background()); !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("writable socket dir error = %v, want ErrServerIdentity", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("restore socket dir mode: %v", err)
	}

	linkDir := t.TempDir()
	link := filepath.Join(linkDir, "ban.sock")
	if err := os.Symlink(module.path, link); err != nil {
		t.Fatalf("symlink socket: %v", err)
	}
	if _, err := NewClient(link).Hello(context.Background()); !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("symlink socket error = %v, want ErrServerIdentity", err)
	}
}
