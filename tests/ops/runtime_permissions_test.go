package ops_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/config"
)

func readRepositoryFile(t *testing.T, relative string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", relative))
	if err != nil {
		t.Fatalf("read %s: %v", relative, err)
	}
	return string(data)
}

func requireContains(t *testing.T, content, want, label string) {
	t.Helper()
	if !strings.Contains(content, want) {
		t.Fatalf("%s is missing %q", label, want)
	}
}

func TestDockerAndEntrypointWorkerIsolationContract(t *testing.T) {
	t.Parallel()

	dockerfile := readRepositoryFile(t, "docker/Dockerfile")
	entrypoint := readRepositoryFile(t, "docker/entrypoint.sh")
	example := readRepositoryFile(t, "deploy/waf.yaml.example")

	for label, content := range map[string]string{
		"Dockerfile": dockerfile,
		"entrypoint": entrypoint,
	} {
		if regexp.MustCompile(`usermod\s+-aG\s+waf\s`).MatchString(content) {
			t.Fatalf("%s adds www-data to control-plane group waf", label)
		}
	}

	requireContains(t, dockerfile, "groupadd --system waf-events", "Dockerfile")
	requireContains(t, dockerfile, "usermod -aG waf-events www-data", "Dockerfile")
	requireContains(t, dockerfile, "install -d -m 0750 -o root -g waf /run/waf", "Dockerfile")
	requireContains(t, dockerfile, "install -d -m 2750 -o waf -g waf-events /run/waf-events", "Dockerfile")
	requireContains(t, dockerfile, "install -d -m 0750 -o waf -g waf /run/waf-log", "Dockerfile")
	requireContains(t, dockerfile, "install -d -m 0750 -o root -g waf /run/waf-ban", "Dockerfile")
	requireContains(t, dockerfile, "install -d -m 0710 -o root -g www-data /run/waf-nginx", "Dockerfile")
	for _, dir := range []string{"client_body_temp", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"} {
		requireContains(t, dockerfile, "/run/waf-nginx/"+dir, "Dockerfile")
	}

	requireContains(t, entrypoint, "umask 077", "entrypoint")
	requireContains(t, entrypoint, "gpasswd -d www-data waf", "entrypoint")
	requireContains(t, entrypoint, "www-data remains in group waf; refusing to start", "entrypoint")
	requireContains(t, entrypoint, `readonly RUNTIME_DIR="/run/waf"`, "entrypoint")
	requireContains(t, entrypoint, `readonly EVENTS_DIR="/run/waf-events"`, "entrypoint")
	requireContains(t, entrypoint, `readonly LOG_FORWARD_DIR="/run/waf-log"`, "entrypoint")
	requireContains(t, entrypoint, `readonly LOG_FORWARD_SOCKET="/run/waf-log/forward.sock"`, "entrypoint")
	requireContains(t, entrypoint, `readonly LOG_CONTROL_SOCKET="/run/waf-log/control.sock"`, "entrypoint")
	requireContains(t, entrypoint, `readonly BAN_DIR="/run/waf-ban"`, "entrypoint")
	requireContains(t, entrypoint, `readonly NGINX_TEMP_DIR="/run/waf-nginx"`, "entrypoint")
	requireContains(t, entrypoint, `readonly EVENTS_SOCKET="/run/waf-events/events.sock"`, "entrypoint")
	requireContains(t, entrypoint, `readonly BAN_SOCKET="/run/waf-ban/ban.sock"`, "entrypoint")
	requireContains(t, entrypoint, `readonly BAN_STATE_FILE="/var/lib/waf/ban-state.bin"`, "entrypoint")
	requireContains(t, entrypoint, `"$RUNTIME_DIR|root:waf|0750"`, "entrypoint")
	requireContains(t, entrypoint, `"$EVENTS_DIR|waf:waf-events|2750"`, "entrypoint")
	requireContains(t, entrypoint, `"$LOG_FORWARD_DIR|waf:waf|0750"`, "entrypoint")
	requireContains(t, entrypoint, `"$BAN_DIR|root:waf|0750"`, "entrypoint")
	requireContains(t, entrypoint, `"$NGINX_TEMP_DIR|root:www-data|0710"`, "entrypoint")
	for _, dir := range []string{"client_body_temp", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"} {
		requireContains(
			t,
			entrypoint,
			`"$NGINX_TEMP_DIR/`+dir+`|www-data:www-data|0700"`,
			"entrypoint",
		)
	}
	if strings.Contains(entrypoint, `"/run/waf|waf:waf|0770"`) {
		t.Fatal("entrypoint still creates /run/waf as group-writable waf:waf 0770")
	}

	// Sensitive files and generated configuration modes.
	requireContains(t, entrypoint, `chown root:root "$hash_tmp"`, "entrypoint")
	requireContains(t, entrypoint, `chown root:root "$password_tmp"`, "entrypoint")
	requireContains(t, entrypoint, `chown root:root "$ADMIN_HASH_FILE" "$INITIAL_PASSWORD_FILE"`, "entrypoint")
	requireContains(t, entrypoint, `"$INITIAL_PASSWORD_FILE|root:root|0600"`, "entrypoint")
	requireContains(t, entrypoint, `"$CONTROL_DB_FILE|waf:waf|0600"`, "entrypoint")
	requireContains(t, entrypoint, `"$EVENTS_DB_FILE|waf:waf|0600"`, "entrypoint")
	requireContains(t, entrypoint, `"$BAN_STATE_FILE|waf:waf|0600"`, "entrypoint")
	requireContains(t, entrypoint, `chmod 0440 "$yaml_tmp"`, "entrypoint")
	requireContains(t, entrypoint, `chmod 0440 "$CONFIG_FILE"`, "entrypoint")
	requireContains(t, entrypoint, `chmod 0440 "$CONTROL_HEALTH_FILE"`, "entrypoint")
	requireContains(t, entrypoint, `chmod 0640 "$DEPLOYER_SECRET_FILE"`, "entrypoint")
	requireContains(t, entrypoint, `chmod 0640 "$NGINX_MASTER_PID_FILE"`, "entrypoint")
	requireContains(t, entrypoint, `initial_password_file: %s`, "entrypoint")
	requireContains(t, entrypoint, `auth_secret_file: %s`, "entrypoint")
	requireContains(t, entrypoint, `allowed_server_uids:`, "entrypoint")
	requireContains(t, entrypoint, `ban_server_uid: 0`, "entrypoint")
	requireContains(t, entrypoint, `ban_master_pid_file: %s`, "entrypoint")
	requireContains(t, entrypoint, `client_body_temp_path "$NGINX_TEMP_DIR/client_body_temp"`, "entrypoint")
	requireContains(t, entrypoint, `migrate_legacy_active_conf`, "entrypoint")
	requireContains(t, entrypoint, `waf_event_socket /run/waf/events\.sock;`, "entrypoint")

	requireContains(t, example, "logd:\n  socket: /run/waf-events/events.sock", "config example")
	requireContains(t, example, "forward_socket: /run/waf-log/forward.sock", "config example")
	requireContains(t, example, "control_socket: /run/waf-log/control.sock", "config example")
	requireContains(t, example, "\nsyslog:\n  enabled: false", "config example")
	requireContains(t, example, "sources:\n    events: true\n    audit: false", "config example")
	requireContains(t, example, "insecure_skip_verify: false", "config example")
	requireContains(t, example, "event_socket: /run/waf-events/events.sock", "config example")
	requireContains(t, example, "ban_socket: /run/waf-ban/ban.sock", "config example")
	requireContains(t, example, "ban_state: /var/lib/waf/ban-state.bin", "config example")
	requireContains(t, example, "nginx_temp_root: /run/waf-nginx", "config example")
	requireContains(t, example, "auth_secret_file: /run/waf/deployer.secret", "config example")
	requireContains(t, example, "ban_master_pid_file: /run/waf/nginx-master.pid", "config example")

	defaultConfig := config.Default()
	if defaultConfig.Logd.Socket != "/run/waf-events/events.sock" {
		t.Fatalf("default logd.socket = %q, want /run/waf-events/events.sock", defaultConfig.Logd.Socket)
	}
	if defaultConfig.Deployer.Socket != "/run/waf/deployer.sock" {
		t.Fatalf("default deployer.socket = %q, want /run/waf/deployer.sock", defaultConfig.Deployer.Socket)
	}
}

type fileModeContract struct {
	owner string
	group string
	perm  uint32
}

func permissionBits(perm uint32, user string, groups map[string]bool, owner, group string) uint32 {
	switch {
	case user == owner:
		return (perm >> 6) & 0o7
	case groups[group]:
		return (perm >> 3) & 0o7
	default:
		return perm & 0o7
	}
}

func canUse(contract fileModeContract, user string, groups map[string]bool, want uint32) bool {
	return permissionBits(contract.perm, user, groups, contract.owner, contract.group)&want == want
}

func TestWorkerPermissionBoundaryMatrix(t *testing.T) {
	t.Parallel()

	// Deployed container accounts after entrypoint isolation. www-data is a
	// member of the dedicated waf-events group only; it is not in group waf.
	workerGroups := map[string]bool{
		"www-data":   true,
		"waf-events": true,
	}
	wafGroups := map[string]bool{
		"waf": true,
	}
	const (
		userWorker = "www-data"
		userWaf    = "waf"
		rwx        = 0o7
		rx         = 0o5
		r          = 0o4
		w          = 0o2
		x          = 0o1
	)

	etcWaf := fileModeContract{owner: "root", group: "waf", perm: 0o750}
	libWaf := fileModeContract{owner: "waf", group: "waf", perm: 0o750}
	runtimeDir := fileModeContract{owner: "root", group: "waf", perm: 0o750}
	runEvents := fileModeContract{owner: "waf", group: "waf-events", perm: 0o750}
	eventsSock := fileModeContract{owner: "waf", group: "waf-events", perm: 0o660}
	runLog := fileModeContract{owner: "waf", group: "waf", perm: 0o750}
	forwardSock := fileModeContract{owner: "waf", group: "waf", perm: 0o660}
	controlSock := fileModeContract{owner: "waf", group: "waf", perm: 0o600}
	runBan := fileModeContract{owner: "root", group: "waf", perm: 0o750}
	banSock := fileModeContract{owner: "root", group: "waf", perm: 0o660}
	nginxTemp := fileModeContract{owner: "root", group: "www-data", perm: 0o710}
	workerTemp := fileModeContract{owner: "www-data", group: "www-data", perm: 0o700}

	// Worker cannot traverse/read control-plane configuration, databases, the
	// one-time password file, or the deployer control socket.
	if canUse(etcWaf, userWorker, workerGroups, x) {
		t.Fatal("worker can traverse /etc/waf")
	}
	if canUse(libWaf, userWorker, workerGroups, x) {
		t.Fatal("worker can traverse /var/lib/waf")
	}
	if canUse(runtimeDir, userWorker, workerGroups, x) {
		t.Fatal("worker can access /run/waf and the deployer socket")
	}
	wafYAML := fileModeContract{owner: "root", group: "waf", perm: 0o440}
	controlDB := fileModeContract{owner: "waf", group: "waf", perm: 0o600}
	initialPassword := fileModeContract{owner: "root", group: "root", perm: 0o600}
	deployerSock := fileModeContract{owner: "root", group: "waf", perm: 0o660}
	for name, contract := range map[string]fileModeContract{
		"waf.yaml":               wafYAML,
		"control.db":             controlDB,
		"initial-admin-password": initialPassword,
		"deployer.sock":          deployerSock,
	} {
		if canUse(contract, userWorker, workerGroups, r) || canUse(contract, userWorker, workerGroups, w) {
			t.Fatalf("worker has read/write access to %s", name)
		}
	}

	// Event ingestion remains reachable for the worker without making the
	// socket or its directory replaceable.
	if !canUse(runEvents, userWorker, workerGroups, x) {
		t.Fatal("worker cannot traverse /run/waf-events")
	}
	if !canUse(eventsSock, userWorker, workerGroups, w) {
		t.Fatal("worker cannot write to events.sock")
	}
	if canUse(runEvents, userWorker, workerGroups, w) {
		t.Fatal("worker can unlink or replace events.sock")
	}
	if !canUse(runEvents, userWaf, wafGroups, rwx) {
		t.Fatal("logd cannot manage /run/waf-events")
	}

	// Internal audit/ops ingress and control sockets use a separate waf-only
	// directory and are unreachable from NGINX workers.
	if canUse(runLog, userWorker, workerGroups, x) {
		t.Fatal("worker can traverse /run/waf-log")
	}
	if canUse(forwardSock, userWorker, workerGroups, r) ||
		canUse(forwardSock, userWorker, workerGroups, w) {
		t.Fatal("worker has access to internal log forwarding ingress")
	}
	if canUse(controlSock, userWorker, workerGroups, r) ||
		canUse(controlSock, userWorker, workerGroups, w) {
		t.Fatal("worker has access to syslog control socket")
	}
	if !canUse(forwardSock, userWaf, wafGroups, w) {
		t.Fatal("waf cannot access internal log forwarding ingress")
	}
	if !canUse(controlSock, userWaf, wafGroups, w) {
		t.Fatal("waf cannot access syslog control socket")
	}
	// NGINX worker temp storage is reachable only through a traversal-only
	// parent. The NGINX master binds ban.sock; worker 0 inherits the fd, so
	// www-data needs no filesystem access to /run/waf-ban.
	if !canUse(nginxTemp, userWorker, workerGroups, x) {
		t.Fatal("worker cannot traverse /run/waf-nginx")
	}
	if !canUse(workerTemp, userWorker, workerGroups, rwx) {
		t.Fatal("worker cannot use its NGINX temp directory")
	}
	if canUse(nginxTemp, userWorker, workerGroups, r) {
		t.Fatal("/run/waf-nginx is unnecessarily listable by the worker")
	}
	if !canUse(runBan, userWaf, wafGroups, x) {
		t.Fatal("control user waf cannot traverse /run/waf-ban")
	}
	if !canUse(banSock, userWaf, wafGroups, w) {
		t.Fatal("control user waf cannot connect to ban.sock")
	}
	if canUse(runBan, userWaf, wafGroups, w) {
		t.Fatal("control user waf can replace files in /run/waf-ban")
	}
	if canUse(runBan, userWorker, workerGroups, x) {
		t.Fatal("worker can traverse /run/waf-ban")
	}
	if canUse(runBan, userWorker, workerGroups, w) {
		t.Fatal("worker can replace files in /run/waf-ban")
	}
}
