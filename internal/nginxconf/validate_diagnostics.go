package nginxconf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/domain"
)

type preparedDiagnostics struct {
	statusPath  string
	metricsPath string
	listenAddr  string
	listenPort  int
}

func prepareDiagnostics(input Diagnostics) (preparedDiagnostics, error) {
	out := preparedDiagnostics{
		statusPath:  input.StatusPath,
		metricsPath: input.MetricsPath,
	}
	if out.statusPath == "" {
		out.statusPath = DefaultStatusPath
	}
	if out.metricsPath == "" {
		out.metricsPath = DefaultMetricsPath
	}
	if err := validateLocationPath("diagnostics.status_path", out.statusPath); err != nil {
		return preparedDiagnostics{}, err
	}
	if err := validateLocationPath("diagnostics.metrics_path", out.metricsPath); err != nil {
		return preparedDiagnostics{}, err
	}
	if out.statusPath == out.metricsPath {
		return preparedDiagnostics{}, errors.New(
			"diagnostics.status_path and diagnostics.metrics_path must differ",
		)
	}
	statusListen := input.StatusListen
	if statusListen == "" {
		statusListen = DefaultStatusListen
	}
	addr, port, err := parseDiagnosticsListen(
		"diagnostics.status_listen",
		statusListen,
	)
	if err != nil {
		return preparedDiagnostics{}, err
	}
	out.listenAddr = addr
	out.listenPort = port
	return out, nil
}

// ValidateDiagnosticsListen validates the diagnostics status_listen setting
// using the same canonical loopback address:port contract as the renderer.
// An empty value selects DefaultStatusListen.
func ValidateDiagnosticsListen(value string) error {
	if value == "" {
		return nil
	}
	_, _, err := parseDiagnosticsListen("status_listen", value)
	return err
}

func parseDiagnosticsListen(field, value string) (string, int, error) {
	if !utf8.ValidString(value) || domain.HasUnsafeASCII(value) ||
		strings.ContainsAny(value, "\"'\\;{}#$") {
		return "", 0, fmt.Errorf("%s: contains unsafe characters", field)
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, fmt.Errorf(
			"%s: must be a canonical loopback IP:port such as 127.0.0.1:18080",
			field,
		)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || !addr.Unmap().IsLoopback() {
		return "", 0, fmt.Errorf("%s: must bind a loopback IPv4 or IPv6 address", field)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("%s: port must be between 1 and 65535", field)
	}
	canonicalAddr := addr.Unmap().String()
	canonical := domain.FormatListenAddress(canonicalAddr, port)
	if value != canonical {
		return "", 0, fmt.Errorf("%s: must be canonical %q", field, canonical)
	}
	return canonicalAddr, port, nil
}
