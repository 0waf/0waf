// Command renderconf renders the representative Phase 4B smoke configuration.
// It is intentionally offline: it does not publish artifacts or reload NGINX.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/tests/renderfixture"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "renderconf: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("renderconf", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	packPath := flags.String("pack", "", "absolute path to the built Pack v2")
	listenAddress := flags.String("listen-address", "127.0.0.1", "loopback listener address")
	listenPort := flags.Int("listen-port", 0, "loopback listener port")
	upstream := flags.String("upstream", "", "disposable upstream host:port")
	host := flags.String("host", renderfixture.DefaultHost, "exact server_name")
	statusPath := flags.String("status-path", nginxconf.DefaultStatusPath, "diagnostics status path")
	statusListen := flags.String("status-listen", nginxconf.DefaultStatusListen, "loopback diagnostics listener address:port")
	outPath := flags.String("out", "", "path to write the rendered http block")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if *outPath == "" {
		return fmt.Errorf("--out is required")
	}

	spec, err := renderfixture.Build(renderfixture.Options{
		PackPath:        *packPath,
		ListenAddress:   *listenAddress,
		ListenPort:      *listenPort,
		UpstreamAddress: *upstream,
		Host:            *host,
		StatusPath:      *statusPath,
		StatusListen:    *statusListen,
	})
	if err != nil {
		return err
	}

	first, err := renderfixture.RenderCombined(spec)
	if err != nil {
		return fmt.Errorf("render representative config: %w", err)
	}
	second, err := renderfixture.RenderCombined(spec)
	if err != nil {
		return fmt.Errorf("re-render representative config: %w", err)
	}
	if !bytes.Equal(first, second) {
		return fmt.Errorf("renderer output is not deterministic")
	}
	if err := renderfixture.ValidateDirectives(first); err != nil {
		return err
	}
	if err := renderfixture.ValidateStatusGuard(first, *statusPath); err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, first, 0o644); err != nil {
		return fmt.Errorf("write rendered config: %w", err)
	}

	sum := sha256.Sum256(first)
	wafDirectives := 0
	for _, line := range strings.Split(string(first), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "waf_") {
			wafDirectives++
		}
	}
	fmt.Printf(
		"rendered: path=%s bytes=%d sha256=sha256:%s\n",
		*outPath,
		len(first),
		hex.EncodeToString(sum[:]),
	)
	fmt.Printf(
		"validated: directives=whitelist status_guard=loopback-only waf_directives=%d\n",
		wafDirectives,
	)
	return nil
}
