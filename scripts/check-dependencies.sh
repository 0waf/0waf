#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    cat <<'EOF'
WAF dependency and security check

Usage:
  scripts/check-dependencies.sh [--require-govulncheck] [--allow-missing-govulncheck] [--help]

Runs the dependency and vulnerability checks for this repository from the
repository root:
  1. effective Go version selected by the module toolchain directive
  2. go mod verify
  3. go list -m all, printed as a sorted module summary
  4. govulncheck ./... using WAF_GOVULNCHECK or govulncheck from PATH

The script never writes repository artifacts; temporary files live in a
private temporary directory that is removed on exit. The script does not
install govulncheck or other tools; CI and release jobs install a pinned
govulncheck before calling it. A missing tool fails the check by default so
release gates cannot silently skip scanning. Go commands honor the module toolchain
directive with GOTOOLCHAIN=auto and run standalone with GOFLAGS=-mod=readonly
so a clean CI checkout can resolve missing modules through the configured Go
proxy before verification.

Environment:
  WAF_GOVULNCHECK  Optional explicit path to a govulncheck executable. When
                   set to a non-executable path the script fails; when unset
                   govulncheck is resolved from PATH.
  TMPDIR           Optional directory used for temporary files.

If govulncheck is unavailable, the script prints a failure and exits non-zero.
Local development can explicitly opt out with --allow-missing-govulncheck;
CI and release jobs must not use that flag.

Options:
  --require-govulncheck        Explicit CI/release gate (also the default)
  --allow-missing-govulncheck  Explicit local opt-out when the tool is absent
  -h, --help                   Show this help and exit
EOF
}

die() {
    printf 'check-dependencies: error: %s\n' "$*" >&2
    exit 1
}

usage_error() {
    printf 'check-dependencies: error: %s\n' "$*" >&2
    exit 2
}

allow_missing_govulncheck=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --allow-missing-govulncheck)
            allow_missing_govulncheck=1
            ;;
        --require-govulncheck)
            allow_missing_govulncheck=0
            ;;
        *)
            usage_error "unknown argument: $1 (try --help)"
            ;;
    esac
    shift
done

command -v go >/dev/null 2>&1 || die "go toolchain is required"

tmp_dir=""
cleanup() {
    set +e
    if [ -n "${tmp_dir:-}" ] && [ -d "$tmp_dir" ]; then
        rm -rf -- "$tmp_dir"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/waf-deps.XXXXXX")" \
    || die "could not create temporary directory"

run_go() {
    (
        cd "$repo_root" &&
            env GOWORK=off GOTOOLCHAIN=auto GOFLAGS=-mod=readonly \
                go "$@"
    )
}

run_go_tool() {
    local tool="$1"
    shift
    (
        cd "$repo_root" &&
            env GOWORK=off GOTOOLCHAIN=auto "$tool" "$@"
    )
}

printf '== go version ==\n'
if ! run_go env GOVERSION \
    > "$tmp_dir/go-version.out" 2> "$tmp_dir/go-version.err"; then
    printf 'FAIL: could not determine effective Go version\n' >&2
    sed -n '1,80p' "$tmp_dir/go-version.err" >&2
    exit 1
fi
go_version="$(tr -d '\r\n' < "$tmp_dir/go-version.out")"
if [ -z "$go_version" ]; then
    die "go env GOVERSION returned an empty Go version"
fi
printf 'Go version: %s\n' "$go_version"
printf 'PASS: go version\n'

printf '== go mod verify ==\n'
if ! run_go mod verify > "$tmp_dir/go-mod-verify.out" 2>&1; then
    printf 'FAIL: go mod verify failed\n' >&2
    sed -n '1,80p' "$tmp_dir/go-mod-verify.out" >&2
    exit 1
fi
printf 'PASS: go mod verify\n'

printf '== go list -m all (sorted) ==\n'
if ! run_go list -m all \
    > "$tmp_dir/go-modules.raw" 2> "$tmp_dir/go-modules.err"; then
    printf 'FAIL: go list -m all failed\n' >&2
    sed -n '1,80p' "$tmp_dir/go-modules.err" >&2
    exit 1
fi
LC_ALL=C sort -u "$tmp_dir/go-modules.raw" > "$tmp_dir/go-modules.sorted"
if [ ! -s "$tmp_dir/go-modules.sorted" ]; then
    die "go list -m all returned no modules"
fi
module_count="$(wc -l < "$tmp_dir/go-modules.sorted" | tr -d '[:space:]')"
printf 'Go modules (%s, sorted):\n' "$module_count"
cat "$tmp_dir/go-modules.sorted"
printf 'PASS: go list -m all\n'

printf '== govulncheck ==\n'
govulncheck_bin=""
if [ -n "${WAF_GOVULNCHECK:-}" ]; then
    if [ ! -f "$WAF_GOVULNCHECK" ] || [ ! -x "$WAF_GOVULNCHECK" ]; then
        die "WAF_GOVULNCHECK is not an executable file: $WAF_GOVULNCHECK"
    fi
    case "$WAF_GOVULNCHECK" in
        /*)
            govulncheck_bin="$WAF_GOVULNCHECK"
            ;;
        *)
            govulncheck_dir="$(cd -- "$(dirname -- "$WAF_GOVULNCHECK")" && pwd)" \
                || die "could not resolve WAF_GOVULNCHECK path: $WAF_GOVULNCHECK"
            govulncheck_bin="$govulncheck_dir/$(basename -- "$WAF_GOVULNCHECK")"
            ;;
    esac
fi
if [ -z "$govulncheck_bin" ] && command -v govulncheck >/dev/null 2>&1; then
    govulncheck_bin="$(command -v govulncheck)"
fi

if [ -z "$govulncheck_bin" ]; then
    if [ "$allow_missing_govulncheck" -eq 1 ]; then
        printf 'SKIP: govulncheck not installed (explicit --allow-missing-govulncheck)\n'
        exit 0
    fi
    printf 'FAIL: govulncheck not installed\n' >&2
    printf 'Install it with: go install golang.org/x/vuln/cmd/govulncheck@v1.11.0\n' >&2
    printf 'CI and release gates must not pass --allow-missing-govulncheck.\n' >&2
    exit 1
fi

if ! run_go_tool "$govulncheck_bin" ./...; then
    printf 'FAIL: govulncheck reported findings or failed\n' >&2
    exit 1
fi
printf 'PASS: govulncheck completed without findings\n'
