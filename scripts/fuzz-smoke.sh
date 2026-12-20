#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    cat <<'EOF'
WAF Go fuzz smoke runner

Usage:
  scripts/fuzz-smoke.sh [--help]

Runs each Go fuzz target for a short bounded duration:
  - FuzzRenderHTTPBody  (./internal/nginxconf)

Environment:
  FUZZTIME  Per-target duration passed to go test -fuzztime (default: 2s).
            Time.Duration values such as 2s, 100ms, 1m, or Nx iteration counts
            are accepted.

The runner uses the local Go toolchain and module cache. It does not access the
network, modify source files, or leave fuzz corpus artifacts in the repository.
EOF
}

die() {
    printf 'fuzz-smoke: error: %s\n' "$*" >&2
    exit 2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (try --help)"
            ;;
    esac
done

fuzztime="${FUZZTIME:-2s}"
case "$fuzztime" in
    *[!0-9A-Za-z.]*)
        die "invalid FUZZTIME '$fuzztime' (expected a positive duration such as 2s or 1m)"
        ;;
esac
if [[ ! "$fuzztime" =~ [1-9] ]]; then
    die "invalid FUZZTIME '$fuzztime' (expected a positive duration such as 2s or 1m)"
fi

if ! command -v go >/dev/null 2>&1; then
    printf 'FAIL: go toolchain not found in PATH\n' >&2
    exit 1
fi

cd "$repo_root"

fuzz_corpus_dirs=(
    "internal/nginxconf/testdata/fuzz"
)
testdata_roots=(
    "internal/nginxconf/testdata"
)

snapshot_corpus_files() {
    local dir
    for dir in "${fuzz_corpus_dirs[@]}"; do
        if [ -d "$dir" ]; then
            find "$dir" -type f -print 2>/dev/null
        fi
    done | LC_ALL=C sort
}

snapshot_testdata_dirs() {
    local root
    for root in "${testdata_roots[@]}"; do
        if [ -d "$root" ]; then
            find "$root" -type d -print 2>/dev/null
        fi
    done | LC_ALL=C sort
}

corpus_files_before="$(snapshot_corpus_files)"
testdata_dirs_before="$(snapshot_testdata_dirs)"

# Go fuzzing writes failing inputs under <package>/testdata/fuzz. Keep the
# working tree unchanged even when a target fails by removing only artifacts
# created during this run.
cleanup_fuzz_artifacts() {
    set +e
    local file dir
    while IFS= read -r file; do
        [ -n "$file" ] || continue
        if ! grep -Fxq -e "$file" <<< "$corpus_files_before"; then
            rm -f -- "$file"
        fi
    done < <(snapshot_corpus_files)

    while IFS= read -r dir; do
        [ -n "$dir" ] || continue
        if ! grep -Fxq -e "$dir" <<< "$testdata_dirs_before"; then
            rmdir -- "$dir" 2>/dev/null || true
        fi
    done < <(snapshot_testdata_dirs | LC_ALL=C sort -r)
}

trap cleanup_fuzz_artifacts EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_fuzz() {
    local pkg="$1"
    local target="$2"

    printf '\n==> fuzz %s (%s, fuzztime=%s)\n' "$target" "$pkg" "$fuzztime"
    # One scheduler P keeps short smoke runs low-overhead and deterministic on
    # constrained hosts while still exercising mutation fuzzing.
    if env GOMAXPROCS=1 GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly \
        go test "$pkg" -run='^$' -fuzz="^${target}$" -fuzztime="$fuzztime"; then
        printf 'PASS: %s\n' "$target"
        return 0
    fi
    printf 'FAIL: %s\n' "$target" >&2
    return 1
}

failed=0
run_fuzz ./internal/nginxconf FuzzRenderHTTPBody || failed=1

if [ "$failed" -ne 0 ]; then
    printf '\nFAIL: fuzz smoke failed\n' >&2
    exit 1
fi

printf '\nPASS: fuzz smoke\n'
