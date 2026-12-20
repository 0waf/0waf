#!/usr/bin/env bash
# Public-boundary and local Markdown link checker for the 0waf repository.
#
# The script scans every tracked text file for patterns that must not appear
# in the public repository, then verifies that relative Markdown links resolve
# to existing files in this worktree. External http(s) links are ignored.

set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

failures=0

err() {
    printf 'ERROR: %s\n' "$*" >&2
}

# Keep sensitive patterns split so this script never matches itself.
# Pure product names such as "libwaf" are allowed; only private paths,
# private repository URLs, internal host/path markers, and retired labels are
# rejected.
forbidden_patterns=(
    'libwaf''/src'
    'modules/''nginx/'
    'tools/''waf-eval.c'
    'tools/''waf-pack-check.c'
    'git.''seclover.com'
    '/home''/admin'
    'waf''analysis'
    'github.com/0waf/''libwaf'
    'github.com/0waf/''waf-rule-manager'
    'opencode''.json'
    'GeoLite2-''Country'
    '仅供''内部使用'
    '内部使用、''不对外分发'
)

is_allowed_match() {
    local pattern="$1"
    local file="$2"
    local content="$3"
    local trimmed="$content"

    trimmed="${trimmed#"${trimmed%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"

    # .gitignore legitimately lists the local editor file name as an ignore
    # rule; it must still be rejected if tracked anywhere else.
    if [[ "$file" == ".gitignore" && "$pattern" == 'opencode''.json' && "$trimmed" == "$pattern" ]]; then
        return 0
    fi

    # The Web UI wrapper test asserts that the E2E helper script never embeds
    # the host-specific home directory prefix. Allow only those exact guard
    # lines, not arbitrary references in the test file.
    if [[ "$file" == "tests/webui/e2e_web_ui_test.go" && "$pattern" == '/home''/admin' ]]; then
        if [[ "$trimmed" == 'if strings.Contains(text, "/home''/admin") {' ]] ||
            [[ "$trimmed" == 't.Fatal("script contains a host-specific /home''/admin path")' ]]; then
            return 0
        fi
    fi

    return 1
}

check_forbidden_patterns() {
    printf '==> Checking forbidden public-boundary patterns...\n'

    local -a tracked_paths=()
    local path
    while IFS= read -r -d '' path; do
        tracked_paths+=("$path")
    done < <(git ls-files -z)

    if [[ "${#tracked_paths[@]}" -eq 0 ]]; then
        printf '  no tracked files found\n'
        return 0
    fi

    local pattern
    for pattern in "${forbidden_patterns[@]}"; do
        for path in "${tracked_paths[@]}"; do
            if [[ "$path" == *"$pattern"* ]]; then
                err "tracked path contains forbidden pattern: $path (pattern: $pattern)"
                failures=$((failures + 1))
            fi
        done
    done

    # git grep -I skips binary files and searches the working tree of tracked
    # files. Excluding the generated lockfile keeps the scan fast and avoids
    # irrelevant third-party package metadata.
    local matches line file line_no content
    for pattern in "${forbidden_patterns[@]}"; do
        if matches="$(git grep -I -n -F -e "$pattern" -- . ':(exclude)web/pnpm-lock.yaml' 2>/dev/null)"; then
            while IFS= read -r line; do
                [[ -n "$line" ]] || continue
                file="${line%%:*}"
                line_no="${line#*:}"
                line_no="${line_no%%:*}"
                content="${line#*:*:}"
                if is_allowed_match "$pattern" "$file" "$content"; then
                    continue
                fi
                err "forbidden pattern '$pattern' at $file:$line_no"
                failures=$((failures + 1))
            done <<< "$matches"
        fi
    done

    printf '  scanned %d tracked files against %d forbidden patterns\n' \
        "${#tracked_paths[@]}" "${#forbidden_patterns[@]}"
}

trim_space() {
    local value="$1"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s' "$value"
}

check_markdown_links() {
    printf '==> Checking Markdown local links...\n'

    local -a markdown_files=()
    local file
    while IFS= read -r -d '' file; do
        markdown_files+=("$file")
    done < <(git ls-files -z -- '*.md' '*.markdown')

    if [[ "${#markdown_files[@]}" -eq 0 ]]; then
        printf '  no tracked Markdown files found\n'
        return 0
    fi

    local line line_no in_fence fence_marker rest link target link_path candidate
    local dir
    for file in "${markdown_files[@]}"; do
        dir="$(dirname -- "$file")"
        line_no=0
        in_fence=0
        fence_marker=""

        while IFS= read -r line || [[ -n "$line" ]]; do
            line_no=$((line_no + 1))

            if [[ "$in_fence" -eq 0 ]]; then
                if [[ "$line" =~ ^[[:space:]]*(\`\`\`|~~~) ]]; then
                    in_fence=1
                    fence_marker="${BASH_REMATCH[1]}"
                    continue
                fi
            else
                if [[ "$line" =~ ^[[:space:]]*${fence_marker} ]]; then
                    in_fence=0
                    fence_marker=""
                fi
                continue
            fi

            rest="$line"
            while [[ "$rest" == *']('* ]]; do
                rest="${rest#*']('}"
                [[ "$rest" == *')'* ]] || break
                link="${rest%%')'*}"
                target="$(trim_space "$link")"

                if [[ "$target" == \<* ]]; then
                    target="${target#<}"
                    target="${target%%>*}"
                else
                    target="${target%%[[:space:]]*}"
                fi

                [[ -n "$target" ]] || continue
                [[ "$target" == \#* ]] && continue
                [[ "$target" == //* ]] && continue
                if [[ "$target" =~ ^[A-Za-z][A-Za-z0-9+.-]*: ]]; then
                    continue
                fi

                link_path="${target%%#*}"
                link_path="${link_path%%\?*}"
                link_path="${link_path//%20/ }"
                [[ -n "$link_path" ]] || continue

                if [[ "$link_path" == /* ]]; then
                    candidate="$repo_root/${link_path#/}"
                else
                    candidate="$dir/$link_path"
                fi

                if [[ ! -e "$candidate" ]]; then
                    err "broken local Markdown link at $file:$line_no: $target (resolved: $candidate)"
                    failures=$((failures + 1))
                fi
            done
        done < "$file"
    done

    printf '  checked %d Markdown files\n' "${#markdown_files[@]}"
}

check_forbidden_patterns
check_markdown_links

if [[ "$failures" -gt 0 ]]; then
    printf '\nPublic boundary check FAILED with %d error(s).\n' "$failures" >&2
    exit 1
fi

printf '\nPublic boundary check PASSED.\n'
