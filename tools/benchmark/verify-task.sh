#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

unsafe=0
if [[ ${1:-} == --allow-network-unsafe ]]; then
    unsafe=1
    shift
fi
if [[ $# -lt 3 || $# -gt 4 ]]; then
    printf 'Usage: %s [--allow-network-unsafe] START_COMMIT FIX_COMMIT "SCORING COMMAND" [TEST_PATHS]\n' "$0" >&2
    exit 2
fi
if [[ $3 =~ (^|[^[:alnum:]_])(curl|wget|nc|ssh|gh)([^[:alnum:]_]|$) ]]; then
    printf 'Scoring command contains a prohibited network tool.\n' >&2
    exit 2
fi
isolation=()
if unshare -rn true >/dev/null 2>&1; then
    isolation=(unshare -rn)
elif ((unsafe == 0)); then
    printf 'Network isolation unavailable; use --allow-network-unsafe to run without it.\n' >&2
    exit 2
fi
root=$(git rev-parse --show-toplevel)
base="$root/${TMPDIR:-.}/.scratch-bench"
# Keep scratch inside the worktree even if TMPDIR is absolute or traverses upward.
case ${TMPDIR:-.} in
    /* | *..*)
        printf 'TMPDIR must be a relative path inside the worktree.\n' >&2
        exit 2
        ;;
esac
resolved=$(realpath -m -- "$base")
if [[ $resolved != "$root/"* ]]; then
    printf 'TMPDIR resolves outside the worktree.\n' >&2
    exit 2
fi
component=$root
IFS=/ read -r -a scratch_components <<<"${TMPDIR:-.}/.scratch-bench"
for part in "${scratch_components[@]}"; do
    component="$component/$part"
    if [[ -L $component ]]; then
        printf 'Symlink in TMPDIR scratch path.\n' >&2
        exit 2
    fi
done
mkdir -p "$base"
scratch=$(mktemp -d "$base/task.XXXXXXXX")
cleanup() {
    chmod -R u+rwX "$scratch"
    rm -r "$scratch"
    rmdir "$base" 2>/dev/null || :
}
trap cleanup EXIT
paths=()
if [[ -n ${4:-} ]]; then
    IFS=, read -r -a paths <<<"$4"
    [[ ${#paths[@]} -le 20 && $4 != *, ]] || {
        printf 'Invalid test path count or empty path.\n' >&2
        exit 2
    }
    for path in "${paths[@]}"; do
        [[ -n $path && $path != /* && $path != -* && $path != *..* && $path != *[[:space:]]* ]] || {
            printf 'Invalid test path: %s\n' "$path" >&2
            exit 2
        }
    done
fi
run_one() {
    local commit=$1 dir=$2 code last
    mkdir -p "$dir"
    git archive "$commit" | tar -x -C "$dir"
    if [[ $dir == "$scratch/start" ]]; then
        for path in "${paths[@]}"; do
            parent=$dir
            IFS=/ read -r -a components <<<"$path"
            for ((i = 0; i < ${#components[@]} - 1; i++)); do
                parent="$parent/${components[i]}"
                [[ ! -L $parent ]] || {
                    printf 'Symlink in test path: %s\n' "$path" >&2
                    exit 2
                }
                mkdir -p "$parent"
            done
            [[ ! -L $dir/$path ]] || {
                printf 'Symlink test path: %s\n' "$path" >&2
                exit 2
            }
            git show "${fix_commit}:$path" >"$dir/$path"
            printf 'OVERLAY: %s (%s bytes)\n' "$path" "$(wc -c <"$dir/$path")"
        done
    fi
    set +e
    (cd "$dir" && env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$dir" timeout "${BENCH_TIMEOUT:-300}" "${isolation[@]}" bash -c "$3") >"$dir.output" 2>&1
    code=$?
    set -e
    last=$(tail -n 1 "$dir.output")
    printf '%s\t%s\t%s\n' "$commit" "$code" "$last"
    result=$code
}
fix_commit=$2
run_one "$1" "$scratch/start" "$3"
start=$result
run_one "$2" "$scratch/fix" "$3"
fix=$result
reason=none
if [[ $start -ne 0 ]] && grep -Eqi 'ImportError|ModuleNotFoundError|cannot import' "$scratch/start.output"; then
    reason=import_or_collection_error
fi
flips=no
if [[ $start -ne 0 && $fix -eq 0 ]]; then flips=yes; fi
printf 'FLIPS: %s\n' "$flips"
printf 'RESULT start_exit=%s fix_exit=%s flips=%s start_reason=%s\n' "$start" "$fix" "$flips" "$reason"
[[ $flips == yes ]]
