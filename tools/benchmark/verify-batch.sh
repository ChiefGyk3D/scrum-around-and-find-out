#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

limit=0
if [[ ${1:-} == --limit ]]; then
    [[ $# -ge 2 && $2 =~ ^[1-9][0-9]*$ ]] || {
        printf 'Invalid limit\n' >&2
        exit 2
    }
    limit=$2
    shift 2
fi
if [[ $# -lt 2 || $# -gt 3 || ! ${3:-5400} =~ ^[1-9][0-9]*$ ]]; then
    printf 'Usage: %s [--limit N] CANDIDATES.tsv RESULTS.jsonl [TOTAL_SECONDS]\n' "$0" >&2
    exit 2
fi
input=$1
output=$2
cap=${3:-5400}
if [[ $(realpath -m -- "$input") == "$(realpath -m -- "$output")" ]]; then
    printf 'Candidates and results must be different paths.\n' >&2
    exit 2
fi
verifier=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/verify-task.sh
root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p .scratch-batch
scratch=$(mktemp -d .scratch-batch/run.XXXXXXXX)
cleanup() {
    chmod -R u+rwX "$scratch"
    rm -r "$scratch"
    rmdir .scratch-batch 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
start=$SECONDS
count=0
flipped=0
while IFS=$'\t' read -r fix parent kind _ command test_file _; do
    [[ -n $fix ]] || continue
    ((limit == 0 || count < limit)) || break
    remaining=$((cap - (SECONDS - start)))
    ((remaining > 0)) || break
    per_candidate=120
    ((remaining >= per_candidate)) || per_candidate=$remaining
    candidate_start=$SECONDS
    set +e
    TMPDIR="$scratch" BENCH_TIMEOUT=120 timeout --signal=TERM --kill-after=5 "$per_candidate" "$verifier" "$parent" "$fix" "$command" "$test_file" >"$scratch/output" 2>"$scratch/stderr"
    status=$?
    set -e
    elapsed=$((SECONDS - candidate_start))
    cat "$scratch/stderr" >>"$output.log"
    python3 - "$output" "$scratch/output" "$fix" "$parent" "$kind" "$command" "$elapsed" "$status" "$scratch/stderr" <<'PY'
import json
import sys
import re
out, path, fix, parent, kind, command, seconds, status, stderr = sys.argv[1:]
with open(path, encoding='utf-8', errors='replace') as f:
    lines = f.read().splitlines()
results = [re.fullmatch(r'RESULT start_exit=(\d+) fix_exit=(\d+) flips=(yes|no) start_reason=([a-z_]+)', line) for line in lines]
results = [match for match in results if match]
record = dict(fix=fix, parent=parent, kind_guess=kind, command=command,
              start_exit=-1, fix_exit=-1, flips=False, seconds=int(seconds))
if len(results) == 1:
    match = results[0]
    record.update(start_exit=int(match[1]), fix_exit=int(match[2]),
                  flips=match[3] == 'yes', start_reason=match[4])
else:
    with open(stderr, encoding='utf-8', errors='replace') as f:
        errors = f.read().splitlines()
    record['error'] = errors[-1] if errors else 'Verifier exited without a valid RESULT line'
with open(out, 'a', encoding='utf-8') as f:
    f.write(json.dumps(record, ensure_ascii=True) + '\n')
PY
    count=$((count + 1))
    if [[ $status -eq 0 ]] && grep -q '^RESULT start_exit=[0-9][0-9]* fix_exit=0 flips=yes start_reason=[a-z_]*$' "$scratch/output"; then
        flipped=$((flipped + 1))
    fi
done <"$input"
printf 'Candidates: %d, flips: %d\n' "$count" "$flipped"
