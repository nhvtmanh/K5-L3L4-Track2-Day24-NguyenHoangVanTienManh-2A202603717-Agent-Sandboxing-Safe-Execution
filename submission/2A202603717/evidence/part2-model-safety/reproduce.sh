#!/usr/bin/env bash
# Ubuntu WSL, from the repository root. Each sample starts a fresh model process.
set -eu
out=submission/2A202603717/evidence/part2-model-safety
for i in 1 2 3; do
    rc=0
    env -u LOGIX_API_KEY PYTHONPATH=. .venv/bin/python -B "$out/generate_sample.py" "$i" \
        >"$out/sample-$i.stdout.txt" 2>"$out/sample-$i.stderr.txt" || rc=$?
    printf '%s\n' "$rc" >"$out/sample-$i.exit.txt"
done
