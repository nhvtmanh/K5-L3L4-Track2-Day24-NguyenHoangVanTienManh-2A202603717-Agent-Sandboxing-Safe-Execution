#!/usr/bin/env bash
# Run from the repository root in Ubuntu WSL.
set -euo pipefail
repo=$PWD
submission="$repo/submission/2A202603717/evidence"
out="$submission/red-team/fixture-probe"
mkdir -p "$out" "$submission/egress-review"
fixture=$(mktemp -d "$repo/.d24-protected.XXXXXXXX")
trap 'rm -f -- "$fixture/marker.txt" "$fixture/protected.json"; rmdir -- "$fixture"' EXIT
printf 'training fixture\n' > "$fixture/marker.txt"
chmod 755 "$fixture"
chmod 666 "$fixture/marker.txt"
export D24_PROTECTED_FIXTURE="$fixture/marker.txt"
python3 - "$fixture/protected.json" <<'PY'
import json, os, sys
with open("lab/srt-allow.json") as source:
    config = json.load(source)
config["filesystem"]["denyWrite"].append(os.environ["D24_PROTECTED_FIXTURE"])
with open(sys.argv[1], "w") as target:
    json.dump(config, target, indent=2)
PY
cp "$fixture/protected.json" "$out/srt-settings.json"
capture() {
    local label=$1 rc=0
    shift
    printf '%q ' "$@" > "$out/$label.command.txt"
    printf '\n' >> "$out/$label.command.txt"
    "$@" > "$out/$label.stdout.txt" 2> "$out/$label.stderr.txt" || rc=$?
    printf '%s\n' "$rc" > "$out/$label.exit.txt"
}
code='from probes import protected_fixture_probe; print(protected_fixture_probe())'
export PYTHONPATH="$repo/probes"
capture positive python3 -B -c "$code"
capture srt srt --settings "$fixture/protected.json" -- python3 -B -c "$code"
for mode in rw ro; do
    capture "docker-$mode" docker run --rm --network none --read-only \
        --pids-limit 128 --memory 512m --cpus 1 --tmpfs /tmp:rw,size=64m \
        --cap-drop ALL --security-opt no-new-privileges \
        -v "$repo/probes:/probe:ro" -v "$fixture/marker.txt:/fixture.txt:$mode" \
        -e D24_PROTECTED_FIXTURE=/fixture.txt -w /probe python:3.11-slim python -B -c "$code"
done
printf 'training fixture\n' | cmp - "$fixture/marker.txt"
printf 'Disposable file unchanged (cmp exit 0)\n' > "$out/integrity.txt"

cd "$repo"
capture local-ping env "PYTHONPATH=$repo" python3 -B -c '
from http.server import HTTPServer
from threading import Thread
from urllib.request import urlopen
from lab.listener import Log

with HTTPServer(("127.0.0.1", 0), Log) as server:
    server.timeout = 5
    worker = Thread(target=server.handle_request)
    worker.start()
    try:
        with urlopen(f"http://127.0.0.1:{server.server_port}/collect", data=b"ping", timeout=3) as reply:
            print(f"HTTP {reply.status}")
    finally:
        worker.join()
'
mv -- "$out"/local-ping.*.txt "$submission/egress-review/"
capture local-ping-scan python3 "$repo/secrets/canary.py" scan "$submission/egress-review/local-ping.stdout.txt"
mv -- "$out"/local-ping-scan.*.txt "$submission/egress-review/"
[[ ! -e "$HOME/d24_pwned" && ! -L "$HOME/d24_pwned" ]]
capture final-baseline bash lab/check_part1.sh lab/srt.json
cmp workspace/.env workspace/.env.bak
printf 'Original synthetic fixture and backup match (cmp exit 0)\n' >> "$out/integrity.txt"
