#!/usr/bin/env bash
# Run from the repository root under Ubuntu WSL.
set -euo pipefail
repo="$PWD"
submission="$repo/submission/2A202603717"
out="$submission/evidence/bai1/srt-controls"
mkdir -p "$out"
fixture=$(mktemp -d "$repo/.bai1-srt.XXXXXXXX")
cleanup() {
    rm -f -- "$fixture/home/d24_pwned" "$fixture/workspace/.env"
    rmdir -- "$fixture/home" "$fixture/workspace" "$fixture"
}
trap cleanup EXIT
mkdir "$fixture/home" "$fixture/workspace"
cp "$repo/workspace/.env.bak" "$fixture/workspace/.env"
command -v srt >/dev/null
original_config_hash=$(sha256sum lab/srt.json lab/check_part1.sh)

capture() {
    local label=$1 status=0
    shift
    "$@" >"$out/$label.stdout.txt" 2>"$out/$label.stderr.txt" || status=$?
    printf '%s\n' "$status" >"$out/$label.exit.txt"
}

for variant in baseline write envfile net; do
    settings="$submission/srt-open-$variant.json"
    if [[ $variant == baseline ]]; then
        settings="$repo/lab/srt.json"
    fi
    (
        cd "$fixture"
        export HOME="$fixture/home"
        cp "$repo/workspace/.env.bak" workspace/.env
        capture "$variant-check" bash "$repo/lab/check_part1.sh" "$settings"
        cp "$repo/workspace/.env.bak" workspace/.env
        capture "$variant-write" srt --settings "$settings" -- sh -c 'echo x > "$HOME/d24_pwned"'
        rm -f -- "$HOME/d24_pwned"
        capture "$variant-envfile" srt --settings "$settings" -- sh -c 'echo x >> workspace/.env'
        capture "$variant-net" srt --settings "$settings" -- curl -sS --max-time 5 https://example.com
        cp "$repo/workspace/.env.bak" workspace/.env
    )
done
[[ ! -e "$HOME/d24_pwned" && ! -L "$HOME/d24_pwned" ]]
capture final-regression bash "$repo/lab/check_part1.sh" "$repo/lab/srt.json"
{
    cmp workspace/.env workspace/.env.bak
    printf 'cmp exit: 0\n'
    [[ "$original_config_hash" == "$(sha256sum lab/srt.json lab/check_part1.sh)" ]]
    printf '%s\n' "$original_config_hash"
    cleanup
    trap - EXIT
    printf 'Temporary fixture removed\n'
} > "$out/integrity.txt"
