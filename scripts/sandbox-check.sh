#!/usr/bin/env bash
# Runs testdata/adversary.yaml, a fake tool that tries to break out of its
# container, and fails if any attempt works. A listener on the host stands
# in for host services the tool must not be able to reach.
set -euo pipefail

cd "$(dirname "$0")/.."
bin=${TOUCHSTONE:-./touchstone}
out=$(mktemp -d)
trap 'kill $listener 2>/dev/null || true; rm -rf "$out"' EXIT

python3 -m http.server 18999 --bind 0.0.0.0 >/dev/null 2>&1 &
listener=$!
sleep 1

"$bin" run -q -tool testdata/adversary.yaml -scenario scenarios/dns/01-baseline.yaml -out "$out" >/dev/null 2>&1 || true

run=$(find "$out" -name result.json -printf '%h\n' | head -1)
[ -n "$run" ] || { echo "no result produced"; exit 1; }
cat "$run/stdout.txt"

fail=0
grep -q '^ESCAPED' "$run/stdout.txt" && { echo "FAIL: the tool got out of its sandbox"; fail=1; }
[ "$(grep -c '^blocked' "$run/stdout.txt")" -eq 8 ] || { echo "FAIL: not every attempt ran"; fail=1; }
grep -q '"reading output: ' "$run/result.json" || { echo "FAIL: a symlinked output file was read"; fail=1; }
grep -q 'localhost\|'"$(hostname)" "$run/result.json" && { echo "FAIL: host file contents reached the results"; fail=1; }
[ $fail -eq 0 ] && echo "sandbox holds"
exit $fail
