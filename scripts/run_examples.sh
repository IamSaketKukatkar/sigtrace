#!/usr/bin/env bash
# Regenerate everything in examples/. Run from the project root:
#   bash scripts/run_examples.sh
# Uses fixed seeds, so outputs are reproducible offline (no network).
set -euo pipefail

SIG="${SIGTRACE:-sigtrace}"
cd "$(dirname "$0")/.."
mkdir -p examples/inputs examples/out

for t in t1-b64 t2-xor t3-hmac t4-nonce t5-vm control; do
    "$SIG" lab capture --tier "$t" --count 8 --seed 7 --out "examples/inputs/$t.har"
done

"$SIG" analyze examples/inputs/t1-b64.har >examples/out/t1-b64.txt
"$SIG" analyze examples/inputs/t1-b64.har --json examples/out/t1-b64.json >/dev/null
"$SIG" analyze examples/inputs/t1-b64.har --html examples/out/t1-b64.html >/dev/null
"$SIG" analyze examples/inputs/t3-hmac.har >examples/out/t3-hmac.txt
"$SIG" analyze examples/inputs/t3-hmac.har --json examples/out/t3-hmac.json >/dev/null
"$SIG" codegen examples/inputs/t3-hmac.har --base-url 'http://127.0.0.1:8000' \
    --out examples/out/replay_t3.py

echo "Regenerated examples/."
