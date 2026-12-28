#!/usr/bin/env bash
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

go build -o "$TMP_DIR/hookknit" ./cmd/hookknit

"$TMP_DIR/hookknit" version | grep -q "hookknit v"

"$TMP_DIR/hookknit" demo > "$TMP_DIR/demo.txt"
grep -q "HK001" "$TMP_DIR/demo.txt"
grep -q "100/100 (Grade A)" "$TMP_DIR/demo.txt"
grep -q "4/4 passed" "$TMP_DIR/demo.txt"

"$TMP_DIR/hookknit" init "$TMP_DIR/proj" >/dev/null
"$TMP_DIR/hookknit" lint "$TMP_DIR/proj/.claude/settings.json" --format json --fail-on low | grep -q '"score": 100'
"$TMP_DIR/hookknit" test "$TMP_DIR/proj/.claude/settings.json" --format table | grep -q "4/4 passed"

echo "smoke test passed"
