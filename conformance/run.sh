#!/usr/bin/env bash
# ta-dah conformance harness: proves an executor implements core/SPEC.md.
#
#   conformance/run.sh <executor command...>
#   conformance/run.sh --regen python3 executors/python/tadah.py   # rewrite expectations
#
# Examples:
#   conformance/run.sh python3 executors/python/tadah.py
#   conformance/run.sh executors/go/tadah
#   conformance/run.sh pwsh -NoProfile -File executors/powershell/tadah.ps1
#   conformance/run.sh bash executors/bash/tadah.sh
#
# Needs: bash, diff, python3 (JSON normalisation and the mock canarytokens server).
# Every case in conformance/cases/<name>/ has:
#   workspace/          a fixed workspace (key, terms, canaries, config, vault)
#   input/              (optional) data to scan, apply, restore and verify
#   bulk_extractor/     (optional) a bulk_extractor output dir to import
#   expected/           features/, vault.json, output/, restored/, verify.txt
#   ADVERSARIAL         (optional marker) skip "output is clean/idempotent" checks
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
REGEN=0
if [ "${1:-}" = "--regen" ]; then REGEN=1; shift; fi
if [ $# -eq 0 ]; then sed -n '2,12p' "$0"; exit 2; fi
EXE=("$@")
TMP=$(mktemp -d "${TMPDIR:-/tmp}/tadah-conf.XXXXXX")
MOCK_PID=
cleanup() { [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null; rm -rf "$TMP"; }
trap cleanup EXIT
PASS=0; FAIL=0; FAILED=()

say()  { printf '%s\n' "$*"; }
ok()   { PASS=$((PASS + 1)); say "  ok    $1"; }
bad()  { FAIL=$((FAIL + 1)); FAILED+=("$1"); say "  FAIL  $1"; [ -s "$TMP/why" ] && sed -n '1,40p' "$TMP/why" | sed 's/^/        /'; }
check() { local name=$1; shift; if "$@" >"$TMP/why" 2>&1; then ok "$name"; else bad "$name"; fi; }
tadah() { "${EXE[@]}" --core "$ROOT/core" --workspace "$WS" "$@"; }
jnorm() { python3 "$ROOT/conformance/tools/jsonnorm.py" "$@"; }

# expect_tree NAME EXPECTED ACTUAL: byte-identical trees (or copy in --regen mode)
expect_tree() {
  if [ $REGEN = 1 ]; then rm -rf "$2"; mkdir -p "$(dirname "$2")"; cp -r "$3" "$2"; ok "$1 (regenerated)"; return; fi
  check "$1" diff -r "$2" "$3"
}
expect_json() {  # NAME EXPECTED ACTUAL [jsonnorm flags]
  local name=$1 exp=$2 act=$3; shift 3
  if [ $REGEN = 1 ]; then mkdir -p "$(dirname "$exp")"; jnorm "$act" "$@" > "$exp"; ok "$name (regenerated)"; return; fi
  check "$name" diff <(jnorm "$exp" "$@") <(jnorm "$act" "$@")
}
expect_file() {  # NAME EXPECTED ACTUAL
  if [ $REGEN = 1 ]; then mkdir -p "$(dirname "$2")"; cp "$3" "$2"; ok "$1 (regenerated)"; return; fi
  check "$1" diff "$2" "$3"
}
status_is() { local want=$1; shift; "$@"; local got=$?; [ "$got" = "$want" ] || { echo "exit status $got, expected $want"; return 1; }; }

say "ta-dah conformance: ${EXE[*]}"

# --- CLI basics -------------------------------------------------------------
WS="$TMP/cli/ws"
say "cli"
check "--help exits 0" status_is 0 tadah --help
check "unknown command exits 2" status_is 2 tadah frobnicate
check "init creates a workspace" tadah init
check "init writes a 64-hex key" grep -Eqx '[0-9a-f]{64}' "$WS/key"
for f in .gitignore config.json terms.json canaries.json vault.json; do
  check "init writes $f" test -s "$WS/$f"
done
cp "$WS/key" "$TMP/key.1"; tadah init >/dev/null 2>&1
check "init never overwrites the key" cmp "$TMP/key.1" "$WS/key"
check "scan without a workspace fails" status_is 1 "${EXE[@]}" --core "$ROOT/core" --workspace "$TMP/nope" scan "$ROOT/conformance/cases/basic/input"

# --- cases --------------------------------------------------------------------
for CASE in "$ROOT"/conformance/cases/*/; do
  CASE=${CASE%/}; NAME=$(basename "$CASE"); E="$CASE/expected"; WS="$TMP/$NAME/ws"
  say "case $NAME"
  mkdir -p "$TMP/$NAME"; cp -r "$CASE/workspace" "$WS"
  ARGS=()
  [ -d "$CASE/input" ] && ARGS+=("$CASE/input")
  [ -d "$CASE/bulk_extractor" ] && ARGS+=(--from-bulk-extractor "$CASE/bulk_extractor")
  check "$NAME: scan" tadah scan "${ARGS[@]}"
  expect_tree "$NAME: features match" "$E/features" "$WS/features"
  check "$NAME: map" tadah map
  expect_json "$NAME: vault matches" "$E/vault.json" "$WS/vault.json"
  cp "$WS/vault.json" "$TMP/$NAME/vault.1"
  check "$NAME: map again is a no-op" tadah map
  check "$NAME: vault unchanged by second map" diff <(jnorm "$TMP/$NAME/vault.1") <(jnorm "$WS/vault.json")
  if [ -d "$CASE/input" ]; then
    OUT="$TMP/$NAME/out"; BACK="$TMP/$NAME/back"
    check "$NAME: apply" tadah apply "$CASE/input" "$OUT"
    expect_tree "$NAME: anonymised output matches" "$E/output" "$OUT"
    check "$NAME: apply refuses an existing output" status_is 1 tadah apply "$CASE/input" "$OUT"
    check "$NAME: restore" tadah restore "$OUT" "$BACK"
    expect_tree "$NAME: restored output matches" "$E/restored" "$BACK"
    # ADVERSARIAL cases glue values together (a@b.com@c.org), so a substitution can
    # create new value-shaped strings: skip the two checks that assume realistic data.
    ADV=0; [ -f "$CASE/ADVERSARIAL" ] && ADV=1
    [ $ADV = 0 ] && check "$NAME: verify output is clean" status_is 0 tadah verify "$OUT"
    tadah verify "$CASE/input" > "$TMP/$NAME/verify.txt" 2>/dev/null; RC=$?
    check "$NAME: verify input reports leaks" test "$RC" = 1
    expect_file "$NAME: verify listing matches" "$E/verify.txt" "$TMP/$NAME/verify.txt"
    # idempotence: anonymised output contains nothing new to anonymise
    [ $ADV = 1 ] && continue
    cp "$WS/vault.json" "$TMP/$NAME/vault.2"
    check "$NAME: rescan of output" tadah scan "$OUT"
    check "$NAME: remap of output" tadah map
    check "$NAME: output yields no new mappings" diff <(jnorm "$TMP/$NAME/vault.2") <(jnorm "$WS/vault.json")
  fi
done

# --- run = scan + map + apply ---------------------------------------------------
say "run"
WS="$TMP/run/ws"; mkdir -p "$TMP/run"; cp -r "$ROOT/conformance/cases/basic/workspace" "$WS"
check "run" tadah run "$ROOT/conformance/cases/basic/input" "$TMP/run/out"
check "run output equals scan+map+apply" diff -r "$ROOT/conformance/cases/basic/expected/output" "$TMP/run/out"
check "single-file apply" tadah apply "$ROOT/conformance/cases/basic/input/src/billing.py" "$TMP/run/billing.py"
check "single-file output matches" diff "$ROOT/conformance/cases/basic/expected/output/src/billing.py" "$TMP/run/billing.py"

# --- mint against a local mock of canarytokens ----------------------------------
say "mint"
python3 "$ROOT/conformance/tools/mock_canarytokens.py" --port-file "$TMP/port" --log "$TMP/mock.log" &
MOCK_PID=$!
for _ in $(seq 1 50); do [ -s "$TMP/port" ] && break; sleep 0.1; done
SERVER="http://127.0.0.1:$(cat "$TMP/port")"
WS="$TMP/mint/ws"
tadah init >/dev/null 2>&1
check "mint aws_keys" tadah mint --kind aws_keys --email ops@tadah.example --server "$SERVER"
check "mint dns + web" sh -c '"$@" --kind dns --email ops@tadah.example --server "'"$SERVER"'" && "$@" --kind web --webhook https://hooks.tadah.example/x --memo "release 42" --server "'"$SERVER"'"' _ "${EXE[@]}" --core "$ROOT/core" --workspace "$WS" mint
check "mint smtp x2" tadah mint --kind smtp --count 2 --email ops@tadah.example --server="$SERVER"
check "mint rejects unknown kinds" status_is 1 tadah mint --kind credit_card_v2 --email ops@tadah.example --server "$SERVER"
check "mint needs --email or --webhook" status_is 2 tadah mint --kind dns --server "$SERVER"
expect_json "mint: canaries.json matches" "$ROOT/conformance/mint/canaries.json" "$WS/canaries.json" --canaries
expect_file "mint: requests sent match" "$ROOT/conformance/mint/requests.jsonl" "$TMP/mock.log"

say ""
say "passed $PASS, failed $FAIL"
if [ $FAIL -gt 0 ]; then printf '  - %s\n' "${FAILED[@]}"; exit 1; fi
exit 0
