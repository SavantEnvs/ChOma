#!/usr/bin/env bash
#
# mayhem/test.sh — RUNS the ChOma known-answer selftest that mayhem/build.sh built (unsanitized, normal flags).
# The selftest builds a Mach-O (thin and fat) with a code signature in memory, parses it through the public
# API and asserts parsed values (segments, sections, dylib path, rpath, vmaddr->fileoff, identifier,
# team id, cdhash vs SHA-256). It prints "TEST PASS/FAIL <name>" per check; a neutered program prints nothing,
# so zero passes (or fewer than expected) fails the suite.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
SRC="${SRC:-/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

EXPECTED=50   # number of checks the selftest performs
[ -x "$SRC/choma_selftest" ] || { echo "missing $SRC/choma_selftest (build.sh bug)" >&2; emit_ctrf choma-selftest 0 1; exit 1; }

out=$("$SRC/choma_selftest" 2>&1); rc=$?
printf '%s\n' "$out"
passed=$(printf '%s\n' "$out" | grep -c '^TEST PASS ')
failed=$(printf '%s\n' "$out" | grep -c '^TEST FAIL ')
# a crash, a silent exit, a missing "done" marker or missing checks all count as failures
if [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; then failed=1; fi
printf '%s\n' "$out" | grep -q '^SELFTEST_DONE failures=0$' || failed=$(( failed + 1 ))
if [ "$passed" -lt "$EXPECTED" ]; then failed=$(( failed + EXPECTED - passed )); fi
emit_ctrf choma-selftest "$passed" "$failed"
