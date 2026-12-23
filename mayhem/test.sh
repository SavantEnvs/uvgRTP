#!/usr/bin/env bash
#
# mayhem/test.sh — RUNS uvgRTP's own gtest suite (built by mayhem/build.sh): the in-process parser
# tests, which assert the return code and output frame of RTP packet parsing. Maps gtest to CTRF.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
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

RUNNER=build/tests/test/uvgrtp_test
[ -x "$RUNNER" ] || { echo "missing $RUNNER: mayhem/build.sh did not build the tests" >&2; exit 2; }

# In-process suites only (no sockets, no timing): RTP parser, RTP fuzz-regression, SCL/frame unit tests.
out=$("$RUNNER" --gtest_filter='RTPParser.*:RTPFuzzer.*' 2>&1)
echo "$out"
passed=$(printf '%s\n' "$out" | sed -n 's/^\[  PASSED  \] \([0-9]*\) test.*/\1/p' | tail -1)
failed=$(printf '%s\n' "$out" | sed -n 's/^\[  FAILED  \] \([0-9]*\) test.*/\1/p' | tail -1)
passed=${passed:-0}; failed=${failed:-0}
# a run that executed no tests is a failure, not a pass
[ "$passed" -gt 0 ] || failed=$(( failed + 1 ))
emit_ctrf "gtest" "$passed" "$failed" 0
