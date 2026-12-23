#!/usr/bin/env bash
# mayhem/build.sh — builds the sanitized uvgRTP static library, the fuzz harnesses (+ standalone
# reproducers) and, with the project's NORMAL flags, uvgRTP's own gtest suite for mayhem/test.sh.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export CC CXX
# SanCov edge instrumentation for the library, so the fuzzer sees coverage inside uvgRTP
# UBSan's `alignment` check is relaxed (only that check): the library reads wire fields with
# `*(uint32_t*)&buf[i]` casts on unaligned datagram offsets (e.g. srtcp.cc:56), a benign misaligned load on
# x86 that would halt every input before the parsers' real bugs are reached. ASan and the rest of UBSan stay halting.
COV_FLAGS="-fsanitize=fuzzer-no-link -fno-sanitize=alignment"
GTEST_SRC=/opt/toolchains/deps/googletest-1.16.0/src

cd "$SRC"

# 1) sanitized library; no log output (UVGRTP_DISABLE_PRINTS), no tests/examples
cmake -S . -B build/fuzz -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS $COV_FLAGS" \
  -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS $COV_FLAGS" \
  -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O1" -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O1" \
  -DUVGRTP_DISABLE_TESTS=ON -DUVGRTP_DISABLE_EXAMPLES=ON -DUVGRTP_DISABLE_INSTALL=ON \
  -DUVGRTP_DISABLE_PRINTS=ON
cmake --build build/fuzz -j"$MAYHEM_JOBS"
LIB=$SRC/build/fuzz/libuvgrtp.a

# 2) harnesses: fuzzer + standalone, lsan hook linked in
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/standalone_main.o
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build/fuzz/lsan_off.o
for h in fuzz_rtp fuzz_rtcp fuzz_srtp fuzz_srtcp fuzz_h26x fuzz_zrtp; do
  $CXX -std=c++17 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -D__RTP_SILENT__ -I include -I src -I build/fuzz/include -I build/fuzz $COV_FLAGS -c "mayhem/$h.cc" -o "build/fuzz/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build/fuzz/$h.o" build/fuzz/lsan_off.o "$LIB" -lcryptopp -lpthread -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS build/fuzz/standalone_main.o "build/fuzz/$h.o" build/fuzz/lsan_off.o "$LIB" -lcryptopp -lpthread -o "$SRC/$h-standalone"
done

# 3) upstream's gtest suite with NORMAL flags (googletest from the pre-fetched copy, no network)
cmake -S . -B build/tests -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" \
  -DUVGRTP_DISABLE_EXAMPLES=ON -DUVGRTP_DISABLE_INSTALL=ON -DUVGRTP_DISABLE_PRINTS=ON \
  -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST="$GTEST_SRC" -DFETCHCONTENT_FULLY_DISCONNECTED=ON
cmake --build build/tests -j"$MAYHEM_JOBS" --target uvgrtp_test
