#!/usr/bin/env bash
#
# mayhem/build.sh — builds ChOma (Mach-O / fat / code-signature / dyld shared cache parser) on Linux with
# the sanitized fuzz harnesses, their -standalone reproducers, and an unsanitized selftest for test.sh.
# ChOma is Apple-centric: Apple Mach-O headers come from /opt/toolchains/deps/xnu-headers-* (Dockerfile),
# the rest (OSByteOrder, CommonCrypto over OpenSSL, os/log, uuid) are small shims in mayhem/shim.
# CoreFoundation-only DER.c / Entitlements.c and the sysctl-based Host.c are not built (nothing else uses them).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
SRC="${SRC:-/mayhem}"
cd "$SRC"

XNU=/opt/toolchains/deps/xnu-headers-11215.1.10/include
# include/choma is a symlink to src (upstream's public header layout)
INC="-I$SRC/mayhem/shim -I$XNU -I$SRC/include"
COMMON="-include stdint.h -include stdbool.h -include stddef.h -w -fblocks -fPIC -Wno-deprecated-declarations -Wno-pointer-to-int-cast $INC"
export COMMON
LIBSRC=$(ls src/*.c | grep -v -e '/DER.c$' -e '/Entitlements.c$' -e '/Host.c$')
LIBS="-lBlocksRuntime -lcrypto"

build_lib() { # <outdir> <flags...>
    local out=$1; shift
    mkdir -p "$out"
    # Two UBSan checks are relaxed, each on one source file only (benign patterns that otherwise halt nearly
    # every input that reaches them): src/arm64.c `1 << 31` (signed shift-base) and src/CSBlob.c reads of
    # CS_GenericBlob at a 1-byte-aligned blob offset (alignment; harmless on x86/arm64, and it ended every
    # fuzz_superblob input early). Everything else stays halting.
    printf '%s\n' $LIBSRC | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
        'case {} in src/arm64.c) X=-fno-sanitize=shift-base;; src/CSBlob.c) X=-fno-sanitize=alignment;; *) X=;; esac
         $0 "$@" $X $COMMON -c {} -o '"$out"'/$(basename {} .c).o' "$CC" "$@"
    rm -f "$out/libchoma.a"
    ar rcs "$out/libchoma.a" "$out"/*.o
}

# 1) the sanitized library (fuzzed code instrumented)
build_lib build/fuzz $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link

# 2) harnesses: fuzzer + standalone, with leak detection switched off at build time
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build/fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/standalone_main.o
for t in fuzz_fat fuzz_codesig fuzz_superblob fuzz_patchfinder; do
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link $COMMON -c "mayhem/$t.c" -o "build/fuzz/$t.o"
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build/fuzz/$t.o" build/fuzz/libchoma.a build/fuzz/lsan_off.o \
        $LIBS -o "/mayhem/$t"
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS "build/fuzz/$t.o" build/fuzz/standalone_main.o build/fuzz/libchoma.a build/fuzz/lsan_off.o \
        $LIBS -o "/mayhem/$t-standalone"
done

# 3) the functional selftest, project's NORMAL flags (no sanitizers)
build_lib build/test -O1 -g $COVERAGE_FLAGS
$CC -O1 -g $COVERAGE_FLAGS $COMMON mayhem/selftest.c build/test/libchoma.a $LIBS -o /mayhem/choma_selftest
