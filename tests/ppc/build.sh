#!/bin/bash
# Copyright (C) 2026 Lubos Dolezel
#
# Builds the corecrypto tests of tests/ for 32-bit PowerPC (Mac OS X 10.5), linked with the ppc slice of libcorecrypto, so
# that the byte order of the target is checked with the same known-answer vectors as the other slices:
# - ppc_test_corecrypto (main.c and the tests of tests/*_tests.c except ccn_tests.c and cczp_tests.c, which have only 64-bit vectors, with the vectors of scripts/generate-test-data.py),
# - ppc_test_pqc_vectors (standalone/pqc_vectors.c) and ppc_test_fips202 (standalone/fips202_vectors.c with fips202.c).
#
#   build.sh <build directory configured with DARLING_PPC> <ppc toolchain> <output directory> [<installed Darling root>]
#
# Run them in the guest (DARLING_EMU_GUESTS has ppc): `darling shell <output>/ppc_test_corecrypto` and the others each end with
# a result line and exit with 0 when every check passed.
set -e
B=$(realpath "$1")
T="$2/bin/powerpc-apple-darwin8"
OUT=$(realpath -m "$3")
ROOT=$(realpath "${4:-/usr/local/libexec/darling}")
HERE=$(dirname "$(realpath "$0")")
C=$(realpath "$HERE/../..")                 # the corecrypto source directory
D=$(realpath "$C/../../..")                 # the Darling source tree this is a submodule of (for the toolchain's includes)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$OUT"
SDK=$D/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk
python3 "$C/scripts/generate-test-data.py" "$W/test_data.h"
INCS=(-I"$C/include" -I"$C/tests/ctest" -I"$W" -I"$C/src/pqc/common")
CFLAGS=(-std=gnu11 -O1 -w -mcpu=G3 -mmacosx-version-min=10.5 -nostdinc
	-isystem "$2/lib/gcc/powerpc-apple-darwin8/$("$T-gcc" -dumpversion)/include"
	-isystem "$D/cmake/ppc/include" -include "$D/cmake/ppc/darling-gcc-compat.h"
	-I"$SDK/usr/include" -I"$B/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include")
HELPERS=""
for f in saveFP restFP saveGPR restGPR; do
	"$T-gcc" -c -x assembler-with-cpp "$D/src/external/compiler-rt/lib/builtins/ppc/$f.S" -o "$W/$f.o"
	HELPERS="$HELPERS $W/$f.o"
done
LD=$B/src/external/cctools-port/cctools/ld64/src/x86_64-apple-darwin20-ld
CRYPTO=$ROOT/usr/lib/system/libcorecrypto.dylib

link() {   # link <output> <object>...
	local out=$1; shift
	"$LD" -arch ppc -macosx_version_min 10.5 -syslibroot "$ROOT" -o "$OUT/$out" "$B/src/external/csu/ppc/crt1.10.5.o" \
		"$@" $HELPERS "$CRYPTO" -lSystem "$("$T-gcc" -print-libgcc-file-name)"
}

objects=()
# ccn_tests.c and cczp_tests.c are written for 64-bit units (their vectors are under __LP64__)
for src in main cc_tests cc_priv_tests ccdigest_tests ccaes_tests ccdes_tests; do
	"$T-gcc" "${CFLAGS[@]}" "${INCS[@]}" -c "$C/tests/$src.c" -o "$W/$src.o"
	objects+=("$W/$src.o")
done
link ppc_test_corecrypto "${objects[@]}"

"$T-gcc" "${CFLAGS[@]}" "${INCS[@]}" -c "$C/tests/standalone/pqc_vectors.c" -o "$W/pqc_vectors.o"
link ppc_test_pqc_vectors "$W/pqc_vectors.o"

"$T-gcc" "${CFLAGS[@]}" "${INCS[@]}" -I"$C/tests/standalone" -c "$C/tests/standalone/fips202_vectors.c" -o "$W/fips202_vectors.o"
"$T-gcc" "${CFLAGS[@]}" "${INCS[@]}" -c "$C/src/pqc/common/fips202.c" -o "$W/fips202.o"
"$LD" -arch ppc -macosx_version_min 10.5 -syslibroot "$ROOT" -o "$OUT/ppc_test_fips202" "$B/src/external/csu/ppc/crt1.10.5.o" \
	"$W/fips202_vectors.o" "$W/fips202.o" $HELPERS -lSystem "$("$T-gcc" -print-libgcc-file-name)"
