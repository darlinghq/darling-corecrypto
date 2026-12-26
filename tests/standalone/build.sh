#!/bin/bash
# Build one test of this directory together with the library sources and run it.
#   tests/standalone/build.sh <test> [test arguments...]
# CC selects the compiler (default clang), CFLAGS adds flags (-DDEBUG, ...).
set -euo pipefail
C=$(dirname "$0")/../..
name=${1:?usage: build.sh <test> [test arguments...]}
shift

read -ra extra <<<"${CFLAGS:-}"
mapfile -t sources < <(sed -n '/set(corecrypto_sources/,/^)/p' "$C/CMakeLists.txt" | grep 'src/' | tr -d '\t ')
mapfile -t pqc_dirs < <(find "$C/src/pqc" -mindepth 1 -type d)
mapfile -t pqc_sources < <(find "$C/src/pqc" -name '*.c')

if [[ $(uname -m) == aarch64 ]]; then
	# without it cc_unit is 32-bit
	extra+=(-D__arm64__)
fi

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
"${CC:-clang}" -O2 -fsanitize=address,undefined -fno-sanitize-recover=all -w \
	-I"$C/include" "${pqc_dirs[@]/#/-I}" "${extra[@]}" \
	"${sources[@]/#/$C/}" "${pqc_sources[@]}" "$C/tests/standalone/$name.c" \
	-o "$out/$name"
"$out/$name" "$@"
