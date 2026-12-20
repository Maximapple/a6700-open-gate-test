#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Reproducibly builds libJit_a6700_OS41.so (apply) and libJit_a6700_OS42.so (putback).
# Usage: sh build_a6700_fhd60.sh [OUTPUT_DIRECTORY]
set -eu

H=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
OUT=${1:-$H}
mkdir -p -- "$OUT"
OUT=$(CDPATH='' cd -- "$OUT" && pwd)

run_cc() {
    if [ -n "${ZIG_PY:-}" ]; then
        "$ZIG_PY" -m ziglang cc "$@"
    elif [ -n "${ZIG:-}" ]; then
        "$ZIG" cc "$@"
    elif command -v zig >/dev/null 2>&1; then
        zig cc "$@"
    else
        python3 -m ziglang cc "$@"
    fi
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

export LC_ALL=C
export TMPDIR="$WORK"
export ZIG_GLOBAL_CACHE_DIR="$WORK/cache/global"
export ZIG_LOCAL_CACHE_DIR="$WORK/cache/local"
export SOURCE_DATE_EPOCH=0

cat > "$WORK/sencore_stub.c" <<'EOF'
unsigned long _Z9dmm_allocjPj(unsigned int s, unsigned int *h) { (void)s; (void)h; return 0; }
unsigned long _Z8dmm_freej(unsigned int h) { (void)h; return 0; }
unsigned int sen_dma_transfer(unsigned int d, unsigned long s, unsigned long dst, unsigned int sz) {
    (void)d; (void)s; (void)dst; (void)sz; return 0;
}
EOF

run_cc -target aarch64-linux-gnu -shared -fPIC -nostdlib \
    -Wl,--build-id=none -Wl,-soname,libsencore.so \
    "$WORK/sencore_stub.c" -o "$WORK/libsencore.so"

for level in 41 42; do
    run_cc -target aarch64-linux-gnu -shared -fPIC -O2 -s -nostdlib \
        -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
        -Wall -Wextra -Werror \
        -DLEVEL="$level" \
        '-DSITES_H="expected_sites_fhd60_oversample_a6700_v1.h"' \
        '-DBODY_TAG="a6700 2.00"' \
        -Wl,--build-id=none -Wl,--no-undefined -Wl,-z,now -Wl,-z,max-page-size=4096 \
        -Wl,-soname,libJit.so \
        "$H/../helper/fhd60_oversample.c" "$WORK/libsencore.so" \
        -o "$OUT/libJit_a6700_OS$level.so"
done
