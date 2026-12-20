#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Reproducibly builds libJit_a6700_PL19/PL20/PL29/PL30.so (play57_a6700_v1 / play57end_a6700_v1).
set -eu
H=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
OUT=${1:-$H}
mkdir -p -- "$OUT"
OUT=$(CDPATH='' cd -- "$OUT" && pwd)
PY=${ZIG_PY:-python3}
export LC_ALL=C SOURCE_DATE_EPOCH=0
cd "$H/../helper"
for L in 19 20; do
    "$PY" -m ziglang cc -target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror -fPIC -shared -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables \
        -Wl,--build-id=none -Wl,-soname,libJit.so -Wl,--no-undefined -Wl,-z,now -g0 -s -Wl,-z,max-page-size=4096 \
        -DLEVEL="$L" '-DMP_H="expected_mp_play57_a6700_v1.h"' -DAVCAM_PHYS=0x401000000UL \
        readcheck.c -o "$OUT/libJit_a6700_PL$L.so"
done
for L in 29 30; do
    "$PY" -m ziglang cc -target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror -fPIC -shared -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables \
        -Wl,--build-id=none -Wl,-soname,libJit.so -Wl,--no-undefined -Wl,-z,now -g0 -s -Wl,-z,max-page-size=4096 \
        -DLEVEL="$L" '-DAD_H="expected_ad_play57end_a6700_v1.h"' '-DMP_H="expected_mp_play57_a6700_v1.h"' -DAVCAM_PHYS=0x401000000UL \
        readcheck.c -o "$OUT/libJit_a6700_PL$L.so"
done
