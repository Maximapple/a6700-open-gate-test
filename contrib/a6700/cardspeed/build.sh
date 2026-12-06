#!/bin/bash
# Build libJit_a6700_W36.so (check), W37 (apply), W38 (put back) for cardspeed_off_a6700_v1.
# OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../../../windows/tools/camera_tests/CT6_memory_read_check/helper_a6700"
PY="${PYTHON:-python3}"
export LC_ALL=C SOURCE_DATE_EPOCH=0

CC=("$PY" -m ziglang cc -target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror
    -fPIC -shared -nostdlib -ffreestanding -fno-stack-protector -fno-builtin
    -fno-asynchronous-unwind-tables -Wl,-soname,libJit.so -Wl,--no-undefined -Wl,-z,now
    -g0 -s -Wl,-z,max-page-size=4096)

for L in 36 37 38; do
  "${CC[@]}" -DLEVEL=$L "$HERE/a6700cardspeed.c" -o "$OUT/libJit_a6700_W$L.so"
  python3 -c 'import hashlib, sys; b=open(sys.argv[1],"rb").read(); print(hashlib.sha256(b).hexdigest(), len(b), sys.argv[1])' "$OUT/libJit_a6700_W$L.so"
done
