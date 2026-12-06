#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ct6="$here/../../../windows/tools/camera_tests/CT6_memory_read_check"
out="$ct6/helper_a6700"
py="${PYTHON:-python3}"
cpapp="${1:?usage: build.sh /path/to/cpapp-b.bin /path/to/libsencore.so}"
sen="${2:?usage: build.sh /path/to/cpapp-b.bin /path/to/libsencore.so}"

"$py" -B "$here/gen_a6700_ibisroll.py" --cpapp "$cpapp"
for lvl in 16 17; do
  "$py" -m ziglang cc -target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror \
    -fPIC -shared -nostdlib -ffreestanding -fno-stack-protector -fno-builtin \
    -fno-asynchronous-unwind-tables -Wl,-soname,libJit.so -Wl,--no-undefined -Wl,-z,now \
    -g0 -s -Wl,-z,max-page-size=4096 \
    -DLEVEL="$lvl" -DWORDS_H='"expected_words_ibisroll_a6700_v1.h"' \
    -I "$here" -I "$ct6/helper" "$ct6/helper/readcheck.c" "$sen" \
    -o "$out/libJit_a6700_ibis${lvl}.so"
done
