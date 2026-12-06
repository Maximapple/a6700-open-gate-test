#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out="$here/../../../windows/tools/camera_tests/CT6_memory_read_check/helper_a6700"
py="${PYTHON:-python3}"
mpr="${1:?usage: build.sh /path/to/libmpr.so}"

"$py" -B "$here/build_cardspeed400_a6700.py" "$mpr" "$here/cardspeed400_a6700_v1.json"
"$py" -B "$here/gen_cardspeed400_a6700.py" "$mpr" "$here/cardspeed400_a6700_v1.json" "$here/expected_cardspeed400_a6700_v1.h"
for lvl in 36 37 38; do
  "$py" -m ziglang cc -target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror \
    -fPIC -shared -nostdlib -ffreestanding -fno-stack-protector -fno-builtin \
    -fno-asynchronous-unwind-tables -Wl,-soname,libJit.so -Wl,--no-undefined -Wl,-z,now \
    -g0 -s -Wl,-z,max-page-size=4096 \
    -DLEVEL="$lvl" -I "$here" "$here/a6700cardspeed400.c" -o "$out/libJit_a6700_cs400_c${lvl}.so"
done
"$py" -B "$here/emu_cs400_a6700.py" "$here/cardspeed400_a6700_v1.json" \
  "$out/libJit_a6700_cs400_c36.so" "$out/libJit_a6700_cs400_c37.so" "$out/libJit_a6700_cs400_c38.so" "$mpr"
