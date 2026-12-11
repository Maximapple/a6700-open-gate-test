#!/bin/bash
# A6700 (firmware 2.00): apply pal25_hevc_422_a6700_v1 (PAL 25p HEVC 4:2:2 10-bit via XAVC S 4K 140M). OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply pal25-hevc422 "$@"
