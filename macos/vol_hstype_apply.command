#!/bin/bash
# A6700 (firmware 2.00): apply standalone volatile Movie-only HsTypeToIndex (VH41, zero BKID 0x00030072 NVRAM writes). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply vol-hstype "$@"
