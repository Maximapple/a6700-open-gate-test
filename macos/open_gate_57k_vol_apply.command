#!/bin/bash
# A6700 (firmware 2.00): apply volatile 5.76K state (L13 + L5 + KV43 + K19 + S16; zero BKID 0x00030072 NVRAM writes). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply apply57-vol "$@"
