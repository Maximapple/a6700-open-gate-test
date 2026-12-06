#!/bin/bash
# A6700 (firmware 2.00): Higher bitrates (G19, hbr_a6700_v1: 200/300 Mbps for 40 4K Long-GOP profiles).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00). Volatile RAM only.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hbr "$@"
