#!/bin/bash
# A6700 (firmware 2.00): ibisroll_a6700_v1 4-Axis Anamorphic IBIS Roll Lock (B16). OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply ibis-roll-lock "$@"
