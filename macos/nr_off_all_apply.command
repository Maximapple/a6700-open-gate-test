#!/bin/bash
# A6700 (firmware 2.00): disable temporal 3DNR (V16), spatial NR and high-ISO LIM28 limiter (Z16) in cpapp-b.bin .text (< 0xc13000).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
# Writes TEMPORARY bytes into coprocessor memory. Volatile RAM only; cold boot (battery out for 10 seconds) returns to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply nr-off --nr-off --lim28-off "$@"
