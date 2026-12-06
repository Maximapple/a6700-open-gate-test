#!/bin/bash
# A6700 (firmware 2.00): put temporal 3DNR (V17), spatial NR and high-ISO LIM28 limiter (Z17) back to stock in cpapp-b.bin .text.
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
# Writes TEMPORARY bytes into coprocessor memory. Volatile RAM only; cold boot (battery out for 10 seconds) returns to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply nr-putback --nr-off --lim28-off "$@"
