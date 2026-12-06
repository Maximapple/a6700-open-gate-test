#!/bin/bash
# A6700 (firmware 2.00): unlock third-party / non-InfoLITHIUM battery percentage display and caution bypass (B37, battpct_a6700_v1).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
# Writes TEMPORARY bytes into appFw.so in main-processor memory (one step). Volatile RAM only; cold boot (battery out for 10 seconds) returns to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply battpct "$@"
