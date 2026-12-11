#!/bin/bash
# A6700 (firmware 2.00): apply lens_af_bypass_a6700_v1 (Erlla Method 05 AF capability filter bypass). OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply lens-af-bypass "$@"
