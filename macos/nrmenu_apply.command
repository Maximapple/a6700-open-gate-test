#!/bin/bash
# A6700 (firmware 2.00): apply nrmenu_a6700_v1 (v2 async Video NR Custom Key Shooting slot 5 + 2560p classifiers). OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply nrmenu "$@"
