#!/bin/bash
# A6700 (firmware 2.00): apply awb_fx2_a6700_v1 (FX2 AWB Priority White +97 / Ambience -1). OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply awb-fx2 "$@"
