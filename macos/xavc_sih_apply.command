#!/bin/bash
# A6700 (firmware 2.00): OPTIONAL after open_gate_apply: XAVC S-I 4K 3840x2560 HEVC 4:2:2 10-bit All-I. OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply xavc-sih "$@"
