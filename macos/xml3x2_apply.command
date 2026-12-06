#!/bin/bash
# A6700 (firmware 2.00): xml3x2_a6700_v1 scoped 3:2 XML sidecar + Long-GOP AVC level fix. OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply xml3x2 "$@"
