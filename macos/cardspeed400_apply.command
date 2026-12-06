#!/bin/bash
# A6700 (firmware 2.00): apply cardspeed400_a6700_v1 (c36 check + c37 apply). OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply cardspeed400 "$@"
