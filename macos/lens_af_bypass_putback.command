#!/bin/bash
# A6700 (firmware 2.00): put lens_af_bypass_a6700_v1 back to stock.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply lens-af-bypass-putback "$@"
