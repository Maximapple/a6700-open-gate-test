#!/bin/bash
# A6700 (firmware 2.00): 6K-oversampled 1080p 59.94p/50p (fhd60_oversample_a6700_v1, OS41).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# Incompatible with Open Gate L5/T5; enforces read-only stock sensor-window guards.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply fhd60-oversample "$@"
