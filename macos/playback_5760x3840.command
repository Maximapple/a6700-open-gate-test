#!/bin/bash
# A6700 (firmware 2.00): 5.7K 10-bit in-camera playback (K19 + PL19 + PL29, STILL ONLY).
# Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37 (FX2 1.01 result is FX2-only).
# OFFLINE-EMULATED ONLY — not yet tested on physical A6700 hardware.
# WRITES into the camera's memory only. A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply playback57 "$@"
