#!/bin/bash
# A6700 (firmware 2.00): Clean 3:2 pillarboxed HDMI & uncropped anamorphic HDMI de-squeeze (J44, hdmi32_a6700_v1).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00). Volatile RAM only.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hdmi32 "$@"
