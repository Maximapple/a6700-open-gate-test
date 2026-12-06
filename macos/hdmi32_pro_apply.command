#!/bin/bash
# A6700 (firmware 2.00): HDMI Cinema OSD / VDF & chunk 0x17 3:2 OSD preservation (O47, hdmi32_pro_a6700_v1).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00). Volatile RAM only.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hdmi32-pro "$@"
