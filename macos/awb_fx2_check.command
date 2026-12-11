#!/bin/bash
# A6700 (firmware 2.00): read-only check of awb_fx2_a6700_v1 (FX2 AWB Priority White +97 / Ambience -1).
# READ-ONLY: nothing in the camera's memory or settings is changed. Extra options are passed on, e.g.  --dry-run  --selftest
cd "$(dirname "$0")" || exit 1
read -r -p "Firmware version shown in the camera's menu (Setup, Version), e.g. 2.00: " FWV
exec "$PWD/run.sh" run AWB15 --go --firmware-shown "$FWV" "$@"
