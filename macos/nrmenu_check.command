#!/bin/bash
# A6700 (firmware 2.00): read-only check of nrmenu_a6700_v1 (Video NR Custom Key menu + 2560p classifiers).
# READ-ONLY: nothing in the camera's memory or settings is changed. Extra options are passed on, e.g.  --dry-run  --selftest
cd "$(dirname "$0")" || exit 1
read -r -p "Firmware version shown in the camera's menu (Setup, Version), e.g. 2.00: " FWV
exec "$PWD/run.sh" run NR36 --go --firmware-shown "$FWV" "$@"
