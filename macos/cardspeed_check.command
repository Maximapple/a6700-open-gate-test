#!/bin/bash
# A6700 (firmware 2.00): Read-only check of full card-speed check off (W36, cardspeed_off_a6700_v1).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00). Writes nothing.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply cardspeed-check "$@"
