#!/bin/bash
# A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY — not yet tested on physical hardware:
# RED Log3G10 + RWG (LG16 + RW16 apply).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply red-curves "$@"
