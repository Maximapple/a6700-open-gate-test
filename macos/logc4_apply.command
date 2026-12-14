#!/bin/bash
# A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY — not yet tested on physical hardware:
# ARRI LogC4 in place of S-Log3 (logc4_a6700_v1: LC16 apply, 100% volatile RAM).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply logc4 "$@"
