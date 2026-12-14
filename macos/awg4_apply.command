#!/bin/bash
# A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY — not yet tested on physical hardware:
# ARRI Wide Gamut 4 in place of S-Gamut3.Cine (awg4_a6700_v1: AW16 apply, Table A in 0x02a4000d).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply awg4 "$@"
