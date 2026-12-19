#!/bin/bash
# A6700 (firmware 2.00): READ-ONLY check for True Shutter Angle 3.0 (C36, shutterangle3_a6700_v1).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE. Writes nothing; checks appFw.so guards and 176 sites.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply shutterangle3-check "$@"
