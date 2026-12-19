#!/bin/bash
# A6700 (firmware 2.00): read-only check for the Cine EI bundle (E36, i36, k36).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply cineei-check "$@"
