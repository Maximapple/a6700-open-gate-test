#!/bin/bash
# A6700 (firmware 2.00): put back the Cine EI bundle (k38 -> i38 -> E38).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply --cineei-only --putback "$@"
