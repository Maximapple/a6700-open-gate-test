#!/bin/bash
# A6700 (firmware 2.00): read-only check for cardspeed400_a6700_v1 (c36). OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply cardspeed400-check "$@"
