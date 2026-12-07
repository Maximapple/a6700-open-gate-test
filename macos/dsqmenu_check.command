#!/bin/bash
# A6700 (firmware 2.00): read-only check for De-Squeeze Display native menu (D36, dsqmenu_a6700_v1).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE. Writes nothing; checks appFw.so guards, sites, pointers and RB-trees.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply dsqmenu-check "$@"
