#!/bin/bash
# A6700 (firmware 2.00): apply 9-ratio De-Squeeze Display native menu (D37, dsqmenu_a6700_v1).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
# Writes TEMPORARY bytes into appFw.so in main-processor memory. 100% volatile RAM only; cold boot (battery out 10s) returns to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply dsqmenu "$@"
