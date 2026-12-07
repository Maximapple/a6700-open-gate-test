#!/bin/bash
# A6700 (firmware 2.00): put back De-Squeeze Display native menu hooks and appFw.so sites (D38, dsqmenu_a6700_v1).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE. 100% volatile RAM only.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply dsqmenu-putback "$@"
