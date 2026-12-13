#!/bin/bash
# A6700 (firmware 2.00): put back standalone volatile Movie-only HsTypeToIndex (VH42). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply vol-hstype-putback "$@"
