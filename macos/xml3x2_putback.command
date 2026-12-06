#!/bin/bash
# A6700 (firmware 2.00): put back xml3x2_a6700_v1 (X20). OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply xml3x2-putback "$@"
