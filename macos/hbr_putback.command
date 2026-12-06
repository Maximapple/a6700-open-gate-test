#!/bin/bash
# A6700 (firmware 2.00): Put back higher bitrates (G20, hbr_a6700_v1) to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hbr-putback "$@"
