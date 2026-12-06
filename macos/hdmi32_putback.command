#!/bin/bash
# A6700 (firmware 2.00): Put back hdmi32_a6700_v1 (J45) to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hdmi32-putback "$@"
