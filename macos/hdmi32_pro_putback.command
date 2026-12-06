#!/bin/bash
# A6700 (firmware 2.00): Put back hdmi32_pro_a6700_v1 (O48) to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply hdmi32-pro-putback "$@"
