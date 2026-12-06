#!/bin/bash
# A6700 (firmware 2.00): Put back full card-speed check (W38, cardspeed_off_a6700_v1) to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply cardspeed-putback "$@"
