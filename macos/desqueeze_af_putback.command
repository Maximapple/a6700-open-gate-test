#!/bin/bash
# A6700 (firmware 2.00): Put back desqueeze_af_a6700_v1 (U51) to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply desqueeze-af-putback "$@"
