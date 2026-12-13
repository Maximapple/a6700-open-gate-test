#!/bin/bash
# A6700 (firmware 2.00): put back volatile 5.76K state (S17 + K20 + KV44 + L6 + L14). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply putback57-vol "$@"
