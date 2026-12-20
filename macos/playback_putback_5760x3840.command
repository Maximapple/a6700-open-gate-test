#!/bin/bash
# A6700 (firmware 2.00): put back 5.7K in-camera playback (PL30 -> PL20 -> K20).
# OFFLINE-EMULATED ONLY — not yet tested on physical A6700 hardware.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply playback57-putback "$@"
