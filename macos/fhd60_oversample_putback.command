#!/bin/bash
# A6700 (firmware 2.00): put 1080p 59.94p/50p back to stock 0x0B20 readout (OS42).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# A cold boot (battery out for 10 seconds) also returns the camera to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply fhd60-oversample-putback "$@"
