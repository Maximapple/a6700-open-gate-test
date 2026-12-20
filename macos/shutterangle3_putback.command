#!/bin/bash
# A6700 (firmware 2.00): put back True Shutter Angle 3.0 (C38, shutterangle3_a6700_v1).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE. Removes the 14 appFw.so hooks and zeroes the RX cave.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply shutterangle3-putback "$@"
