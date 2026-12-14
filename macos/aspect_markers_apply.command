#!/bin/bash
# Sony A6700 (firmware 2.00): unlock 7 gated Aspect Marker ratios (14/14 ratios, 15 options; 16:9 absent in firmware; Variable Shutter already stock).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# 100% volatile RAM-only appFw.so patch (zero flash, NAND, Backup.bin, or sdboot-loader writes).
echo "==== A6700 Aspect Markers Apply (14 ratios, RAM-only) ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply aspect-markers "$@"
