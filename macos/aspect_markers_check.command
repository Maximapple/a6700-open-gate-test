#!/bin/bash
# Sony A6700 (firmware 2.00): read-only check for Aspect Markers 14-ratio unlock (AS36) and Backup_write@PLT+8 clamp (AB36).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
echo "==== A6700 Aspect Markers Check (read-only) ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply aspect-markers-check "$@"
