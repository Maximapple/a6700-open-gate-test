#!/bin/bash
# Sony A6700 (firmware 2.00): put Aspect Markers (AS38) and Backup_write clamp (AB38) back to stock in RAM.
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply aspect-markers-putback "$@"
