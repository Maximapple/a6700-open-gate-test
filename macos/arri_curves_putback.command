#!/bin/bash
# A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY — not yet tested on physical hardware:
# Restore stock S-Gamut3.Cine + S-Log3 (AW17 + LC17 putback).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply arri-curves-putback "$@"
