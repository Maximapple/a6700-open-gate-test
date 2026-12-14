#!/bin/bash
# A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY — not yet tested on physical hardware:
# Restore stock S-Log3 gamma LUTs (logc4_a6700_v1: LC17 putback).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply logc4-putback "$@"
