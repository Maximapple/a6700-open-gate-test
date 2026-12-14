#!/bin/bash
# A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY — not yet tested on physical hardware:
# Restore stock S-Gamut3.Cine Table A matrices (rwg_a6700_v1: RW17 putback).
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply rwg-putback "$@"
