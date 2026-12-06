#!/bin/bash
# A6700 (firmware 2.00): put back third-party battery % display and caution bypass (B38, battpct_a6700_v1).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
# Volatile RAM only; cold boot returns to stock.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply battpct-putback "$@"
