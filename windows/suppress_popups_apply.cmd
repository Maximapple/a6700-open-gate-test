@echo off
set "VERSION=1.0"
title A6700 Suppress Popups Apply - kit %VERSION%
rem Sony A6700 (firmware 2.00): Erlla Method 13 popup suppression (hs10bit_a6700_v1 HS37 + ntscpal_a6700_v1 NP37).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
rem 100%% volatile RAM-only appFw.so patches. hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
cd /d "%~dp0"
echo ==== A6700 Suppress Popups Apply, kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
echo hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" --suppress-popups-only %*
echo.
pause
