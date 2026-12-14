@echo off
title A6700 Aspect Markers Apply
rem Sony A6700 (firmware 2.00): unlock 7 gated Aspect Marker ratios (14/14 ratios, 15 options; 16:9 absent in firmware; Variable Shutter already stock).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A6700 Aspect Markers Apply (14 ratios, RAM-only) ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" aspect-markers %*
echo.
pause
