@echo off
rem A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY - not yet tested on physical hardware:
rem Restore stock S-Log3 gamma LUTs (log3g10_a6700_v1: LG17 putback).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" log3g10-putback %*
echo.
pause
