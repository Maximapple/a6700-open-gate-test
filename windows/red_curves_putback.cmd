@echo off
rem A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY - not yet tested on physical hardware:
rem Restore stock S-Gamut3.Cine + S-Log3 (RW17 + LG17 putback).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" red-curves-putback %*
echo.
pause
