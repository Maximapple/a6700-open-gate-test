@echo off
title A6700 Aspect Markers Check
rem Sony A6700 (firmware 2.00): read-only check for Aspect Markers 14-ratio unlock (AS36) and Backup_write@PLT+8 clamp (AB36).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A6700 Aspect Markers Check (read-only) ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" aspect-markers-check %*
echo.
pause
