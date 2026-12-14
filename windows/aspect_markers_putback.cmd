@echo off
title A6700 Aspect Markers Putback
rem Sony A6700 (firmware 2.00): put Aspect Markers (AS38) and Backup_write clamp (AB38) back to stock in RAM.
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A6700 Aspect Markers Putback ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" aspect-markers-putback %*
echo.
pause
