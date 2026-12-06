@echo off
rem A6700 (firmware 2.00): put back ibisroll_a6700_v1 (B17). OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" ibis-roll-lock-putback %*
echo.
pause
