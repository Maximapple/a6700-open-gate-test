@echo off
rem A6700 (firmware 2.00): apply the Cine EI bundle (cineei2 + ceiiso + bkclamp3).
rem OFFLINE-EMULATED ONLY -- NOT YET TESTED ON PHYSICAL HARDWARE.
rem Writes TEMPORARY bytes into appFw.so in main-processor memory. 100% volatile RAM only; cold boot (battery out 10s) returns to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" --cineei-only %*
echo.
pause
