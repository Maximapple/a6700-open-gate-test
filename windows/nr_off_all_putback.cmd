@echo off
rem A6700 (firmware 2.00): put temporal 3DNR (V17), spatial NR and high-ISO LIM28 limiter (Z17) back to stock in cpapp-b.bin .text.
rem OFFLINE-EMULATED ONLY - NOT YET TESTED ON PHYSICAL HARDWARE.
rem Writes TEMPORARY bytes into coprocessor memory. Volatile RAM only; cold boot (battery out for 10 seconds) returns to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" nr-putback --nr-off --lim28-off %*
echo.
pause
