@echo off
rem A6700 (firmware 2.00): unlock third-party / non-InfoLITHIUM battery percentage display and caution bypass (B37, battpct_a6700_v1).
rem OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
rem Writes TEMPORARY bytes into appFw.so in main-processor memory (one step). Volatile RAM only; cold boot (battery out for 10 seconds) returns to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" battpct %*
echo.
pause
