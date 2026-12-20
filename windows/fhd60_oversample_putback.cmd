@echo off
rem A6700 (firmware 2.00): put 1080p 59.94p/50p back to stock 0x0B20 readout (OS42).
rem OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.
rem A cold boot (battery out for 10 seconds) also returns the camera to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" fhd60-oversample-putback %*
echo.
pause
