@echo off
rem A6700 (firmware 2.00): 6K-oversampled 1080p 59.94p/50p (fhd60_oversample_a6700_v1, OS41).
rem OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.
rem Incompatible with Open Gate L5/T5; enforces read-only stock sensor-window guards.
rem WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" fhd60-oversample %*
echo.
pause
