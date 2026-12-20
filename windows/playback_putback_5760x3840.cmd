@echo off
rem A6700 (firmware 2.00): put back 5.7K in-camera playback (PL30 -> PL20).
rem OFFLINE-EMULATED ONLY -- not yet tested on physical A6700 hardware.
rem Cold boot (battery out for 10 seconds) to restore K19 to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" playback57-putback %*
echo.
pause
