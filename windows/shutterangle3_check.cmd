@echo off
rem A6700 (firmware 2.00): READ-ONLY check for True Shutter Angle 3.0 (C36, shutterangle3_a6700_v1).
rem OFFLINE-EMULATED ONLY -- NOT YET TESTED ON PHYSICAL HARDWARE. Writes nothing; checks appFw.so guards and 176 sites.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" shutterangle3-check %*
echo.
pause
