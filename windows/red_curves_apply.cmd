@echo off
rem A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY - not yet tested on physical hardware:
rem RED Log3G10 + RWG (LG16 + RW16 apply).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" red-curves %*
echo.
pause
