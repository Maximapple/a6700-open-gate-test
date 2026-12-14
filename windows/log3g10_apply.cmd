@echo off
rem A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY - not yet tested on physical hardware:
rem RED Log3G10 (v3) in place of S-Log3 (log3g10_a6700_v1: LG16 apply, 100% volatile RAM).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" log3g10 %*
echo.
pause
