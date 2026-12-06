@echo off
rem A6700 (firmware 2.00): Read-only check of full card-speed check off (W36, cardspeed_off_a6700_v1). Writes nothing.
rem OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" cardspeed-check %*
echo.
pause
