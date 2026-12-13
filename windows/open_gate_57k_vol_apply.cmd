@echo off
rem A6700 (firmware 2.00): volatile 5.76K state (L13 + L5 + KV43 + K19 + S16; zero BKID 0x00030072 NVRAM writes; 5.76K clips do not play in the camera). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
rem WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock; the power switch alone does not (seen on an A6700 2.00, see README).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" apply57-vol %*
echo.
pause
