@echo off
rem A6700 (firmware 2.00): HDMI Cinema OSD 3:2 rect preservation (O47, hdmi32_pro_a6700_v1).
rem OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00). Volatile RAM only.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" hdmi32-pro %*
echo.
pause
