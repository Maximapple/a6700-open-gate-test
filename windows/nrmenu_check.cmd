@echo off
rem A6700 (firmware 2.00): read-only check of nrmenu_a6700_v1 (Video NR Custom Key menu + 2560p classifiers).
rem READ-ONLY: nothing in the camera's memory or settings is changed. Extra options are passed on, e.g.  --dry-run  --selftest
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
set /p FWV=Firmware version shown in the camera's menu (Setup, Version), e.g. 2.00:
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_run.py" NR36 --go --firmware-shown %FWV% %*
echo.
pause
