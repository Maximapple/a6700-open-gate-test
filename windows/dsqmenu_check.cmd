@echo off
rem A6700 (firmware 2.00): read-only check for De-Squeeze Display native menu (D36, dsqmenu_a6700_v1).
rem OFFLINE-EMULATED ONLY -- NOT YET TESTED ON PHYSICAL HARDWARE. Writes nothing; checks appFw.so guards, sites, pointers and RB-trees.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" dsqmenu-check %*
echo.
pause
