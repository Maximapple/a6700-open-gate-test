@echo off
rem A6700 (firmware 2.00): put back De-Squeeze Display native menu hooks and appFw.so sites (D38, dsqmenu_a6700_v1).
rem OFFLINE-EMULATED ONLY -- NOT YET TESTED ON PHYSICAL HARDWARE. 100% volatile RAM only.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" dsqmenu-putback %*
echo.
pause
