@echo off
rem A6700 (firmware 2.00): put back third-party battery %% display and caution bypass (B38, battpct_a6700_v1).
rem OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
rem Volatile RAM only; cold boot returns to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" battpct-putback %*
echo.
pause
