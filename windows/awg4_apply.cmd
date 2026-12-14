@echo off
rem A6700 (firmware 2.00): OPTIONAL, OFFLINE-EMULATED ONLY - not yet tested on physical hardware:
rem ARRI Wide Gamut 4 in place of S-Gamut3.Cine (awg4_a6700_v1: AW16 apply, Table A in 0x02a4000d).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" awg4 %*
echo.
pause
