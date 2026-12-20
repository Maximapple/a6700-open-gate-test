@echo off
rem A6700 (firmware 2.00): 5.7K 10-bit in-camera playback (K19 + PL19 + PL29, STILL ONLY).
rem Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37 (FX2 1.01 result is FX2-only).
rem OFFLINE-EMULATED ONLY -- not yet tested on physical A6700 hardware.
rem WRITES into the camera's memory only. A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" playback57 %*
echo.
pause
