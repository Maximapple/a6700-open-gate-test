@echo off
rem A6700 (firmware 2.00): xml3x2_a6700_v1 scoped 3:2 XML sidecar + Long-GOP AVC level fix. OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
rem WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" xml3x2 %*
echo.
pause
