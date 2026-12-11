@echo off
rem A6700 (firmware 2.00): apply pal25_hevc_422_a6700_v1 (PAL 25p HEVC 4:2:2 10-bit via XAVC S 4K 140M). OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).
rem WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\a6700_apply.py" pal25-hevc422 %*
echo.
pause
