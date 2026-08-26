@echo off
title PROJECT ARGUS — LAUNCHER
color 0A

echo.
echo  ╔══════════════════════════════════════════════╗
echo  ║         PROJECT ARGUS — STARTUP             ║
echo  ╚══════════════════════════════════════════════╝
echo.

echo  [1/4] Installing dependencies...
pip install -r requirements.txt >nul 2>&1
echo        Done.

echo.
echo  [2/4] Starting API server in new window...
start "ARGUS API SERVER" cmd /k "title ARGUS API SERVER && color 0B && python -m uvicorn api.main:app --host 0.0.0.0 --port 8000"

echo.
echo  [3/4] Waiting for API to come online (8s)...
timeout /t 8 /nobreak >nul

echo.
echo  [4/4] Launching demo attack loop in new window...
start "ARGUS ATTACK DEMO" cmd /k "title ARGUS ATTACK DEMO && color 0C && python demo_loop.py"

echo.
echo  Opening dashboard...
timeout /t 2 /nobreak >nul
start "" "http://localhost:8000/dashboard"

echo.
echo  ╔══════════════════════════════════════════════╗
echo  ║  Argus is running!                          ║
echo  ║  API:       http://localhost:8000           ║
echo  ║  Dashboard: http://localhost:8000/dashboard ║
echo  ║                                             ║
echo  ║  Attack loop is running in the red window.  ║
echo  ║  Watch the dashboard light up.              ║
echo  ╚══════════════════════════════════════════════╝
echo.
echo  You can close this window. The other two stay open.
echo.
pause
