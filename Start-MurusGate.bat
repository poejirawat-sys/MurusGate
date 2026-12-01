@echo off
title MurusGate Dashboard
cd /d "%~dp0"
where python >nul 2>nul && (
  python dashboard_server.py
  exit /b
)
where py >nul 2>nul && (
  py -3 dashboard_server.py
  exit /b
)
echo [ERROR] Python 3.10+ not found in PATH. Please install Python from python.org.
pause
exit /b 1
