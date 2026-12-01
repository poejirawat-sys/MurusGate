@echo off
title MurusGate Dashboard
cd /d "%~dp0"
where python >nul 2>nul
if %errorlevel%==0 (
  python dashboard_server.py
) else (
  where py >nul 2>nul
  if %errorlevel%==0 (
    py -3 dashboard_server.py
  ) else (
    echo [ERROR] Python 3.10+ not found in PATH. Please install Python from python.org.
    pause
    exit /b 1
  )
)
