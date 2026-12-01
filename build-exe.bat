@echo off
chcp 65001 >nul
title Build MurusGate.exe
cd /d "%~dp0"

echo ========================================================
echo   Building Standalone MurusGate.exe (No Console)
echo ========================================================
echo.

tasklist /FI "IMAGENAME eq MurusGate.exe" | find /I "MurusGate.exe" >nul && taskkill /F /IM MurusGate.exe >nul 2>&1
timeout /t 1 /nobreak >nul
del /F /Q "dist\MurusGate.exe" >nul 2>&1
del /F /Q "MurusGate.spec" >nul 2>&1

python -m pip show pyinstaller >nul 2>&1
if errorlevel 1 (
    echo [1/3] Installing PyInstaller...
    python -m pip install "pyinstaller==6.22.3"
) else (
    echo [1/3] PyInstaller is already installed.
)

echo.
echo [2/3] Compiling MurusGate.exe (Windowless + Icon)...
python -m PyInstaller --noconfirm --onefile --noconsole --name "MurusGate" --icon="app_icon.ico" --add-data "dashboard.html;." --add-data "docs\logo.png;docs" --add-data "docs\promptpay-qr.jpg;docs" --add-data "app_icon.ico;." dashboard_server.py

if errorlevel 1 (
    echo.
    echo [ERROR] Build failed! Check messages above.
    pause
    exit /b 1
)

echo.
echo [3/3] Done! Executable created at:
echo       %~dp0dist\MurusGate.exe
echo.
echo Double-click MurusGate.exe to launch directly without black CMD window!
echo ========================================================
pause
