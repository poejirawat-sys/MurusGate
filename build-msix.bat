@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
title Build MurusGate MSIX Package
cd /d "%~dp0"

echo ========================================================
echo   Building MurusGate MSIX Package (Microsoft Store)
echo ========================================================
echo.

if not exist "dist\MurusGate.exe" (
    echo [1/4] dist\MurusGate.exe not found. Building standalone exe first...
    call build-exe.bat
    if not exist "dist\MurusGate.exe" (
        echo [ERROR] dist\MurusGate.exe was not created.
        exit /b 1
    )
) else (
    echo [1/4] Using existing dist\MurusGate.exe
)

set "MAKEAPPX="
for /d %%D in ("C:\Program Files (x86)\Windows Kits\10\bin\*") do (
    if exist "%%D\x64\makeappx.exe" set "MAKEAPPX=%%D\x64\makeappx.exe"
)
if not defined MAKEAPPX (
    if exist "C:\Program Files (x86)\Windows Kits\10\App Certification Kit\makeappx.exe" (
        set "MAKEAPPX=C:\Program Files (x86)\Windows Kits\10\App Certification Kit\makeappx.exe"
    )
)

if not defined MAKEAPPX (
    echo [ERROR] makeappx.exe not found. Install the free Windows 10/11 SDK first.
    exit /b 1
)
echo [2/4] Found makeappx.exe: !MAKEAPPX!

set "STAGE=build\msix_stage"
if exist "!STAGE!" rmdir /s /q "!STAGE!"
mkdir "!STAGE!\assets"

copy /Y "dist\MurusGate.exe" "!STAGE!\MurusGate.exe" >nul
copy /Y "msix\AppxManifest.xml" "!STAGE!\AppxManifest.xml" >nul
xcopy /Y /Q "msix\assets\*.png" "!STAGE!\assets\" >nul

echo [3/4] Packing MSIX archive...
"!MAKEAPPX!" pack /d "!STAGE!" /p "dist\MurusGate_x64.msix" /o
if errorlevel 1 (
    echo [ERROR] makeappx pack failed.
    exit /b 1
)

echo.
echo [4/4] Done! Unsigned MSIX created at:
echo       %~dp0dist\MurusGate_x64.msix
echo.
echo Notes:
echo - For Microsoft Store submission: upload this unsigned MSIX directly after
echo   updating Identity Name, Publisher, and PublisherDisplayName in msix\AppxManifest.xml.
echo   The Store signs it with a Microsoft certificate automatically.
echo - For local sideload testing only: sign a copy outside the repo with a temporary
echo   self-signed certificate. Never commit any .pfx/.cer file or certificate password.
echo ========================================================
endlocal
