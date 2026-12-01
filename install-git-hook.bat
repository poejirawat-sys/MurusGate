@echo off
setlocal
set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=."
if "%TARGET:~0,1%"=="-" (
  echo [ERROR] Invalid target path: cannot start with '-'.
  exit /b 1
)
where python >nul 2>nul
if %errorlevel%==0 (
  python "%~dp0ai_sec_scan.py" "%TARGET%" --install-hook
) else (
  py -3 "%~dp0ai_sec_scan.py" "%TARGET%" --install-hook
)
if %errorlevel% neq 0 (
  echo [ERROR] Failed to install Git pre-commit hook.
  exit /b %errorlevel%
)
echo [OK] MurusGate pre-commit hook installed for "%TARGET%".
