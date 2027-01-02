@echo off
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "RUNTIME=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if exist "%RUNTIME%" (
  "%RUNTIME%" "scripts\windows_agent.py"
) else (
  where.exe py.exe >nul 2>&1
  if errorlevel 1 (
    python.exe "scripts\windows_agent.py"
  ) else (
    py.exe -3 "scripts\windows_agent.py"
  )
)
if errorlevel 1 (
  echo Please install Python 3.12 or later with Tcl/Tk.
  pause
  exit /b 1
)
endlocal
