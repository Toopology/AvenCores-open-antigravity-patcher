@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

set "HERE=%~dp0"
set "PYEXE="
set "PYARGS="

rem --- 1) python on PATH (skip the 0-byte WindowsApps store stub) ---
python -c "import sys" >nul 2>&1 && set "PYEXE=python"

rem --- 2) py launcher ---
if not defined PYEXE (
  py -3 -c "import sys" >nul 2>&1 && (set "PYEXE=py" & set "PYARGS=-3")
)

rem --- 3) explicit locations ---
if not defined PYEXE (
  for %%C in (
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
    "%USERPROFILE%\.dsh\dsh-runtimes\dsh-next-primary-runtime\dependencies\python\python.exe"
    "F:\repo\.venv-myagent\Scripts\python.exe"
  ) do (
    if not defined PYEXE if exist "%%~C" (
      "%%~C" -c "import sys" >nul 2>&1 && set "PYEXE=%%~C"
    )
  )
)

if not defined PYEXE (
  echo [agy_fix] Python 3 not found. Install Python 3.9+ or set AGY_FIX_PYTHON.
  exit /b 1
)

if defined PYARGS (
  "%PYEXE%" %PYARGS% "%HERE%agy_fix.py" %*
) else (
  "%PYEXE%" "%HERE%agy_fix.py" %*
)
set "RC=%ERRORLEVEL%"
if /i not "%1"=="status" pause
exit /b %RC%
