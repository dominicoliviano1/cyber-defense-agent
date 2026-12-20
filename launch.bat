@echo off
rem Cyber Defense Agent - portable launcher. Start it by hand; there is no autorun.
rem   launch.bat                 -> customer engagement (cda engage)
rem   launch.bat run "goal"      -> any other cda command
rem Everything is relative to this file's folder, so it works from any drive letter.
setlocal
cd /d "%~dp0"

rem Python: CDA_PYTHON override, else bundled python\, else .venv, else the PC's python.
set "PY="
if defined CDA_PYTHON set "PY=%CDA_PYTHON%"
if not defined PY if exist "%~dp0python\python.exe" set "PY=%~dp0python\python.exe"
if not defined PY if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
if not defined PY set "PY=python"

rem Bundled nmap and Ollama are used if present.
if exist "%~dp0nmap\nmap.exe" set "PATH=%~dp0nmap;%PATH%"
if exist "%~dp0ollama\ollama.exe" (
    set "OLLAMA_MODELS=%~dp0ollama\models"
    tasklist /fi "imagename eq ollama.exe" 2>nul | find /i "ollama.exe" >nul || start "" /min "%~dp0ollama\ollama.exe" serve
)

set "PYTHONPATH=%~dp0src;%~dp0lib"
if not "%~1"=="" goto :with_args

rem No arguments (double-clicked): run an engagement and keep the window open.
"%PY%" -m cda engage
set "RC=%ERRORLEVEL%"
pause
exit /b %RC%

:with_args
"%PY%" -m cda %*
exit /b %ERRORLEVEL%
