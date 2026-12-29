@echo off
REM Windows 一键启动。macOS / Linux 用 start.sh。
chcp 65001 >nul
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel% equ 0 goto :use_py
python launcher.py %*
goto :after_run
:use_py
py -3 launcher.py %*
:after_run
if errorlevel 1 pause
