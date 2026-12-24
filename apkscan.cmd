@echo off
setlocal

"%~dp0.venv\Scripts\python.exe" "%~dp0scanner.py" %*

exit /b %errorlevel%