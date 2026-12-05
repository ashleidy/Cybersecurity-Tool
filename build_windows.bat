@echo off
REM Genera CybersecurityTool.exe en Windows. Doble clic o ejecutar desde CMD.
cd /d "%~dp0"
if not exist venv ( python -m venv venv )
call venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller
python build_exe.py %*
echo.
echo Resultado en: %~dp0dist\CybersecurityTool\CybersecurityTool.exe
pause
