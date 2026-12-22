@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  python -m venv .venv || goto failed
)
".venv\Scripts\python.exe" -c "import flask_wtf,pyotp,webauthn,email_validator,waitress" 2>nul
if errorlevel 1 (
  python -m pip --python .venv install -r requirements.txt || goto failed
)
echo Save the demo passwords when they first appear below.
echo Keep this window open for verification codes. Press Ctrl+C to stop.
".venv\Scripts\python.exe" shop.py --demo
if errorlevel 1 goto failed
exit /b
:failed
echo See README.md for setup and troubleshooting.
pause
