@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run Start SecureShop.cmd first to set up the Python environment.
  pause
  exit /b 1
)
.venv\Scripts\python.exe -m unittest -v
if errorlevel 1 goto failed
.venv\Scripts\bandit.exe shop.py identity.py policy.py federation.py
if errorlevel 1 goto failed
if not exist ".quality\Scripts\semgrep.exe" (
  echo Optional Semgrep environment absent. See README.md and docs\semgrep.json.
  goto done
)
.quality\Scripts\semgrep.exe scan --error --metrics=off --disable-version-check --config rules.yml shop.py identity.py policy.py federation.py
if errorlevel 1 goto failed
:done
echo Local developer checks finished.
pause
exit /b 0
:failed
echo Check failed. Review the output above.
pause
exit /b 1
