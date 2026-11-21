@echo off
title 🛡️ ScamShield AI - Full Production Stack (Web + API)
color 0B

echo ===============================================================================
echo            🛡️ SCAMSHIELD AI: PRODUCTION DUAL-SERVICE STACK
echo      [Service 1] Streamlit Web Dashboard: http://127.0.0.1:8501
echo      [Service 2] FastAPI Enterprise Backend: http://127.0.0.1:8000/docs
echo ===============================================================================
echo.

cd /d "%~dp0"

set NO_PROXY=localhost,127.0.0.1,::1
set no_proxy=localhost,127.0.0.1,::1
set HTTP_PROXY=
set HTTPS_PROXY=

if not exist "venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found at .\venv!
    pause
    exit /b 1
)

echo [1/2] Starting FastAPI Enterprise REST Backend on port 8000...
start "ScamShield-FastAPI-Service" cmd /c ".\venv\Scripts\python.exe -m uvicorn src.api:app --host 127.0.0.1 --port 8000"

echo [2/2] Starting Streamlit Web Console on port 8501...
start "" "http://127.0.0.1:8501"
start "" "http://127.0.0.1:8000/docs"
".\venv\Scripts\python.exe" -m streamlit run src/main.py --server.port=8501 --server.address=127.0.0.1 --server.headless=true

pause
