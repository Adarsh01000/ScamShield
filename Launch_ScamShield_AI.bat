@echo off
title 🛡️ ScamShield AI - Multi-Agent Cyber Defense Console
color 0F

echo ===============================================================================
echo                🛡️ SCAMSHIELD AI: MULTI-AGENT CYBER DEFENSE
echo        AI-Based Multi-Modal Scam Detection & Explainable Risk Assessment
echo ===============================================================================
echo.
echo [1/3] Navigating to ScamShield AI Project root...
cd /d "%~dp0"

echo [2/3] Bypassing proxy interference for local loopback...
set NO_PROXY=localhost,127.0.0.1,::1
set no_proxy=localhost,127.0.0.1,::1
set HTTP_PROXY=
set HTTPS_PROXY=
set http_proxy=
set https_proxy=

echo [3/3] Checking Python virtual environment...
if not exist "venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found at .\venv!
    pause
    exit /b 1
)

echo.
echo ===============================================================================
echo  💻 LOCAL CONSOLE URL:  http://127.0.0.1:8501
echo  🔒 ZERO-TRUST SECURITY: Local loopback bound (Firewall & Proxy Safe)
echo ===============================================================================
echo.
echo Opening default web browser at http://127.0.0.1:8501 in 2 seconds...
echo Press CTRL+C in this terminal window anytime to stop the server.
echo.

start "" "http://127.0.0.1:8501"
".\venv\Scripts\python.exe" -m streamlit run src/main.py --server.port=8501 --server.address=127.0.0.1 --server.headless=true

pause
