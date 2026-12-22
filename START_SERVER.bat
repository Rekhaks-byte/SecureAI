@echo off
title SECUREAI SERVER - DO NOT TYPE HERE
cd /d "%~dp0"
python -m uvicorn app.main:app --host 0.0.0.0 --port 8001
pause
