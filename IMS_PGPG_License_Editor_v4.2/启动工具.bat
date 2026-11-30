@echo off
chcp 65001 >nul
cd /d "%~dp0"
python "IMS_PGPG授权编辑器.py"
if errorlevel 1 py -3 "IMS_PGPG授权编辑器.py"
pause
