@echo off
chcp 65001 >nul
cd /d "%~dp0"
python "双证书License解析验证.py"
if errorlevel 1 py -3 "双证书License解析验证.py"
pause
