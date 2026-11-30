@echo off
chcp 65001 >nul
cd /d "%~dp0"
if "%~5"=="" (
  echo 用法: 验证双证书部署包.bat 原pangus.cer pangus-license-v2.cer ims.license pgpg.license licensor.name
  echo 示例: 验证双证书部署包.bat pangus.cer pangus-license-v2.cer ims.license pgpg.license www.pangus-ims.com
  pause
  exit /b 2
)
echo [1/3] 验证原 pangus.cer 的 PGFA 启动保护...
java -cp "LicenseJavaCore.jar;lib\*" LicenseJavaCore verify-guard "%~1"
if errorlevel 1 goto failed
echo [2/3] 验证 IMS License...
java -cp "LicenseJavaCore.jar;lib\*" LicenseJavaCore verify "%~2" "%~3" IMS "%~5"
if errorlevel 1 goto failed
echo [3/3] 验证 PGPG License...
java -cp "LicenseJavaCore.jar;lib\*" LicenseJavaCore verify "%~2" "%~4" PGPG "%~5"
if errorlevel 1 goto failed
echo.
echo PGFA 启动保护、IMS 和 PGPG 解密验签全部通过。
pause
exit /b 0
:failed
echo.
echo 验证失败，禁止部署。
pause
exit /b 1
