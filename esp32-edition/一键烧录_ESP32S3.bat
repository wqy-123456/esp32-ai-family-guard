@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================================
echo   AI 家庭防诈去广告 DNS 守护盒 — ESP32-S3 N16R8 一键烧录工具
echo ============================================================
echo.
where python >nul 2>&1
if %errorlevel% equ 0 (
    python "%~dp0flash_esp32s3.py" %*
) else (
    py -3 "%~dp0flash_esp32s3.py" %*
)
echo.
pause
