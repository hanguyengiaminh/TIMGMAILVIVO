@echo off
chcp 65001 >nul
title Tool Tim Ten Tai Khoan Gmail (Vivo / PC)

if "%~1"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0TimGmail.ps1"
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0TimGmail.ps1" -Mode Folder -Path "%~1"
)

echo.
pause
