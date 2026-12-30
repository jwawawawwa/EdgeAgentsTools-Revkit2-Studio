@echo off
chcp 65001 >nul
setlocal
title RevKit2 Studio

set "APP_DIR=%~dp0"
set "EXE=%APP_DIR%target\release\edgetools-revkit2-webui.exe"

if not exist "%EXE%" (
    where cargo >nul 2>nul
    if errorlevel 1 (
        echo [RevKit2] Missing executable. Install Rust and Cargo to build it.
        pause
        exit /b 1
    )
    cargo build --release --manifest-path "%APP_DIR%Cargo.toml"
    if errorlevel 1 (
        echo [RevKit2] Build failed. Check Rust toolchain and retry.
        pause
        exit /b 1
    )
)

echo [RevKit2] Starting local WebUI (default http://127.0.0.1:7878, auto-fallback if occupied). Press Ctrl+C to stop...
if "%~1"=="" (
    "%EXE%"
) else (
    echo [RevKit2] Loading sample: %~1
    "%EXE%" "%~1"
)

if errorlevel 1 (
    echo.
    echo [RevKit2] Process exited with code %errorlevel%.
    pause
)
endlocal
