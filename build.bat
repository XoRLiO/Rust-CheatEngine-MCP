@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul 2>&1
title Rust-CheatEngine-MCP - Release Builder (XoRLiO)

rem Parse optional flags
set "NO_PAUSE=0"
set "RUN_TESTS=0"
for %%A in (%*) do (
    if /I "%%~A"=="--no-pause" set "NO_PAUSE=1"
    if /I "%%~A"=="--test" set "RUN_TESTS=1"
)

rem Initialize ANSI escape sequences (Windows 10/11 CMD & Windows Terminal)
for /F %%a in ('echo prompt $E ^| cmd') do set "ESC=%%a"
set "C_RESET=%ESC%[0m"
set "C_BOLD=%ESC%[1m"
set "C_DIM=%ESC%[90m"
set "C_CYAN=%ESC%[96m"
set "C_BLUE=%ESC%[94m"
set "C_GREEN=%ESC%[92m"
set "C_YELLOW=%ESC%[93m"
set "C_RED=%ESC%[91m"
set "C_WHITE=%ESC%[97m"

rem Project configuration
set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
set "TARGET=x86_64-pc-windows-msvc"
set "DLL_NAME=RCE_MCP_Bridge_x64.dll"
set "OUT_DIR=%ROOT_DIR%\Release"
set "OUT_DLL=%OUT_DIR%\%DLL_NAME%"

rem Capture start time
for /f "delims=" %%T in ('powershell -NoProfile -Command "[int64](Get-Date).Ticks"') do set "START_TICKS=%%T"

cls 2>nul
echo.
echo  %C_CYAN%%C_BOLD%========================================================================%C_RESET%
echo  %C_CYAN%%C_BOLD%   RUST-CHEATENGINE-MCP  ^|  NATIVE CE x64 DLL RELEASE BUILDER%C_RESET%
echo  %C_DIM%   Author: XoRLiO  ^|  https://xorlio.net  ^|  Target: %TARGET%%C_RESET%
echo  %C_CYAN%%C_BOLD%========================================================================%C_RESET%
echo.

rem ----------------------------------------------------------------------------
rem [1/4] Pre-flight checks
rem ----------------------------------------------------------------------------
echo  %C_BLUE%%C_BOLD%[1/4]%C_RESET% %C_WHITE%Checking toolchain and project workspace...%C_RESET%

where cargo >nul 2>&1
if errorlevel 1 (
    call :fail "Cargo was not found in PATH. Install Rust from https://rustup.rs"
    exit /b 1
)

where rustc >nul 2>&1
if errorlevel 1 (
    call :fail "rustc was not found in PATH. Install Rust from https://rustup.rs"
    exit /b 1
)

for /f "delims=" %%V in ('rustc --version') do set "RUSTC_VER=%%V"
for /f "delims=" %%V in ('cargo --version') do set "CARGO_VER=%%V"
echo        %C_DIM%rustc :%C_RESET% %C_WHITE%!RUSTC_VER!%C_RESET%
echo        %C_DIM%cargo :%C_RESET% %C_WHITE%!CARGO_VER!%C_RESET%

if not exist "%ROOT_DIR%\Cargo.toml" (
    call :fail "Cargo.toml not found in %ROOT_DIR%. Run Milestone 1 (Task 1) first."
    exit /b 1
)
echo        %C_GREEN%[OK]%C_RESET% Workspace ready.
echo.

rem ----------------------------------------------------------------------------
rem [2/4] Optional tests
rem ----------------------------------------------------------------------------
pushd "%ROOT_DIR%" >nul
if "%RUN_TESTS%"=="1" (
    echo  %C_BLUE%%C_BOLD%[2/4]%C_RESET% %C_WHITE%Running unit and integration tests...%C_RESET%
    cargo test --color always
    if errorlevel 1 (
        popd >nul
        call :fail "Tests failed. Release build aborted."
        exit /b 1
    )
    echo        %C_GREEN%[OK]%C_RESET% All tests passed.
) else (
    echo  %C_BLUE%%C_BOLD%[2/4]%C_RESET% %C_DIM%Skipping tests ^(pass --test to run cargo test before build^).%C_RESET%
)
echo.

rem ----------------------------------------------------------------------------
rem [3/4] Compile optimized release DLL
rem ----------------------------------------------------------------------------
echo  %C_BLUE%%C_BOLD%[3/4]%C_RESET% %C_WHITE%Building optimized release DLL ^(%TARGET%^)...%C_RESET%
echo  %C_DIM%------------------------------------------------------------------------%C_RESET%
cargo build --release --target %TARGET% --color always
if errorlevel 1 (
    popd >nul
    echo  %C_DIM%------------------------------------------------------------------------%C_RESET%
    call :fail "Cargo release build failed. Check compiler output above."
    exit /b 1
)
echo  %C_DIM%------------------------------------------------------------------------%C_RESET%
echo        %C_GREEN%[OK]%C_RESET% Compilation succeeded.
echo.

rem Locate built DLL
set "SRC_DLL=%ROOT_DIR%\target\%TARGET%\release\%DLL_NAME%"
if not exist "%SRC_DLL%" set "SRC_DLL=%ROOT_DIR%\target\release\%DLL_NAME%"
if not exist "%SRC_DLL%" (
    popd >nul
    call :fail "Compiled DLL not found at %SRC_DLL%."
    exit /b 1
)

rem ----------------------------------------------------------------------------
rem [4/4] Package into /Release
rem ----------------------------------------------------------------------------
echo  %C_BLUE%%C_BOLD%[4/4]%C_RESET% %C_WHITE%Packaging artifact into Release\ ...%C_RESET%
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
copy /Y "%SRC_DLL%" "%OUT_DLL%" >nul
if errorlevel 1 (
    popd >nul
    call :fail "Failed to copy %DLL_NAME% to %OUT_DIR% (is Cheat Engine holding the DLL open?)."
    exit /b 1
)

rem Gather artifact stats (version, size, SHA-256, elapsed seconds)
for %%F in ("%OUT_DLL%") do set "DLL_BYTES=%%~zF"
for /f "delims=" %%V in ('powershell -NoProfile -Command "(Get-Item '%OUT_DLL%').VersionInfo.ProductVersion"') do set "DLL_VER=%%V"
for /f "delims=" %%S in ('powershell -NoProfile -Command "[math]::Round(%DLL_BYTES% / 1MB, 2)"') do set "DLL_MB=%%S"
for /f "delims=" %%H in ('powershell -NoProfile -Command "(Get-FileHash -Algorithm SHA256 '%OUT_DLL%').Hash"') do set "DLL_SHA256=%%H"
for /f "delims=" %%E in ('powershell -NoProfile -Command "[math]::Round(((Get-Date).Ticks - %START_TICKS%) / 10000000, 2)"') do set "ELAPSED=%%E"

popd >nul

echo.
echo  %C_GREEN%%C_BOLD%========================================================================%C_RESET%
echo  %C_GREEN%%C_BOLD%   BUILD COMPLETE  ^|  READY FOR CHEAT ENGINE 7.5 / 7.6 (x64)%C_RESET%
echo  %C_GREEN%%C_BOLD%========================================================================%C_RESET%
echo   %C_DIM%Output  :%C_RESET% %C_WHITE%%OUT_DLL%%C_RESET%
echo   %C_DIM%Version :%C_RESET% %C_CYAN%v%DLL_VER%%C_RESET%
echo   %C_DIM%Size    :%C_RESET% %C_WHITE%%DLL_MB% MB (%DLL_BYTES% bytes)%C_RESET%
echo   %C_DIM%SHA-256 :%C_RESET% %C_YELLOW%%DLL_SHA256%%C_RESET%
echo   %C_DIM%Elapsed :%C_RESET% %C_WHITE%%ELAPSED% s%C_RESET%
echo  %C_DIM%------------------------------------------------------------------------%C_RESET%
echo   %C_CYAN%Install :%C_RESET% Copy %C_WHITE%%DLL_NAME%%C_RESET% to %C_WHITE%Cheat Engine\plugins\%C_RESET% and enable in Settings.
echo  %C_GREEN%%C_BOLD%========================================================================%C_RESET%
echo.

if "%NO_PAUSE%"=="0" pause
exit /b 0

:fail
echo.
echo  %C_RED%%C_BOLD%========================================================================%C_RESET%
echo  %C_RED%%C_BOLD%   BUILD FAILED%C_RESET%
echo  %C_RED%%C_BOLD%========================================================================%C_RESET%
echo   %C_RED%%~1%C_RESET%
echo  %C_RED%%C_BOLD%========================================================================%C_RESET%
echo.
if "%NO_PAUSE%"=="0" pause
exit /b 1
