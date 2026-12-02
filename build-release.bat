@echo off
setlocal EnableExtensions EnableDelayedExpansion

set "REPO=%~dp0"
if "%REPO:~-1%"=="\" set "REPO=%REPO:~0,-1%"
set "MANIFEST=%REPO%\prototype\Cargo.toml"
set "DIST=%REPO%\dist"
if not defined XRUST_WSL_DISTRO set "XRUST_WSL_DISTRO=Debian"
if not defined XRUST_ANDROID_API set "XRUST_ANDROID_API=24"

set "MODE=%~1"
if "%MODE%"=="" set "MODE=all"

set "BUILD_WIN=0"
set "BUILD_LINUX=0"
set "BUILD_ANDROID=0"
set "BUILD_ANDROID_ALL=0"

if /I "%MODE%"=="all" (
    set "BUILD_WIN=1"
    set "BUILD_LINUX=1"
    set "BUILD_ANDROID=1"
) else if /I "%MODE%"=="windows" (
    set "BUILD_WIN=1"
) else if /I "%MODE%"=="linux" (
    set "BUILD_LINUX=1"
) else if /I "%MODE%"=="android" (
    set "BUILD_ANDROID=1"
) else if /I "%MODE%"=="android-all" (
    set "BUILD_ANDROID_ALL=1"
) else if /I "%MODE%"=="help" (
    goto :usage
) else if /I "%MODE%"=="-h" (
    goto :usage
) else if /I "%MODE%"=="--help" (
    goto :usage
) else if /I "%MODE%"=="/?" (
    goto :usage
) else (
    echo [ERROR] Unknown mode: %MODE%
    goto :usage_err
)

if not exist "%MANIFEST%" (
    echo [ERROR] Manifest not found: %MANIFEST%
    exit /b 1
)

if not exist "%DIST%" mkdir "%DIST%" || exit /b 1

call :ensure_reality_rs || exit /b 1
call :setup_cmake_ninja_perl

if "%BUILD_WIN%"=="1" (
    call :build_windows || exit /b 1
)
if "%BUILD_LINUX%"=="1" (
    call :build_linux || exit /b 1
)
if "%BUILD_ANDROID%"=="1" (
    call :build_android_arm64 || exit /b 1
)
if "%BUILD_ANDROID_ALL%"=="1" (
    call :build_android_all || exit /b 1
)

call :write_checksums || exit /b 1

echo.
echo [OK] Release artifacts in %DIST%:
dir /b "%DIST%"
exit /b 0

:usage
echo Usage: %~nx0 [all^|windows^|linux^|android^|android-all]
echo   all         Build Windows x64, Linux x64 (WSL), and Android arm64 (default)
echo   windows     Build Windows x86_64 MSVC binary
echo   linux       Build Linux binaries via WSL (%XRUST_WSL_DISTRO%)
echo   android     Build Android arm64 binary (aarch64-linux-android)
echo   android-all Build Android arm64, armv7, and x86_64 binaries
exit /b 0

:usage_err
call :usage
exit /b 1

:ensure_reality_rs
if exist "%REPO%\reality-rs\.git" exit /b 0
echo [STEP] Bootstrapping patched reality-rs...
git clone https://github.com/ssrlive/reality-rs.git "%REPO%\reality-rs" || exit /b 1
git -C "%REPO%\reality-rs" checkout --detach e71b6c20b0860d9fa9589862e81fa8869ed4fa7a || exit /b 1
git -C "%REPO%\reality-rs" apply --recount --ignore-space-change --ignore-whitespace ..\prototype\reality-xray.patch || exit /b 1
exit /b 0

:setup_cmake_ninja_perl
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
if exist "C:\Program Files\Git\usr\bin\perl.exe" (
    set "PATH=%PATH%;C:\Program Files\Git\usr\bin"
)
if exist "%LOCALAPPDATA%\Android\Sdk\cmake" (
    for /f "delims=" %%D in ('dir /b /ad /o-n "%LOCALAPPDATA%\Android\Sdk\cmake" 2^>nul') do (
        if exist "%LOCALAPPDATA%\Android\Sdk\cmake\%%D\bin\cmake.exe" (
            set "PATH=%LOCALAPPDATA%\Android\Sdk\cmake\%%D\bin;%PATH%"
            goto :cmake_done
        )
    )
)
:cmake_done
if exist "%ProgramFiles%\CMake\bin\cmake.exe" (
    where cmake.exe >nul 2>&1 || set "PATH=%ProgramFiles%\CMake\bin;%PATH%"
)
exit /b 0

:find_vs
set "VCVARS="
set "VS_INSTALL="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -prerelease -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        set "VS_INSTALL=%%I"
    )
)
if defined VS_INSTALL (
    if exist "%VS_INSTALL%\VC\Auxiliary\Build\vcvars64.bat" (
        set "VCVARS=%VS_INSTALL%\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VCVARS (
    for %%V in (18 2022 2019) do (
        for %%E in (Insiders Enterprise Professional Community BuildTools) do (
            if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat" (
                set "VCVARS=C:\Program Files\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat"
                set "VS_INSTALL=C:\Program Files\Microsoft Visual Studio\%%V\%%E"
            )
        )
    )
)
if not defined VCVARS (
    echo [ERROR] Visual Studio vcvars64.bat not found.
    exit /b 1
)
exit /b 0

:ensure_rust_target
set "REQ_TARGET=%~1"
rustup target list --installed | findstr /x /c:"%REQ_TARGET%" >nul 2>&1
if errorlevel 1 (
    echo [STEP] Installing Rust target %REQ_TARGET%...
    rustup target add "%REQ_TARGET%" || exit /b 1
)
exit /b 0

:target_dir
if defined CARGO_TARGET_DIR (
    set "OUT_TARGET_DIR=%CARGO_TARGET_DIR%"
) else (
    set "OUT_TARGET_DIR=%REPO%\prototype\target"
)
exit /b 0

:build_windows
echo.
echo [STEP] Building Windows x86_64 (x86_64-pc-windows-msvc)...
setlocal EnableDelayedExpansion
call :find_vs || (endlocal & exit /b 1)
call "%VCVARS%" >nul || (endlocal & exit /b 1)
call :ensure_rust_target x86_64-pc-windows-msvc || (endlocal & exit /b 1)
where nasm.exe >nul 2>&1
if errorlevel 1 (
    set "AWS_LC_SYS_PREBUILT_NASM=1"
)
cargo build --release --locked --manifest-path "%MANIFEST%" --target x86_64-pc-windows-msvc || (endlocal & exit /b 1)
call :target_dir
copy /y "%OUT_TARGET_DIR%\x86_64-pc-windows-msvc\release\xrust.exe" "%DIST%\xrust-windows-x86_64.exe" >nul || (endlocal & exit /b 1)
echo [OK] Built %DIST%\xrust-windows-x86_64.exe
endlocal
exit /b 0

:find_ndk
if defined ANDROID_NDK_ROOT if exist "%ANDROID_NDK_ROOT%\toolchains\llvm\prebuilt\windows-x86_64\bin" exit /b 0
if defined ANDROID_NDK_HOME if exist "%ANDROID_NDK_HOME%\toolchains\llvm\prebuilt\windows-x86_64\bin" (
    set "ANDROID_NDK_ROOT=%ANDROID_NDK_HOME%"
    exit /b 0
)
if defined ANDROID_NDK if exist "%ANDROID_NDK%\toolchains\llvm\prebuilt\windows-x86_64\bin" (
    set "ANDROID_NDK_ROOT=%ANDROID_NDK%"
    exit /b 0
)
if exist "%LOCALAPPDATA%\Android\Sdk\ndk" (
    for /f "delims=" %%D in ('dir /b /ad /o-n "%LOCALAPPDATA%\Android\Sdk\ndk" 2^>nul') do (
        if exist "%LOCALAPPDATA%\Android\Sdk\ndk\%%D\toolchains\llvm\prebuilt\windows-x86_64\bin" (
            set "ANDROID_NDK_ROOT=%LOCALAPPDATA%\Android\Sdk\ndk\%%D"
            exit /b 0
        )
    )
)
echo [ERROR] Android NDK not found. Set ANDROID_NDK_ROOT or install NDK via Android SDK.
exit /b 1

:build_android_arm64
call :build_android_target aarch64-linux-android aarch64_linux_android AARCH64_LINUX_ANDROID aarch64-linux-android%XRUST_ANDROID_API%-clang.cmd aarch64-linux-android%XRUST_ANDROID_API%-clang++.cmd xrust-android-arm64
exit /b %errorlevel%

:build_android_all
call :build_android_target aarch64-linux-android aarch64_linux_android AARCH64_LINUX_ANDROID aarch64-linux-android%XRUST_ANDROID_API%-clang.cmd aarch64-linux-android%XRUST_ANDROID_API%-clang++.cmd xrust-android-arm64 || exit /b 1
call :build_android_target armv7-linux-androideabi armv7_linux_androideabi ARMV7_LINUX_ANDROIDEABI armv7a-linux-androideabi%XRUST_ANDROID_API%-clang.cmd armv7a-linux-androideabi%XRUST_ANDROID_API%-clang++.cmd xrust-android-armv7 || exit /b 1
call :build_android_target x86_64-linux-android x86_64_linux_android X86_64_LINUX_ANDROID x86_64-linux-android%XRUST_ANDROID_API%-clang.cmd x86_64-linux-android%XRUST_ANDROID_API%-clang++.cmd xrust-android-x86_64 || exit /b 1
exit /b 0

:build_android_target
set "RUST_TARGET=%~1"
set "ENV_LOWER=%~2"
set "ENV_UPPER=%~3"
set "CC_NAME=%~4"
set "CXX_NAME=%~5"
set "OUT_NAME=%~6"
echo.
echo [STEP] Building Android %RUST_TARGET%...
setlocal EnableDelayedExpansion
call :find_ndk || (endlocal & exit /b 1)
call :ensure_rust_target "%RUST_TARGET%" || (endlocal & exit /b 1)
set "TOOLCHAIN_BIN=%ANDROID_NDK_ROOT%\toolchains\llvm\prebuilt\windows-x86_64\bin"
set "ANDROID_NDK=%ANDROID_NDK_ROOT%"
set "ANDROID_NDK_HOME=%ANDROID_NDK_ROOT%"
set "PATH=%TOOLCHAIN_BIN%;%PATH%"
set "CMAKE_GENERATOR=Ninja"
set "CC_%ENV_LOWER%=%TOOLCHAIN_BIN%\%CC_NAME%"
set "CXX_%ENV_LOWER%=%TOOLCHAIN_BIN%\%CXX_NAME%"
set "AR_%ENV_LOWER%=%TOOLCHAIN_BIN%\llvm-ar.exe"
set "RANLIB_%ENV_LOWER%=%TOOLCHAIN_BIN%\llvm-ranlib.exe"
set "CARGO_TARGET_%ENV_UPPER%_LINKER=%TOOLCHAIN_BIN%\%CC_NAME%"
where nasm.exe >nul 2>&1
if errorlevel 1 (
    set "AWS_LC_SYS_PREBUILT_NASM=1"
)
cargo build --release --locked --manifest-path "%MANIFEST%" --target "%RUST_TARGET%" || (endlocal & exit /b 1)
call :target_dir
copy /y "%OUT_TARGET_DIR%\%RUST_TARGET%\release\xrust" "%DIST%\%OUT_NAME%" >nul || (endlocal & exit /b 1)
echo [OK] Built %DIST%\%OUT_NAME%
endlocal
exit /b 0

:build_linux
echo.
echo [STEP] Building Linux binary via WSL (%XRUST_WSL_DISTRO%)...
wsl -d %XRUST_WSL_DISTRO% --cd "%REPO%" -e bash -lc "set -euo pipefail; [ -f ~/.cargo/env ] && source ~/.cargo/env; export CARGO_TARGET_DIR=${XRUST_LINUX_TARGET_DIR:-$HOME/xrust-bench/release-target}; cargo build --release --locked --manifest-path prototype/Cargo.toml --target x86_64-unknown-linux-gnu; cp -f $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/xrust dist/xrust-linux-x86_64-gnu; if command -v musl-gcc >/dev/null 2>&1 && rustup target list --installed | grep -qx x86_64-unknown-linux-musl; then cargo build --release --locked --manifest-path prototype/Cargo.toml --target x86_64-unknown-linux-musl && cp -f $CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/xrust dist/xrust-linux-x86_64-musl; else echo '[INFO] Skipping x86_64-unknown-linux-musl (musl-gcc or rustup target not installed in WSL)'; fi; if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 && rustup target list --installed | grep -qx aarch64-unknown-linux-gnu; then CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc cargo build --release --locked --manifest-path prototype/Cargo.toml --target aarch64-unknown-linux-gnu && cp -f $CARGO_TARGET_DIR/aarch64-unknown-linux-gnu/release/xrust dist/xrust-linux-aarch64-gnu; else echo '[INFO] Skipping aarch64-unknown-linux-gnu (aarch64-linux-gnu-gcc or rustup target not installed in WSL)'; fi" || exit /b 1
echo [OK] Built %DIST%\xrust-linux-x86_64-gnu
exit /b 0

:write_checksums
powershell -NoProfile -Command "Get-ChildItem -File '%DIST%' | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | Sort-Object Name | ForEach-Object { $h = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLowerInvariant(); ('{0} *{1}' -f $h, $_.Name) } | Set-Content -Encoding Ascii '%DIST%\SHA256SUMS.txt'" || exit /b 1
exit /b 0
