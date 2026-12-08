# Installs trans on Windows.
#
#   .\install.ps1                  build and install to %LOCALAPPDATA%\Programs\trans
#   .\install.ps1 -Prefix C:\Tools\trans
#   .\install.ps1 -Uninstall
#
# If scripts are blocked, run install.cmd instead (same arguments).

param(
    [switch]$Uninstall,
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA "Programs\trans")
)

$ErrorActionPreference = "Stop"

function Say($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Die($msg) { Write-Host "error: $msg" -ForegroundColor Red; exit 1 }

function Get-UserPath {
    $p = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($null -eq $p) { return "" }
    return $p
}

function Test-InPath($dir, $pathValue) {
    $norm = $dir.TrimEnd('\')
    foreach ($entry in ($pathValue -split ';')) {
        if ($entry -and ($entry.TrimEnd('\') -ieq $norm)) { return $true }
    }
    return $false
}

$Bin = Join-Path $Prefix "trans.exe"

if ($Uninstall) {
    if (Test-Path $Prefix) {
        Remove-Item -Recurse -Force $Prefix
        Say "removed $Prefix"
    } else {
        Say "$Prefix is not installed"
    }
    $userPath = Get-UserPath
    if (Test-InPath $Prefix $userPath) {
        $kept = ($userPath -split ';') | Where-Object { $_ -and ($_.TrimEnd('\') -ine $Prefix.TrimEnd('\')) }
        [Environment]::SetEnvironmentVariable("Path", ($kept -join ';'), "User")
        Say "removed $Prefix from user PATH"
    }
    exit 0
}

# --- Rust toolchain -----------------------------------------------------------
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path $cargoBin "cargo.exe"))) {
    $env:Path = "$cargoBin;$env:Path"
}

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $answer = Read-Host "Rust is not installed. Install it now via rustup (https://rustup.rs)? [y/N]"
    if ($answer -notmatch '^(y|yes)$') { Die "Rust is required: https://rustup.rs" }

    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Say "installing rustup with winget"
        winget install --id Rustlang.Rustup -e --accept-source-agreements --accept-package-agreements
    } else {
        Say "downloading rustup-init.exe"
        $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64" } else { "x86_64" }
        $init = Join-Path $env:TEMP "rustup-init.exe"
        Invoke-WebRequest -UseBasicParsing "https://static.rust-lang.org/rustup/dist/$arch-pc-windows-msvc/rustup-init.exe" -OutFile $init
        & $init -y --profile minimal
        if ($LASTEXITCODE -ne 0) { Die "rustup-init failed" }
    }
    $env:Path = "$cargoBin;$env:Path"
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Die "cargo still not found; open a new terminal and run this script again"
    }
}

# --- MSVC linker (Visual Studio Build Tools) ----------------------------------
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$hasVc = $false
if (Test-Path $vswhere) {
    $vc = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $hasVc = [bool]$vc
}
if (-not $hasVc -and -not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
    Write-Host "The MSVC C++ build tools are required to link Rust programs."
    $answer = Read-Host "Install Visual Studio Build Tools now with winget (several GB)? [y/N]"
    if ($answer -match '^(y|yes)$' -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-source-agreements --accept-package-agreements `
            --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    } else {
        Die "install 'Desktop development with C++' from https://visualstudio.microsoft.com/visual-cpp-build-tools/ and run this script again"
    }
}

# --- Build & install ----------------------------------------------------------
Push-Location $PSScriptRoot
try {
    Say "building release binary ($(cargo --version))"
    cargo build --release
    if ($LASTEXITCODE -ne 0) { Die "build failed" }

    Say "installing to $Bin"
    New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
    Copy-Item -Force "target\release\trans.exe" $Bin
} finally {
    Pop-Location
}

$userPath = Get-UserPath
if (-not (Test-InPath $Prefix $userPath)) {
    $newPath = if ($userPath) { "$userPath;$Prefix" } else { $Prefix }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Say "added $Prefix to user PATH (open a new terminal to use it)"
}
$env:Path = "$Prefix;$env:Path"

Say "installed $(& $Bin --version)"
Write-Host ""
Write-Host "Windows uses connect probes (no admin needed):"
Write-Host "  trans 192.168.1.1 -p 1-1024"
Write-Host "  trans 192.168.1.0/24 -p top100 --open --services"
Write-Host "Raw-packet probes (-m syn, -u, -m fin ...) are available on macOS/Linux only."
