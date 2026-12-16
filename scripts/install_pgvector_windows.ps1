# Run this script in an ELEVATED (Run as Administrator) PowerShell prompt
# to install Microsoft Visual Studio 2022 Build Tools (C++ workload) and compile
# official pgvector v1.0.0 for PostgreSQL 19 (x64) on Windows.

$ErrorActionPreference = "Stop"
$ExpectedTag = "v1.0.0"
$ExpectedCommit = "5ffa949c3f286ec8fe3b37ec4c17dd24d2522afc"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Please re-run this script from an Administrator PowerShell prompt (needed for VS Build Tools and writing into C:\Program Files\PostgreSQL\19)."
}

$pgRoot = "C:\Program Files\PostgreSQL\19"
if (-not (Test-Path "$pgRoot\include\server\postgres.h") -or -not (Test-Path "$pgRoot\lib\postgres.lib")) {
    throw "PostgreSQL 19 development headers or postgres.lib not found at $pgRoot"
}
$pgVerOut = & "$pgRoot\bin\postgres.exe" --version
if ($pgVerOut -notmatch "PostgreSQL\)\s+19\.") {
    throw "Expected PostgreSQL 19.x at $pgRoot, found: $pgVerOut"
}

$gitExe = "C:\Program Files\Git\cmd\git.exe"
if (-not (Test-Path $gitExe)) {
    throw "Git for Windows not found at $gitExe"
}

$pgvDir = Join-Path $env:LOCALAPPDATA "SecureRag\build\pgvector"
if (-not (Test-Path "$pgvDir\Makefile.win")) {
    New-Item -ItemType Directory -Force -Path (Split-Path $pgvDir -Parent) | Out-Null
    & $gitExe clone --branch $ExpectedTag --depth 1 https://github.com/pgvector/pgvector.git $pgvDir
    if ($LASTEXITCODE -ne 0) { throw "git clone failed with exit code $LASTEXITCODE" }
}

Push-Location $pgvDir
try {
    $actualCommit = (& $gitExe rev-parse HEAD).Trim()
    if ($actualCommit -ne $ExpectedCommit) {
        throw "pgvector commit mismatch! Expected $ExpectedCommit ($ExpectedTag), got $actualCommit"
    }
} finally {
    Pop-Location
}

# Locate or install official Visual Studio 2022 Build Tools (Desktop development with C++)
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vcvars = $null
if (Test-Path $vswhere) {
    $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($vsPath) {
        $candidate = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
        if (Test-Path $candidate) { $vcvars = $candidate }
    }
}

if (-not $vcvars) {
    Write-Host "Installing official Visual Studio 2022 Build Tools (C++ workload)..."
    winget install --id Microsoft.VisualStudio.2022.BuildTools -e --source winget --accept-package-agreements --accept-source-agreements --override "--wait --quiet --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    if ($LASTEXITCODE -ne 0) {
        throw "Visual Studio Build Tools installation failed with exit code $LASTEXITCODE"
    }
    if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found after Visual Studio Build Tools install." }
    $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vsPath) { throw "Visual Studio C++ Build Tools installation not detected." }
    $vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
    if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }
}

Write-Host "Building and installing pgvector $ExpectedTag ($ExpectedCommit) with PGROOT=$pgRoot..."
$cmd = "call `"$vcvars`" && set `"PGROOT=$pgRoot`" && cd /d `"$pgvDir`" && nmake /F Makefile.win && nmake /F Makefile.win install"
cmd.exe /c $cmd
if ($LASTEXITCODE -ne 0) {
    throw "pgvector nmake build/install failed with exit code $LASTEXITCODE"
}

Write-Host "Installed files check:"
Get-Item "$pgRoot\lib\vector.dll", "$pgRoot\share\extension\vector.control", "$pgRoot\share\extension\vector--1.0.0.sql" | Select-Object FullName, Length
