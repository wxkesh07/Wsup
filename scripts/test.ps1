# WSUP verification: fmt check, clippy (-D warnings), tests, release build.
# On Windows, getrandom 0.4 (via ml-kem 0.3.8) needs dlltool.exe on PATH;
# if MSYS2/MinGW is installed we add it session-locally (no installs).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

if (Test-Path "C:\msys64\mingw64\bin\dlltool.exe") {
    $env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
}

function Step([string]$Name, [scriptblock]$Cmd) {
    Write-Host "== $Name"
    & $Cmd
    if ($LASTEXITCODE -ne 0) { throw "$Name failed with exit code $LASTEXITCODE" }
}

Step "cargo fmt --check" { cargo fmt --all -- --check }
Step "cargo clippy -D warnings" { cargo clippy --workspace --all-targets -- -D warnings }
Step "cargo test" { cargo test --workspace }
Step "cargo build --release" { cargo build --workspace --release }
Write-Host "ALL CHECKS PASSED"
