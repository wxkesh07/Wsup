# WSUP setup check: verifies the local toolchain and builds release binaries.
# This script installs NOTHING system-wide; it only adds an existing MSYS2
# dlltool to PATH for this session when present.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

if (Test-Path "C:\msys64\mingw64\bin\dlltool.exe") {
    $env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
}

Write-Host "rustc: $(rustc --version)"
Write-Host "cargo: $(cargo --version)"
Write-Host "git:   $(git --version)"
foreach ($tool in @("audit", "deny", "fuzz")) {
    $out = cargo $tool --version 2>&1 | Select-Object -First 1
    if ($LASTEXITCODE -eq 0) { Write-Host "cargo $tool : $out" }
    else { Write-Host "cargo $tool : NOT INSTALLED (optional; see docs/FINAL_DEVELOPMENT_REPORT.md)" }
}

cargo build --workspace --release
if ($LASTEXITCODE -ne 0) { throw "release build failed" }
Write-Host "Binaries: target\release\wsup-relay.exe, target\release\wsup-client.exe"
Write-Host "Next: .\scripts\demo.ps1"
