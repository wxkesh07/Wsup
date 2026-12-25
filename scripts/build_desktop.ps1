# WSUP desktop build: frontend production build + Tauri release build
# (exe + MSI/NSIS bundles) with SHA-256 checksums.
# The installer is UNSIGNED (no code-signing certificate in this environment).
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (Test-Path "C:\msys64\mingw64\bin\dlltool.exe") {
    $env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
}

Push-Location "apps\desktop"
try {
    if (-not (Test-Path "node_modules")) { throw "run 'npm install' in apps\desktop first" }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
    npx tauri build
    if ($LASTEXITCODE -ne 0) { throw "tauri build failed" }
}
finally { Pop-Location }

$bundleDir = "apps\desktop\src-tauri\target\release\bundle"
$artifacts = Get-ChildItem -Recurse $bundleDir -File -Include *.exe,*.msi |
    Where-Object { $_.FullName -notmatch '\\nsis\\' -or $_.Name -like '*setup*' }
Write-Host ""
Write-Host "Artifacts:"
foreach ($a in $artifacts) {
    $hash = (Get-FileHash $a.FullName -Algorithm SHA256).Hash.ToLower()
    Write-Host "  $($a.Name)"
    Write-Host "    size: $($a.Length) bytes"
    Write-Host "    sha256: $hash"
    "$hash  $($a.Name)" | Out-File -Encoding ascii "$($a.FullName).sha256"
}
Write-Host ""
Write-Host "NOTE: installer is unsigned (no code-signing certificate available)."
Write-Host "Windows SmartScreen will warn; verify SHA-256 against the .sha256 files."
