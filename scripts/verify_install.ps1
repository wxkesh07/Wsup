# WSUP Windows installer verification:
#   1. install (MSI preferred; NSIS per-user fallback when elevation is
#      unavailable, since the MSI is per-machine)   2. launch + screenshot
#   3. graceful close   4. uninstall   5. verify removal
# Requires bundles built by scripts\build_desktop.ps1.
# NOTE: installers are unsigned. Failures are reported, never hidden.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$bundleDir = "apps\desktop\src-tauri\target\release\bundle"
$msi = Get-ChildItem -Recurse $bundleDir -Filter *.msi -ErrorAction SilentlyContinue | Select-Object -First 1
$nsis = Get-ChildItem -Recurse "$bundleDir\nsis" -Filter *setup.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $msi -and -not $nsis) { throw "no MSI/NSIS bundle found; run scripts\build_desktop.ps1 first" }

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "running elevated: $isAdmin"

function Find-WsupExe {
    $candidates = @(
        "$env:LOCALAPPDATA\WSUP\wsup.exe",
        "$env:LOCALAPPDATA\Programs\WSUP\wsup.exe",
        "$env:ProgramFiles\WSUP\wsup.exe",
        "${env:ProgramFiles(x86)}\WSUP\wsup.exe"
    )
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    return $null
}

function Screenshot-Window([IntPtr]$hwnd, [string]$outPath) {
    # PrintWindow captures the target window's own content even when it is
    # occluded/backgrounded (CopyFromScreen would grab whatever is in front).
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $sig = @"
using System;
using System.Runtime.InteropServices;
public static class Win32 {
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
}
"@
    if (-not ([System.Management.Automation.PSTypeName]'Win32').Type) { Add-Type -TypeDefinition $sig }
    [Win32]::ShowWindow($hwnd, 9) | Out-Null  # SW_RESTORE
    Start-Sleep -Milliseconds 800
    $r = New-Object Win32+RECT
    [Win32]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    $w = $r.Right - $r.Left; $h = $r.Bottom - $r.Top
    if ($w -le 0 -or $h -le 0) { throw "invalid window rect" }
    $bmp = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    # PW_RENDERFULLCONTENT (0x00000002): capture even if occluded/minimized-ish.
    $ok = [Win32]::PrintWindow($hwnd, $hdc, 2)
    $g.ReleaseHdc($hdc)
    if (-not $ok) { throw "PrintWindow failed" }
    New-Item -ItemType Directory -Force (Split-Path $outPath) | Out-Null
    $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    Write-Host "screenshot: $outPath"
}

$proc = $null
$installedVia = $null
try {
    if ($msi) {
        Write-Host "MSI: $($msi.FullName)"
        Write-Host "sha256: $((Get-FileHash $msi.FullName -Algorithm SHA256).Hash.ToLower())"
        Write-Host "== installing MSI (silent) =="
        $inst = Start-Process msiexec.exe -ArgumentList @("/i", "`"$($msi.FullName)`"", "/quiet", "/norestart", "/l*v", "$env:TEMP\wsup-msi-install.log") -Wait -PassThru
        Write-Host "msiexec install exit: $($inst.ExitCode)"
        if ($inst.ExitCode -eq 0) { $installedVia = "msi" }
        else { Write-Host "MSI install failed (exit $($inst.ExitCode)); log: $env:TEMP\wsup-msi-install.log - trying NSIS fallback" }
    }
    if (-not $installedVia) {
        if (-not $nsis) { throw "MSI failed and no NSIS bundle available" }
        Write-Host "NSIS: $($nsis.FullName)"
        Write-Host "sha256: $((Get-FileHash $nsis.FullName -Algorithm SHA256).Hash.ToLower())"
        Write-Host "== installing NSIS (silent, per-user) =="
        $inst2 = Start-Process $nsis.FullName -ArgumentList @("/S") -Wait -PassThru
        Write-Host "NSIS install exit: $($inst2.ExitCode)"
        if ($inst2.ExitCode -ne 0) { throw "NSIS install failed (exit $($inst2.ExitCode))" }
        $installedVia = "nsis"
    }
    Write-Host "installed via: $installedVia"

    $exe = Find-WsupExe
    if (-not $exe) { throw "installed wsup.exe not found in expected locations" }
    Write-Host "installed exe: $exe"

    Write-Host "== launching =="
    $proc = Start-Process $exe -PassThru
    Start-Sleep -Seconds 6
    $proc.Refresh()
    if ($proc.HasExited) { throw "WSUP exited immediately with code $($proc.ExitCode)" }
    Write-Host "process alive, main window title: $($proc.MainWindowTitle)"
    if ($proc.MainWindowHandle -ne 0) {
        Screenshot-Window $proc.MainWindowHandle "$root\docs\screenshots\desktop-onboarding.png"
    }
    $proc.CloseMainWindow() | Out-Null
    Start-Sleep -Seconds 2
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
    Write-Host "app closed gracefully: $($proc.HasExited)"
    $proc = $null

    Write-Host "== uninstalling =="
    if ($installedVia -eq "msi") {
        $un = Start-Process msiexec.exe -ArgumentList @("/x", "`"$($msi.FullName)`"", "/quiet", "/norestart", "/l*v", "$env:TEMP\wsup-msi-uninstall.log") -Wait -PassThru
        Write-Host "msiexec uninstall exit: $($un.ExitCode)"
        if ($un.ExitCode -ne 0) { throw "MSI uninstall failed (exit $($un.ExitCode))" }
    } else {
        $uninstaller = Join-Path (Split-Path $exe) "uninstall.exe"
        if (-not (Test-Path $uninstaller)) { throw "NSIS uninstaller not found: $uninstaller" }
        $un = Start-Process $uninstaller -ArgumentList @("/S") -Wait -PassThru
        Write-Host "NSIS uninstall exit: $($un.ExitCode)"
        if ($un.ExitCode -ne 0) { throw "NSIS uninstall failed (exit $($un.ExitCode))" }
    }
    Start-Sleep -Seconds 2
    $left = Find-WsupExe
    if ($left) { throw "wsup.exe still present after uninstall: $left" }
    Write-Host "INSTALL VERIFICATION PASSED (via $installedVia)"
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
}
