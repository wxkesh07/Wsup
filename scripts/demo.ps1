# WSUP live demo: relay + two UI clients (Alice/Bob) on loopback.
# Exercises connect -> handshake -> fingerprint verify -> encrypted send both ways.
# Test passphrases below are DEMO-ONLY secrets for throwaway local stores.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$relayExe  = "target\release\wsup-relay.exe"
$clientExe = "target\release\wsup-client.exe"
if (-not (Test-Path $relayExe)) { throw "release binaries missing; run .\scripts\setup.ps1 first" }

$env:WSUP_RELAY_TOKEN = "demo-relay-token-change-me-0123456789"
$tmp = Join-Path $env:TEMP "wsup-demo"
New-Item -ItemType Directory -Force $tmp | Out-Null
$procs = @()

function Wait-Http([string]$Url, [int]$TimeoutSec = 20) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try { return Invoke-RestMethod -Uri $Url -TimeoutSec 2 } catch { Start-Sleep -Milliseconds 300 }
    }
    throw "timeout waiting for $Url"
}
function Wait-Until([string]$What, [int]$TimeoutSec, [scriptblock]$Cond) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (& $Cond) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "timeout waiting for $What"
}

try {
    $procs += Start-Process $relayExe -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput "$tmp\relay.out" -RedirectStandardError "$tmp\relay.err"
    Start-Sleep -Seconds 1
    Wait-Http "http://127.0.0.1:8788/healthz" | Out-Null
    Write-Host "[demo] relay up on ws://127.0.0.1:8788/ws"

    $env:WSUP_PASSPHRASE = "demo-alice-passphrase-not-secret-0001"
    $procs += Start-Process $clientExe -PassThru -WindowStyle Hidden `
        -ArgumentList "--ui","127.0.0.1:8791","--store","$tmp\alice.store" `
        -RedirectStandardOutput "$tmp\alice.out" -RedirectStandardError "$tmp\alice.err"
    $env:WSUP_PASSPHRASE = "demo-bob-passphrase-not-secret-00022"
    $procs += Start-Process $clientExe -PassThru -WindowStyle Hidden `
        -ArgumentList "--ui","127.0.0.1:8792","--store","$tmp\bob.store" `
        -RedirectStandardOutput "$tmp\bob.out" -RedirectStandardError "$tmp\bob.err"

    $alice = Wait-Http "http://127.0.0.1:8791/api/status"
    $bob   = Wait-Http "http://127.0.0.1:8792/api/status"
    Write-Host "[demo] Alice routing=$($alice.routing_hex)"
    Write-Host "[demo] Bob   routing=$($bob.routing_hex)"
    Write-Host "[demo] Bob fingerprint (would be compared out-of-band voice/in-person): $($bob.fingerprint)"

    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8791/api/connect" `
        -ContentType "application/json" -Body (@{peer = $bob.routing_hex} | ConvertTo-Json) | Out-Null

    Wait-Until "Alice session established" 20 {
        (Invoke-RestMethod "http://127.0.0.1:8791/api/status").session_state -eq "established"
    }
    Wait-Until "Bob session established" 20 {
        (Invoke-RestMethod "http://127.0.0.1:8792/api/status").session_state -eq "established"
    }
    Write-Host "[demo] encrypted session established on both sides"

    $aliceNow = Invoke-RestMethod "http://127.0.0.1:8791/api/status"
    Write-Host "[demo] Alice trust before OOB compare: $($aliceNow.peer_trust) (plain session-established badge must NOT say verified)"
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8791/api/verify" `
        -ContentType "application/json" -Body (@{fingerprint = $bob.fingerprint} | ConvertTo-Json) | Out-Null
    $aliceNow = Invoke-RestMethod "http://127.0.0.1:8791/api/status"
    Write-Host "[demo] Alice trust after fingerprint compare: $($aliceNow.peer_trust)"

    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8791/api/send" `
        -ContentType "application/json" -Body (@{text = "hello Bob, end-to-end encrypted"} | ConvertTo-Json) | Out-Null
    Wait-Until "Bob receives Alice text" 20 {
        $m = Invoke-RestMethod "http://127.0.0.1:8792/api/messages"
        @($m.messages | Where-Object { $_.text -eq "hello Bob, end-to-end encrypted" }).Count -ge 1
    }
    Write-Host "[demo] Bob received Alice's encrypted text"

    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8792/api/send" `
        -ContentType "application/json" -Body (@{text = "reply from Bob, also encrypted"} | ConvertTo-Json) | Out-Null
    Wait-Until "Alice receives Bob reply" 20 {
        $m = Invoke-RestMethod "http://127.0.0.1:8791/api/messages"
        @($m.messages | Where-Object { $_.text -eq "reply from Bob, also encrypted" }).Count -ge 1
    }
    Write-Host "[demo] Alice received Bob's reply"
    Write-Host "[demo] relay log (metadata only, no payloads):"
    Get-Content "$tmp\relay.out" -ErrorAction SilentlyContinue
    Get-Content "$tmp\relay.err" -ErrorAction SilentlyContinue
    Write-Host "DEMO PASSED"
    Write-Host "Interactive UIs were at http://127.0.0.1:8791/ and http://127.0.0.1:8792/ (now stopped)."
}
finally {
    foreach ($p in $procs) {
        if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
}
