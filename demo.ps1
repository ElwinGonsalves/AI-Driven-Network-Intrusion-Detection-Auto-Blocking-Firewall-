param(
    [string]$DashboardHost = '127.0.0.1',
    [int]$Port = 5000,
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $projectRoot

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning 'Run VS Code/PowerShell as Administrator for packet capture and firewall auto-blocking.'
}

if (-not (Test-Path '.env')) {
    if (Test-Path '.env.example') {
        Copy-Item '.env.example' '.env'
        Write-Host 'Created .env from .env.example' -ForegroundColor Green
    } else {
        Write-Warning '.env.example not found. Continuing with current environment variables.'
    }
}

New-Item -ItemType Directory -Force logs | Out-Null
$logPath = Join-Path $projectRoot 'logs\nids.log'
if (-not (Test-Path $logPath)) {
    New-Item -ItemType File -Path $logPath -Force | Out-Null
}

$runAppScript = Join-Path $projectRoot 'scripts\run-app.ps1'
$tailLogScript = Join-Path $projectRoot 'scripts\tail-logs.ps1'
$watchFirewallScript = Join-Path $projectRoot 'scripts\watch-firewall.ps1'

foreach ($scriptPath in @($runAppScript, $tailLogScript, $watchFirewallScript)) {
    if (-not (Test-Path $scriptPath)) {
        throw "Missing required script: $scriptPath"
    }
}

Start-Process powershell -ArgumentList @(
    '-NoExit',
    '-ExecutionPolicy', 'Bypass',
    '-File', $runAppScript,
    '-ProjectRoot', $projectRoot
) | Out-Null

Start-Sleep -Seconds 2

Start-Process powershell -ArgumentList @(
    '-NoExit',
    '-ExecutionPolicy', 'Bypass',
    '-File', $tailLogScript,
    '-ProjectRoot', $projectRoot
) | Out-Null

Start-Process powershell -ArgumentList @(
    '-NoExit',
    '-ExecutionPolicy', 'Bypass',
    '-File', $watchFirewallScript,
    '-ProjectRoot', $projectRoot
) | Out-Null

if (-not $NoBrowser) {
    $url = "http://$DashboardHost`:$Port"
    Start-Process $url | Out-Null
}

Write-Host ''
Write-Host 'Demo mode started.' -ForegroundColor Green
Write-Host 'Opened windows:' -ForegroundColor Green
Write-Host '1) IDS dashboard server (app.py)'
Write-Host '2) Live logs (logs\\nids.log)'
Write-Host '3) Firewall rule monitor (AI_NIDS_BLOCK_*)'
Write-Host ''
Write-Host 'Close those windows to stop watchers/server.' -ForegroundColor Yellow

