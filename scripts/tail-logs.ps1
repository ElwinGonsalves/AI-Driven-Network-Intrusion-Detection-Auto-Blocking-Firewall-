param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot
)

$ErrorActionPreference = 'Stop'
Set-Location $ProjectRoot

$logPath = Join-Path $ProjectRoot 'logs\nids.log'
if (-not (Test-Path $logPath)) {
    New-Item -ItemType File -Path $logPath -Force | Out-Null
}

Write-Host "Tailing log file: $logPath" -ForegroundColor Yellow
Write-Host 'Press Ctrl+C to stop this watcher.' -ForegroundColor Yellow
Get-Content -Path $logPath -Tail 30 -Wait
