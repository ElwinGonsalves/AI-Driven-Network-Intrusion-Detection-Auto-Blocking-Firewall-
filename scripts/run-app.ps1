param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot
)

$ErrorActionPreference = 'Stop'
Set-Location $ProjectRoot

if (Test-Path '.\.venv\Scripts\Activate.ps1') {
    . '.\.venv\Scripts\Activate.ps1'
    Write-Host 'Virtual environment activated.' -ForegroundColor Green
} else {
    Write-Warning 'No .venv found. Using system Python if available.'
}

if (Get-Command python -ErrorAction SilentlyContinue) {
    Write-Host 'Starting dashboard via python app.py ...' -ForegroundColor Cyan
    python app.py
    exit $LASTEXITCODE
}

if (Get-Command py -ErrorAction SilentlyContinue) {
    Write-Host 'Starting dashboard via py -3 app.py ...' -ForegroundColor Cyan
    py -3 app.py
    exit $LASTEXITCODE
}

Write-Error 'Python was not found. Install Python 3.11+ and reopen this terminal.'
