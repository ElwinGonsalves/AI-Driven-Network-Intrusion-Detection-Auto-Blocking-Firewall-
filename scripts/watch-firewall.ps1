param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot
)

$ErrorActionPreference = 'Continue'
Set-Location $ProjectRoot

while ($true) {
    Clear-Host
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Write-Host "AI IDS Firewall Rules Monitor  |  $timestamp" -ForegroundColor Cyan
    Write-Host 'Rule filter: AI_NIDS_BLOCK_*' -ForegroundColor Cyan
    Write-Host ''

    $rules = Get-NetFirewallRule -DisplayName 'AI_NIDS_BLOCK_*' -ErrorAction SilentlyContinue
    if (-not $rules) {
        Write-Host 'No block rules found yet.' -ForegroundColor Yellow
        Write-Host 'Trigger a detection event to see rule creation in real time.' -ForegroundColor Yellow
    } else {
        $rows = foreach ($rule in $rules) {
            $addressFilters = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
            if ($addressFilters) {
                foreach ($addressFilter in $addressFilters) {
                    [PSCustomObject]@{
                        RuleName      = $rule.DisplayName
                        Direction     = $rule.Direction
                        Action        = $rule.Action
                        RemoteAddress = $addressFilter.RemoteAddress
                        Enabled       = $rule.Enabled
                    }
                }
            } else {
                [PSCustomObject]@{
                    RuleName      = $rule.DisplayName
                    Direction     = $rule.Direction
                    Action        = $rule.Action
                    RemoteAddress = '(n/a)'
                    Enabled       = $rule.Enabled
                }
            }
        }

        $rows |
            Sort-Object RemoteAddress, Direction |
            Format-Table RuleName, Direction, Action, RemoteAddress, Enabled -AutoSize
    }

    Start-Sleep -Seconds 2
}
