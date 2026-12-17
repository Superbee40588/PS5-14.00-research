[CmdletBinding()]
param(
    [switch]$Force
)

$conns = Get-NetTCPConnection -LocalPort 443 -State Listen -ErrorAction SilentlyContinue
if (-not $conns) {
    Write-Host "No listener on 443."
    return
}

foreach ($c in $conns) {
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($c.OwningProcess)" -ErrorAction SilentlyContinue
    $isHost = $proc -and $proc.Name -like "python*" -and $proc.CommandLine -match "host\.py|ug_server\.py"
    if ($isHost -or $Force) {
        Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped pid=$($c.OwningProcess) $($proc.Name)"
    } else {
        Write-Warning "Port 443 held by pid=$($c.OwningProcess) $($proc.Name); use -Force to stop it."
    }
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match "fakedns\.py" -and $_.CommandLine -match [regex]::Escape($root) } |
    ForEach-Object {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped orphaned fake DNS pid=$($_.ProcessId)"
    }
