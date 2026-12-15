[CmdletBinding()]
param(
    [string]$Ip = "",
    [int]$Port = 443,
    [int]$DnsPort = 53,
    [string]$DocRoot = "",
    [switch]$NoDns,
    [switch]$Background,
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$gal = Join-Path $root "galberik-userland"
$hostPy = Join-Path $gal "host.py"

if (-not (Test-Path $hostPy)) {
    throw "Missing $hostPy"
}

if (-not $Ip) {
    $candidate = Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object {
            $_.IPAddress -notlike "127.*" -and
            $_.IPAddress -notlike "169.254.*" -and
            $_.PrefixOrigin -ne "WellKnown"
        } |
        Sort-Object InterfaceMetric |
        Select-Object -First 1 -ExpandProperty IPAddress
    if (-not $candidate) { throw "No LAN IPv4 found. Pass -Ip <address>." }
    $Ip = $candidate
}

$busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($busy) {
    $proc = Get-Process -Id $busy.OwningProcess -ErrorAction SilentlyContinue
    if ($Force -and $proc -and $proc.ProcessName -eq "python") {
        Write-Host "Stopping python listener pid=$($proc.Id) on port $Port"
        Stop-Process -Id $proc.Id -Force
        Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -match "fakedns\.py" -and $_.CommandLine -match [regex]::Escape($root) } |
            ForEach-Object {
                Write-Host "Stopping orphaned fake DNS pid=$($_.ProcessId)"
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
            }
        Start-Sleep -Seconds 1
    } else {
        throw "Port $Port is held by pid=$($busy.OwningProcess) $($proc.ProcessName). Use -Force to stop a python listener."
    }
}

$pyArgs = @("host.py", "--ip", $Ip, "--port", "$Port", "--dns-port", "$DnsPort")
if ($NoDns) { $pyArgs += "--no-dns" }
if ($DocRoot) { $pyArgs += @("--doc-root", $DocRoot) }

Write-Host "Bench    : $gal"
if ($DocRoot) { Write-Host "Doc root : $DocRoot" }
Write-Host "HTTPS    : https://${Ip}:$Port"
if ($NoDns) {
    Write-Host "DNS      : external (--no-dns); point console DNS elsewhere"
} else {
    Write-Host "Fake DNS : udp/$DnsPort  -> manuals.playstation.net = $Ip"
}
Write-Host "Console  : Primary DNS $Ip, Secondary DNS 0.0.0.0"
Write-Host ""

if ($Background) {
    $logs = Join-Path $root "logs"
    New-Item -ItemType Directory -Force -Path $logs | Out-Null
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $out = Join-Path $logs "host-$stamp.out.log"
    $err = Join-Path $logs "host-$stamp.err.log"
    $proc = Start-Process -FilePath "python" -ArgumentList $pyArgs -WorkingDirectory $gal `
        -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden
    Write-Host "Started host pid=$($proc.Id)"
    Write-Host "stdout: $out"
    Write-Host "stderr: $err"
} else {
    Push-Location $gal
    try { & python @pyArgs } finally { Pop-Location }
}
