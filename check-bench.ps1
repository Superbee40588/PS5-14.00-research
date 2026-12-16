[CmdletBinding()]
param(
    [string]$Ip = "",
    [int]$Port = 443,
    [int]$DnsPort = 53
)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$gal = Join-Path $root "galberik-userland"

Write-Host "== Python =="
python --version
if ($LASTEXITCODE -ne 0) { Write-Host "FAIL: python not found"; exit 1 }

Write-Host "`n== Syntax =="
python -m py_compile (Join-Path $gal "host.py") (Join-Path $gal "scripts\fakedns.py") (Join-Path $gal "scripts\dumpserver.py")
if ($LASTEXITCODE -eq 0) { Write-Host "OK" } else { Write-Host "FAIL" }

Write-Host "`n== Certificate =="
$cert = Join-Path $gal "certs\localhost.pem"
if (Test-Path $cert) {
    python -c "import ssl,sys; d=ssl._ssl._test_decode_cert(sys.argv[1]); print('subject:', d.get('subject')); print('notAfter:', d.get('notAfter'))" $cert
} else {
    Write-Host "MISSING: $cert"
}

Write-Host "`n== 14.00 profile =="
$off = Join-Path $gal "document\en\ps5\src\firmware\offsets\14.00.js"
$cal = Join-Path $gal "document\en\ps5\src\firmware\calibration\14.00.js"
Select-String -Path $off -Pattern "firmware: '14.00'|calibrated: true|wk_client_ap|wk_pivot|lk_close" | ForEach-Object { $_.Line.Trim() }
Select-String -Path $cal -Pattern "firmware: '14.00'|calibrated: true|early_string_index|stage_bias_cells" | ForEach-Object { $_.Line.Trim() }

Write-Host "`n== Ports =="
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -in @($Port, 80, 5656) } |
    ForEach-Object {
        $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        "$($_.LocalAddress):$($_.LocalPort) pid=$($_.OwningProcess) $($p.ProcessName)"
    }

if (-not $Ip) {
    $Ip = Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.PrefixOrigin -ne "WellKnown" } |
        Sort-Object InterfaceMetric |
        Select-Object -First 1 -ExpandProperty IPAddress
}
Write-Host "`n== LAN address =="
Write-Host $Ip

Write-Host "`n== DNS =="
nslookup manuals.playstation.net <redacted-ip> 2>&1 | Select-Object -Last 6

Write-Host "`n== HTTPS =="
$paths = @(
    "/document/en/ps5/index.html",
    "/document/en/ps5/src/main.js",
    "/document/en/ps5/src/firmware/offsets/14.00.js",
    "/document/en/ps5/src/firmware/calibration/14.00.js",
    "/document/en/ps5/src/webkit/arw.js"
)
foreach ($p in $paths) {
    $code = curl.exe -k -s -o NUL -w "%{http_code}" "https://<redacted-ip>:$Port$p"
    "$code $p"
}
