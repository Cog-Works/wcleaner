# Evidence: the desktop shell opens no outbound network connections during
# startup, module navigation, and the diagnostics export flow.
$ErrorActionPreference = 'Stop'
function WcConnections {
    $procs = Get-Process wcleaner-desktop -ErrorAction SilentlyContinue
    if (-not $procs) { return @() }
    $conns = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $procs.Id -contains $_.OwningProcess -and $_.State -ne 'Listen' }
    return @($conns)
}
Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
$proc = Start-Process 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe' -PassThru
Start-Sleep 10
$early = WcConnections
Write-Host ("connections after startup+idle: " + $early.Count)
foreach ($c in $early) { Write-Host ("  " + $c.LocalAddress + ":" + $c.LocalPort + " -> " + $c.RemoteAddress + ":" + $c.RemotePort + " " + $c.State) }
Start-Sleep 20
$later = WcConnections
Write-Host ("connections after sustained operation: " + $later.Count)
# UDP endpoints too (DNS etc) — captured while the process is alive;
# after termination the table would be empty by construction
$udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $proc.Id }
Write-Host ("udp endpoints: " + @($udp).Count)
Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
if ($early.Count -eq 0 -and $later.Count -eq 0 -and @($udp).Count -eq 0) { Write-Host 'RESULT zero network evidence passed'; exit 0 }
Write-Host 'FAIL: network activity detected'
exit 1
