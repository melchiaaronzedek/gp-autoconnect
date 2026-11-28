# gp start | stop | restart | status | log | otp | otp-watch | enable | disable
param([Parameter(Position = 0)][string]$Cmd = 'status')
$Task = 'GP-Autoconnect'
$Data = Join-Path $env:ProgramData 'gp-autoconnect'
$Log  = Join-Path $Data 'vpn.log'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$admin = $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and $Cmd -notin @('status', 'log')) {
    Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"", $Cmd)
    exit
}

function Stop-Vpn {
    Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
    Get-Process openconnect -ErrorAction SilentlyContinue | Stop-Process -Force
}

switch ($Cmd) {
    'start'   { Start-ScheduledTask -TaskName $Task; "Starting. Run 'gp log' to watch." }
    'stop'    { Stop-Vpn; "Disconnected. It reconnects at next boot, or with 'gp start'." }
    'restart' { Stop-Vpn; Start-Sleep 2; Start-ScheduledTask -TaskName $Task; "Restarted." }
    'disable' { Stop-Vpn; Disable-ScheduledTask -TaskName $Task | Out-Null; "Disconnected and won't start at boot." }
    'enable'  { Enable-ScheduledTask -TaskName $Task | Out-Null; Start-ScheduledTask -TaskName $Task; "Enabled and starting." }
    'status'  {
        $t = Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
        if (-not $t) { "Not installed."; break }
        "Task:        $($t.State)"
        $oc = Get-Process openconnect -ErrorAction SilentlyContinue
        "openconnect: $(if ($oc) { 'running (pid ' + $oc.Id + ')' } else { 'not running' })"
        Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceAlias -match 'wintun|openconnect|tap|tun' } |
            ForEach-Object { "Tunnel:      $($_.InterfaceAlias) $($_.IPAddress)" }
        if (Test-Path $Log) { ""; Get-Content $Log -Tail 5 }
    }
    'log'       { Get-Content $Log -Tail 40 -Wait }
    'otp'       { $py = (Get-ScheduledTask -TaskName $Task).Actions[0].Execute
                  & $py -I (Join-Path $PSScriptRoot 'gp-windows.py') otp }
    'otp-watch' { $py = (Get-ScheduledTask -TaskName $Task).Actions[0].Execute
                  & $py -I (Join-Path $PSScriptRoot 'gp-windows.py') otp --watch }
    default     { "Usage: gp start | stop | restart | status | log | otp | otp-watch | enable | disable" }
}
