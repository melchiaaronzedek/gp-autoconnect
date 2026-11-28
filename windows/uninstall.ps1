# Removes the Windows auto-reconnect and turns the official GlobalProtect client back on.
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"")
    exit
}
$Task = 'GP-Autoconnect'
Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
Get-Process openconnect -ErrorAction SilentlyContinue | Stop-Process -Force
Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'gp-autoconnect'), (Join-Path $env:ProgramData 'gp-autoconnect') -ErrorAction SilentlyContinue
if (Get-Service PanGPS -ErrorAction SilentlyContinue) {
    Set-Service PanGPS -StartupType Automatic
    Start-Service PanGPS -ErrorAction SilentlyContinue
    Write-Host "Official GlobalProtect client re-enabled."
}
Write-Host "Removed (task, program files, saved password and MFA secret)."
