# Removes the Windows auto-reconnect and turns the official GlobalProtect client back on.
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"")
    exit
}
$Task = 'GP-Autoconnect'
Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='openconnect.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq 'openconnect.exe' -or $_.CommandLine -match 'gp-windows\.py' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'gp-autoconnect'), (Join-Path $env:ProgramData 'gp-autoconnect') -ErrorAction SilentlyContinue
if (Get-Service PanGPS -ErrorAction SilentlyContinue) {
    Set-Service PanGPS -StartupType Automatic
    Start-Service PanGPS -ErrorAction SilentlyContinue
    Write-Host "Official GlobalProtect client re-enabled."
}
Write-Host "Removed (task, program files, saved password and MFA secret)."
