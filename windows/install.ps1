# GlobalProtect auto-reconnect installer for Windows.
#   install.cmd                 first install, or fix a broken one
#   install.cmd -ResetCreds     change username / password / QR
#   install.cmd -ResetOtp       change only the MFA QR code
param([switch]$ResetCreds, [switch]$ResetOtp, [string]$OpenConnect, [string]$Python)
$ErrorActionPreference = 'Stop'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"")
    if ($ResetCreds) { $argv += '-ResetCreds' }
    if ($ResetOtp)   { $argv += '-ResetOtp' }
    if ($OpenConnect) { $argv += @('-OpenConnect', "`"$OpenConnect`"") }
    if ($Python)      { $argv += @('-Python', "`"$Python`"") }
    Start-Process powershell -Verb RunAs -ArgumentList $argv
    exit
}

$Task    = 'GP-Autoconnect'
$Src     = $PSScriptRoot
$InstDir = Join-Path $env:ProgramFiles 'gp-autoconnect'
$Data    = Join-Path $env:ProgramData 'gp-autoconnect'
$Secret  = Join-Path $Data 'secret'

function First-Existing($paths) { foreach ($p in $paths) { if ($p -and (Test-Path $p)) { return (Resolve-Path $p).Path } } }

# --- Python ---------------------------------------------------------------
if (-not $Python) {
    $cands = @("$env:USERPROFILE\anaconda3\python.exe", "$env:USERPROFILE\miniconda3\python.exe",
               "$env:ProgramData\anaconda3\python.exe", "$env:ProgramData\miniconda3\python.exe",
               "$env:LOCALAPPDATA\anaconda3\python.exe")
    $cands += Get-Command python.exe, py.exe -All -ErrorAction SilentlyContinue |
              Where-Object { $_.Source -notmatch 'WindowsApps' } | ForEach-Object { $_.Source }
    $Python = First-Existing $cands
}
if (-not $Python) { throw "Python 3 not found. Install it (python.org or Anaconda), or pass -Python C:\path\python.exe" }
$pyver = & $Python -c "import ssl, sys; print(sys.version.split()[0])"
if ($LASTEXITCODE -ne 0) { throw "$Python cannot import ssl" }
Write-Host "Python: $Python ($pyver)"

# --- openconnect ----------------------------------------------------------
if (-not $OpenConnect) {
    $cands = @("$env:ProgramFiles\OpenConnect\openconnect.exe", "${env:ProgramFiles(x86)}\OpenConnect\openconnect.exe",
               "$env:ProgramFiles\OpenConnect-GUI\openconnect.exe", "C:\msys64\mingw64\bin\openconnect.exe",
               "C:\msys64\ucrt64\bin\openconnect.exe")
    $cands += Get-Command openconnect.exe -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source }
    $OpenConnect = First-Existing $cands
}
# OpenConnect-GUI ships no openconnect.exe, only libopenconnect-5.dll, which gp-windows.py can drive directly.
$Library = ''
if (-not $OpenConnect) {
    $Library = First-Existing @("$env:ProgramFiles\OpenConnect-GUI\libopenconnect-5.dll", "${env:ProgramFiles(x86)}\OpenConnect-GUI\libopenconnect-5.dll")
}
if (-not $OpenConnect -and -not $Library) {
    Write-Host ""
    Write-Host "OpenConnect not found. Install OpenConnect-GUI (see windows\README.md), then run install.cmd again,"
    Write-Host "or run:  install.cmd -OpenConnect C:\path\to\openconnect.exe"
    exit 1
}
if ($Library) { $ocDir = Split-Path $Library; Write-Host "openconnect library: $Library" }
else { $ocDir = Split-Path $OpenConnect; Write-Host "openconnect: $OpenConnect"
       try { & $OpenConnect --version | Select-Object -First 1 | Write-Host } catch { } }

# The vpnc script sets routes and DNS. openconnect.exe finds vpnc-script-win.js in its folder by itself;
# otherwise pass the path (openconnect runs it with cscript.exe).
$Script = ''
if ($Library -or -not (Test-Path (Join-Path $ocDir 'vpnc-script-win.js'))) {
    $Script = First-Existing @((Join-Path $ocDir 'vpnc-script-win.js'), (Join-Path $ocDir 'vpnc-script.js'), (Join-Path $Src 'vpnc-script-win.js'))
    if ($Script) { Write-Host "vpnc script: $Script" }
    else { Write-Warning "No vpnc-script found: the tunnel will come up without routes/DNS. See windows\README.md"; $Script = '' }
}
if (-not (Test-Path (Join-Path $ocDir 'wintun.dll'))) {
    Write-Warning "No wintun.dll next to openconnect.exe. If connecting fails with a tun/TAP error, see windows\README.md"
}

# --- files ----------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $InstDir, $Data, $Secret | Out-Null
Copy-Item (Join-Path $Src '..\gp-login.py'), (Join-Path $Src 'gp-windows.py') $InstDir -Force
# creds folder: SYSTEM and Administrators only (SIDs, so it works on any Windows language)
& icacls $Secret /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

# In library mode the script gets a stripped environment; vpnc-wrapper.js restores it, then runs the real one.
if ($Library -and $Script) {
    $js = { param($p) $p.Replace('\', '\\') }
    $wrapper = (Get-Content -Raw (Join-Path $Src 'vpnc-wrapper.js')).Replace('@@SCRIPT@@', (& $js $Script)).Replace('@@LOG@@', (& $js (Join-Path $Data 'vpn.log')))
    $Script = Join-Path $Data 'vpnc-wrapper.js'
    Set-Content -Encoding ASCII $Script $wrapper
}
@("server=cgp.cdot.in", "openconnect=$OpenConnect", "library=$Library", "script=$Script") | Set-Content -Encoding ASCII (Join-Path $Data 'config')

# --- credentials + MFA secret ----------------------------------------------
$gpw = Join-Path $InstDir 'gp-windows.py'
$setupArgs = @('setup')
if ($ResetCreds) { $setupArgs += '--reset-creds' }
if ($ResetOtp)   { $setupArgs += '--reset-otp' }
$credsFile = Join-Path $Secret 'creds'
$needQr = $ResetCreds -or $ResetOtp -or -not (Test-Path $credsFile) -or ((Get-Content $credsFile -ErrorAction SilentlyContinue).Count -lt 3)
$lib = $null
if ($needQr) {
    # QR reader for setup only, installed to a temp folder and deleted afterwards
    $lib = Join-Path $env:TEMP ("gp-qr-" + [guid]::NewGuid())
    Write-Host "Fetching QR reader (opencv, pymupdf) for setup..."
    & $Python -m pip install --quiet --disable-pip-version-check --target $lib opencv-python-headless pymupdf
    if ($LASTEXITCODE -eq 0) { $setupArgs += @('--libdir', $lib) }
    else { Write-Warning "Could not install the QR reader; you can paste the secret key instead of a QR file." }
}
& $Python $gpw @setupArgs
$rc = $LASTEXITCODE
if ($lib) { Remove-Item -Recurse -Force $lib -ErrorAction SilentlyContinue }
if ($rc -ne 0) { throw "Setup failed" }

# --- official client: can't share the tunnel -------------------------------
$pangps = Get-Service PanGPS -ErrorAction SilentlyContinue
if ($pangps -and $pangps.StartType -ne 'Disabled') {
    $a = Read-Host "Official GlobalProtect client found. Disable it so it doesn't fight this one? [Y/n]"
    if ($a -notmatch '^[nN]') {
        Get-Process PanGPA -ErrorAction SilentlyContinue | Stop-Process -Force
        Stop-Service PanGPS -Force -ErrorAction SilentlyContinue
        Set-Service PanGPS -StartupType Disabled
        Write-Host "Official client disabled (uninstall.cmd turns it back on)."
    }
}

# --- scheduled task: starts at boot as SYSTEM, keeps running on battery ------
$action    = New-ScheduledTaskAction -Execute $Python -Argument "-I `"$gpw`" run" -WorkingDirectory $InstDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
             -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
             -MultipleInstances IgnoreNew
& (Join-Path $Src 'gp.ps1') stop | Out-Null
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Remove-Item (Join-Path $Data 'last_totp_step') -ErrorAction SilentlyContinue
Copy-Item (Join-Path $Src 'gp.ps1'), (Join-Path $Src 'gp.cmd') $InstDir -Force
Start-ScheduledTask -TaskName $Task

Write-Host ""
Write-Host "Installed and starting. Watching the log for 30s (VPN keeps running after this)."
Write-Host "Look for 'Login OK' then 'Configured as <ip>' = connected."
$log = Join-Path $Data 'vpn.log'
$end = (Get-Date).AddSeconds(30); $pos = 0
if (Test-Path $log) { $pos = (Get-Item $log).Length }
while ((Get-Date) -lt $end) {
    Start-Sleep 2
    if (Test-Path $log) {
        $fs = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite'); $fs.Seek($pos, 'Begin') | Out-Null
        $sr = New-Object IO.StreamReader($fs); $t = $sr.ReadToEnd(); $pos = $fs.Position; $sr.Close()
        if ($t) { Write-Host -NoNewline $t }
    }
}
Write-Host ""
Write-Host "Control it with:  gp start | stop | restart | status | log | otp   (from `"$InstDir`", as admin)"
