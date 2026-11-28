# Windows version

Same idea as the Linux version: it logs in with your password and a TOTP code it generates itself, connects with openconnect, and logs in again whenever the VPN drops. It runs as a scheduled task under SYSTEM, starts at boot, and keeps running on battery.

The same trade-off as on Linux applies: anyone with admin rights on this PC can sign in to the VPN as you without your phone. Read [the main README](../README.md#before-you-install-what-the-mfa-automation-costs-you) first.

## What you need

- **Python 3.6 or newer.** Anaconda works. The installer finds it in the usual places.
- **OpenConnect-GUI**, the official Windows installer from the OpenConnect project: <https://www.infradead.org/openconnect-gui/download/openconnect-gui-1.6.2-win64.exe>. You never open the GUI. It ships no `openconnect.exe`, only the OpenConnect library (`libopenconnect-5.dll`, v9.12), `wintun.dll` and `vpnc-script.js`, and `gp-windows.py` drives that library directly.

  A command-line `openconnect.exe` works too, for example from MSYS2: `install.cmd -OpenConnect "C:\path\to\openconnect.exe"`.
- The QR code from the MFA email (PDF, PNG or JPG), or the secret key printed under it.

## Install

1. Download the repo (green **Code** button, then **Download ZIP**) and unzip it.
2. Open the `windows` folder and double-click `install.cmd`. Accept the admin prompt.
3. Type your username and password, then drag the QR PDF into the window and press Enter.
4. Compare the code it prints with your phone's authenticator app. They should match.

The installer then watches the log for 30 seconds. You're connected when you see `Login OK` followed by `Configured as <ip>`.

If the official GlobalProtect client is installed, the installer offers to disable it, because both clients can't hold the tunnel at once. `uninstall.cmd` turns it back on.

## Everyday use

Run these from `C:\Program Files\gp-autoconnect`, or add that folder to PATH:

| Command | What it does |
|---|---|
| `gp status` | Shows whether it's connected, plus the last log lines |
| `gp log` | Follows the log live (Ctrl+C to stop watching) |
| `gp stop` | Disconnects until the next boot or `gp start` |
| `gp start` / `gp restart` | Connects, or reconnects |
| `gp disable` / `gp enable` | Stops it starting at boot, or turns that back on |
| `gp otp` / `gp otp-watch` | Shows the current MFA code, for signing in somewhere else |

Commands that change something ask for admin rights.

## Where things live

- `C:\Program Files\gp-autoconnect\`: the scripts.
- `C:\ProgramData\gp-autoconnect\vpn.log`: the log.
- `C:\ProgramData\gp-autoconnect\secret\creds`: your password and MFA secret. Only SYSTEM and Administrators can read it.

To change the password or the QR code later, run `install.cmd -ResetCreds` or `install.cmd -ResetOtp`.

## Differences from Linux

- openconnect for Windows can't run the HIP report script that this gateway requires. Without that report the tunnel comes up but no traffic passes. `gp-windows.py` sends the report itself right after connecting, using the tunnel IP and the md5 that openconnect logs. `HIP: report submitted and accepted` in the log means it worked.
- When the library runs inside Python, it starts the routing script (`vpnc-script.js`) with an almost empty environment, so the script can't find `cmd.exe`, `netsh` or `route`. The installer therefore points openconnect at `vpnc-wrapper.js`, which restores the environment and then runs the real script.
- A command-line `openconnect.exe` looks for `vpnc-script-win.js` in its own folder. If that file is missing, the tunnel comes up with no routes or DNS. Copy `vpnc-script-win.js` from <https://gitlab.com/openconnect/vpnc-scripts> next to the exe and run the installer again.

Tested on Windows 11 Home with Anaconda Python 3.9 and OpenConnect-GUI 1.6.2 (libopenconnect v9.12). It logs in with MFA, sends the HIP report, sets up routes and DNS, and reconnects on its own when the session dies.

## If it doesn't connect

Run `gp log`, then look for these lines:

- `Login rejected`: wrong password, or the PC clock is off. TOTP needs the clock right to within about 30 seconds, so turn on "Set time automatically".
- `Cannot start openconnect`: the path in `C:\ProgramData\gp-autoconnect\config` is wrong. Run the installer again, with `-OpenConnect` if you use a command-line openconnect.
- `Could not create the tunnel adapter`: the task isn't running with admin rights, or `wintun.dll` is missing. Run the installer again.
- Errors about tun, TAP or wintun: `wintun.dll` must sit next to `openconnect.exe`. It comes from <https://www.wintun.net>, amd64 build.
