#!/bin/bash
# Prints the current MFA code from the secret that install.sh saved.
# Use it when another device (a second laptop, a phone) asks for the verification code.
#   sudo ./otp.sh           print one code
#   sudo ./otp.sh --watch   live code, refreshes every second (Ctrl+C to stop)
set -eu

[ "$EUID" -eq 0 ] || { echo "Run with sudo: sudo ./otp.sh" >&2; exit 1; }

CREDS=/etc/gp-autoconnect/creds
LIB=/usr/local/lib/gp-autoconnect/gp-login.py
[ -r "$CREDS" ] && [ -r "$LIB" ] || { echo "Not installed yet: run sudo ./install.sh first" >&2; exit 1; }

exec /usr/bin/python3 -I - "$CREDS" "$LIB" "${1:-}" <<'EOF'
import importlib.util, sys, time

creds, lib, mode = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("g", lib)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
key, digits, period, digest = g.parse_totp(open(creds).read().splitlines()[2].strip())


def show(end="\n"):
    now = time.time()
    code = g.totp(key, digits, period, digest, int(now) // period)
    print(f"{code}   (valid for {period - int(now) % period:2d}s) ", end=end, flush=True)


if mode == "--watch":
    try:
        while True:
            show("\r")
            time.sleep(1)
    except KeyboardInterrupt:
        print()
else:
    show()
EOF
