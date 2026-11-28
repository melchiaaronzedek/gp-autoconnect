"""GlobalProtect auto-reconnect for Windows.

  python gp-windows.py run            reconnect loop (the scheduled task runs this as SYSTEM)
  python gp-windows.py setup [--reset-creds | --reset-otp] [--libdir DIR]
  python gp-windows.py otp [--watch]  print the current MFA code

Logs in with password + TOTP (gp-login.py), submits the HIP report itself (openconnect
can't run its HIP script on Windows, and this gateway requires one), then hands the
session cookie to openconnect.exe. When openconnect exits, it logs in again.
"""
import os
import sys

# Anaconda keeps its OpenSSL DLLs in Library\bin, which is not on PATH for a SYSTEM task.
_LIBBIN = os.path.join(sys.prefix, "Library", "bin")
if os.name == "nt" and os.path.isdir(_LIBBIN):
    os.environ["PATH"] = _LIBBIN + os.pathsep + os.environ.get("PATH", "")
    try:
        os.add_dll_directory(_LIBBIN)
    except (AttributeError, OSError):
        pass

import getpass
import hashlib
import importlib.util
import socket
import subprocess
import time
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "gp-autoconnect")
SECRET_DIR = os.path.join(DATA, "secret")   # SYSTEM + Administrators only (install.ps1 sets the ACL)
CREDS = os.path.join(SECRET_DIR, "creds")   # lines: username, password, otpauth URI or base32 secret
CONF = os.path.join(DATA, "config")         # key=value: server, openconnect, script
LOG = os.path.join(DATA, "vpn.log")
CLIENT_OS = "Linux"                         # same identity as the Linux version, which the gateway accepts

_lp = os.path.join(HERE, "gp-login.py")       # installed copy sits alongside; in the repo it's one level up
if not os.path.exists(_lp):
    _lp = os.path.join(HERE, "..", "gp-login.py")
_spec = importlib.util.spec_from_file_location("gp_login", _lp)
g = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(g)


def say(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, file=sys.stderr, flush=True)


def load_conf():
    conf = {"server": "cgp.cdot.in"}
    try:
        with open(CONF, encoding="utf-8") as f:
            for line in f:
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1)
                    conf[k.strip()] = v.strip()
    except OSError:
        pass
    return conf


# ---------------------------------------------------------------- HIP report

def cookie_opts(cookie):
    return [kv.split("=", 1) if "=" in kv else [kv, ""] for kv in cookie.split("&") if kv]


def csd_md5(cookie):
    """Same digest openconnect computes: md5 of the cookie minus its volatile fields."""
    kept = [f"{k}={v}" for k, v in cookie_opts(cookie) if k not in ("authcookie", "preferred-ip", "preferred-ipv6")]
    return hashlib.md5("&".join(kept).encode()).hexdigest()


def hip_report(cookie, ip, ipv6, md5):
    """Port of openconnect's hipreport.sh, Linux branch (what the Linux version sends)."""
    opts = {k: urllib.parse.unquote(v) for k, v in cookie_opts(cookie)}
    user, domain, computer = (escape(opts.get(k, "")) for k in ("user", "domain", "computer"))
    hostid = "deadbeef-dead-beef-dead-beefdeadbeef"
    now = time.strftime("%m/%d/%Y %H:%M:%S")
    ip, ipv6 = escape(ip or ""), escape(ipv6 or "")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<hip-report name="hip-report">
\t<md5-sum>{md5}</md5-sum>
\t<user-name>{user}</user-name>
\t<domain>{domain}</domain>
\t<host-name>{computer}</host-name>
\t<host-id>{hostid}</host-id>
\t<ip-address>{ip}</ip-address>
\t<ipv6-address>{ipv6}</ipv6-address>
\t<generate-time>{now}</generate-time>
\t<hip-report-version>4</hip-report-version>
\t<categories>
\t\t<entry name="host-info">
\t\t\t<client-version>5.1.5-8</client-version>
\t\t\t<os>Linux Fedora 32</os>
\t\t\t<os-vendor>Linux</os-vendor>
\t\t\t<domain>{domain}.internal</domain>
\t\t\t<host-name>{computer}</host-name>
\t\t\t<host-id>{hostid}</host-id>
\t\t\t<network-interface>
\t\t\t\t<entry name="virbr0">
\t\t\t\t\t<description>virbr0</description>
\t\t\t\t\t<mac-address>01-02-03-00-00-01</mac-address>
\t\t\t\t\t<ip-address>
\t\t\t\t\t\t<entry name={quoteattr(ip)}/>
\t\t\t\t\t</ip-address>
\t\t\t\t\t<ipv6-address>
\t\t\t\t\t\t<entry name={quoteattr(ipv6)}/>
\t\t\t\t\t</ipv6-address>
\t\t\t\t</entry>
\t\t\t</network-interface>
\t\t</entry>
\t\t<entry name="anti-malware">
\t\t\t<list/>
\t\t</entry>
\t\t<entry name="disk-backup">
\t\t\t<list/>
\t\t</entry>
\t\t<entry name="disk-encryption">
\t\t\t<list>
\t\t\t\t<entry>
\t\t\t\t\t<ProductInfo>
\t\t\t\t\t\t<Prod name="cryptsetup" version="2.3.3" vendor="GitLab Inc.">
\t\t\t\t\t\t</Prod>
\t\t\t\t\t\t<drives>
\t\t\t\t\t\t\t<entry>
\t\t\t\t\t\t\t\t<drive-name>/</drive-name>
\t\t\t\t\t\t\t\t<enc-state>encrypted</enc-state>
\t\t\t\t\t\t\t</entry>
\t\t\t\t\t\t</drives>
\t\t\t\t\t</ProductInfo>
\t\t\t\t</entry>
\t\t\t</list>
\t\t</entry>
\t\t<entry name="firewall">
\t\t\t<list>
\t\t\t\t<entry>
\t\t\t\t\t<ProductInfo>
\t\t\t\t\t\t<Prod name="IPTables" version="1.8.4" vendor="IPTables">
\t\t\t\t\t\t</Prod>
\t\t\t\t\t\t<is-enabled>no</is-enabled>
\t\t\t\t\t</ProductInfo>
\t\t\t\t</entry>
\t\t\t\t<entry>
\t\t\t\t\t<ProductInfo>
\t\t\t\t\t\t<Prod name="nftables" version="0.9.3" vendor="The Netfilter Project">
\t\t\t\t\t\t</Prod>
\t\t\t\t\t\t<is-enabled>n/a</is-enabled>
\t\t\t\t\t</ProductInfo>
\t\t\t\t</entry>
\t\t\t</list>
\t\t</entry>
\t\t<entry name="patch-management">
\t\t\t<list>
\t\t\t\t<entry>
\t\t\t\t\t<ProductInfo>
\t\t\t\t\t\t<Prod name="Dandified Yum" version="4.2.23" vendor="Red Hat, Inc.">
\t\t\t\t\t\t</Prod>
\t\t\t\t\t\t<is-enabled>yes</is-enabled>
\t\t\t\t\t</ProductInfo>
\t\t\t\t</entry>
\t\t\t</list>
\t\t\t<missing-patches/>
\t\t</entry>
\t\t<entry name="data-loss-prevention">
\t\t\t<list/>
\t\t</entry>
\t</categories>
</hip-report>
"""


def gw_xml(server, path, body):
    root = ET.fromstring(g.post(server, body, path).strip())
    if root.get("status", "success") != "success":
        raise ValueError(f"{path}: status {root.get('status')}")
    return root


def submit_hip(server, cookie, ip=None, md5=None, ipv6=""):
    """Send the HIP report if the gateway wants one. With no ip, first ask the gateway for one
    (used before an openconnect.exe run). Library mode calls this after connecting, with the
    real tunnel IP and openconnect's own md5, because every getconfig hands out a new IP."""
    try:
        if not ip:
            conf = gw_xml(server, "/ssl-vpn/getconfig.esp",
                          "client-type=1&protocol-version=p1&app-version=5.1.5-8"
                          f"&clientos={CLIENT_OS}&os-version=linux-64"
                          "&hmac-algo=sha1,md5,sha256&enc-algo=aes-128-cbc,aes-256-cbc&" + cookie)
            ip = (conf.findtext("ip-address") or "").strip()
            ipv6 = (conf.findtext("ip-address-v6") or "").strip()
        if not ip and not ipv6:
            say("HIP: gateway gave no tunnel address; skipping")
            return
        md5 = md5 or csd_md5(cookie)
        addr = urllib.parse.urlencode([(k, v) for k, v in (("client-ip", ip), ("client-ipv6", ipv6)) if v])
        check = gw_xml(server, "/ssl-vpn/hipreportcheck.esp",
                       f"client-role=global-protect-full&{cookie}&{addr}&md5={md5}")
        if (check.findtext("hip-report-needed") or "").strip().lower() != "yes":
            say("HIP: report not needed")
            return
        report = urllib.parse.quote(hip_report(cookie, ip, ipv6, md5), safe="")
        gw_xml(server, "/ssl-vpn/hipreport.esp", f"client-role=global-protect-full&{cookie}&{addr}&report={report}")
        again = gw_xml(server, "/ssl-vpn/hipreportcheck.esp",
                       f"client-role=global-protect-full&{cookie}&{addr}&md5={md5}")
        still = (again.findtext("hip-report-needed") or "").strip().lower() == "yes"
        say("HIP: report submitted" + (", but the gateway still asks for one" if still else " and accepted"))
    except Exception as e:  # never block the connection on HIP trouble
        say(f"HIP: failed ({type(e).__name__}: {e}); connecting anyway")


# ---------------------------------------------------------------- reconnect loop

def openconnect_cmd(conf):
    if conf.get("library"):   # OpenConnect-GUI ships only the library: drive it from Python (see connect())
        return [sys.executable, "-I", os.path.abspath(__file__), "connect"]
    cmd = [conf.get("openconnect") or "openconnect.exe",
           "--protocol=gp", "--cookie-on-stdin", "--non-inter",
           "--os=linux-64", "--reconnect-timeout=60"]
    if conf.get("script"):
        cmd.append("--script=" + conf["script"])   # a .js path; openconnect runs it with cscript.exe
    return cmd + [conf["server"]]


def _printf(fmt, args):
    """Format a C printf string from raw varargs (libopenconnect's log callback is variadic)."""
    import ctypes
    import re
    args = list(args)
    long64 = os.name != "nt"   # Windows is LLP64: %ld is 32-bit there

    def take():
        return (args.pop(0) or 0) if args else 0

    def conv(m):
        flags, width, prec, length, c = m.groups()
        if c == "%":
            return "%"
        if width == "*":
            width = str(ctypes.c_int(take() & 0xFFFFFFFF).value)
        if prec == ".*":
            prec = "." + str(ctypes.c_int(take() & 0xFFFFFFFF).value)
        v = take()
        if c in "sS":
            if not v:
                s = "(null)"
            elif c == "S" or length in ("l", "w"):   # wide string (Windows API text)
                s = ctypes.wstring_at(v)
            else:
                s = ctypes.string_at(v).decode("utf-8", "replace")
            if prec:
                s = s[: max(0, int(prec[1:] or 0))]
            return s
        if c == "c":
            return chr(v & 0xFF)
        if c == "p":
            return hex(v)
        bits = 64 if length in ("ll", "z", "j", "t", "I64") or (length == "l" and long64) else 32
        v &= (1 << bits) - 1
        if c in "di" and v >> (bits - 1):
            v -= 1 << bits
        spec = "%" + (flags or "") + (width or "") + (prec or "") + {"i": "d", "u": "d"}.get(c, c)
        return spec % v
    return re.sub(r"%([-+ #0]*)(\*|\d+)?(\.\*|\.\d*)?(hh|h|ll|l|w|z|j|t|I64)?([diouxXsScp%])", conv, fmt)


def connect(server, cookie, lib_path, script):
    """Run one VPN session through libopenconnect (what openconnect.exe's main() does)."""
    import ctypes
    import re
    from ctypes import c_char_p, c_int, c_void_p, CFUNCTYPE, POINTER
    libdir = os.path.dirname(lib_path)
    os.environ["PATH"] = libdir + os.pathsep + os.environ.get("PATH", "")
    if hasattr(os, "add_dll_directory"):
        os.add_dll_directory(libdir)
    if os.path.exists(os.path.join(libdir, "wintun.dll")):
        # openconnect loads wintun.dll only from the exe's folder or System32; preloading makes it reuse this one
        ctypes.WinDLL(os.path.join(libdir, "wintun.dll"))
    if os.name == "nt":
        # libopenconnect (MinGW, msvcrt.dll) builds the vpnc-script environment from msvcrt's _wenviron,
        # which stays empty inside python.exe until something asks for it. Without this the script runs
        # with no ComSpec/PATH/SystemRoot and cannot start netsh/route ("cannot find the file specified").
        try:
            crt = ctypes.CDLL("msvcrt.dll")
            crt._wgetenv.restype = ctypes.c_wchar_p
            crt._wgetenv("PATH")
        except (OSError, AttributeError):
            pass
    lib = ctypes.CDLL(lib_path)
    lib.openconnect_get_version.restype = c_char_p
    lib.openconnect_vpninfo_new.restype = c_void_p
    for fn in ("set_protocol", "set_reported_os", "parse_url", "set_cookie", "make_cstp_connection",
               "setup_dtls", "setup_tun_device", "mainloop", "set_loglevel", "get_ip_info"):
        getattr(lib, "openconnect_" + fn).argtypes = None
    say(f"libopenconnect {lib.openconnect_get_version().decode()}")

    progress_t = CFUNCTYPE(None, c_void_p, c_int, c_char_p, *([ctypes.c_uint64] * 8))
    validate_t = CFUNCTYPE(c_int, c_void_p, c_char_p)
    authform_t = CFUNCTYPE(c_int, c_void_p, c_void_p)

    hip_md5 = []

    def progress(_priv, level, fmt, *a):
        try:
            msg = _printf(fmt.decode("utf-8", "replace"), a)
        except Exception:
            msg = fmt.decode("utf-8", "replace")
        m = re.search(r"HIP report with md5sum ([0-9a-f]{32})", msg)
        if m:
            hip_md5.append(m.group(1))
        sys.stderr.write(msg if msg.endswith("\n") else msg + "\n")
        sys.stderr.flush()

    # Only called when the gateway's certificate fails normal verification: refuse.
    cbs = (validate_t(lambda _p, reason: (say(f"Rejecting server certificate: {reason}"), 1)[1]),
           authform_t(lambda _p, _f: -1), progress_t(progress))
    vi = c_void_p(lib.openconnect_vpninfo_new(b"PAN GlobalProtect", cbs[0], None, cbs[1], cbs[2], None))
    if not vi.value:
        raise SystemExit("openconnect_vpninfo_new failed")
    lib.openconnect_set_loglevel(vi, 1)  # PRG_INFO
    for fn, arg in (("set_protocol", b"gp"), ("set_reported_os", b"linux-64"),
                    ("parse_url", server.encode()), ("set_cookie", cookie.encode())):
        if getattr(lib, "openconnect_" + fn)(vi, c_char_p(arg)):
            raise SystemExit(f"openconnect_{fn} failed")
    if lib.openconnect_make_cstp_connection(vi):
        raise SystemExit("Could not connect to gateway")
    if lib.openconnect_setup_dtls(vi, 60):
        say("ESP (UDP) not available; using the HTTPS tunnel")
    if lib.openconnect_setup_tun_device(vi, c_char_p(script.encode() if script else None), None):
        raise SystemExit("Could not create the tunnel adapter (wintun)")
    info = c_void_p()
    if lib.openconnect_get_ip_info(vi, ctypes.byref(info), None, None) == 0 and info.value:
        addr = ctypes.cast(info, POINTER(c_char_p))[0]
        say(f"Configured as {addr.decode() if addr else '?'}")
        if hip_md5 and addr:   # openconnect can't run the HIP script on Windows: send the report ourselves
            submit_hip(server, cookie, ip=addr.decode(), md5=hip_md5[-1])
    ret = lib.openconnect_mainloop(vi, 60, 10)
    say(f"VPN session ended ({ret})")
    return 1


def run():
    os.makedirs(DATA, exist_ok=True)
    while True:
        if os.path.exists(LOG) and os.path.getsize(LOG) > 5_000_000:
            os.replace(LOG, LOG + ".old")
        with open(LOG, "a", encoding="utf-8", errors="replace", buffering=1) as logf:
            sys.stderr = logf
            conf = load_conf()
            server = conf["server"]
            for _ in range(15):     # don't burn logins while offline
                try:
                    socket.getaddrinfo(server, 443)
                    break
                except OSError:
                    time.sleep(2)
            rc, cookie = g.login(CREDS, server)
            if rc != 0:
                if rc == 2:
                    say("Login rejected; waiting 5 min before retry")
                    time.sleep(300)
                time.sleep(20)
                continue
            if not conf.get("library"):
                submit_hip(server, cookie)   # library mode does it after connecting, in connect()
            say("Starting openconnect")
            try:
                p = subprocess.Popen(openconnect_cmd(conf), stdin=subprocess.PIPE, stdout=logf,
                                     stderr=subprocess.STDOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                p.stdin.write((cookie + "\n").encode())
                p.stdin.close()
                say(f"openconnect exited with code {p.wait()}; reconnecting in 20s")
            except OSError as e:
                say(f"Cannot start openconnect: {e}")
        time.sleep(20)


# ---------------------------------------------------------------- setup / otp

def decode_qr(path, libdir):
    if libdir:
        sys.path.insert(0, libdir)
    import cv2
    import numpy as np
    images = []
    if path.lower().endswith(".pdf"):
        try:
            import pymupdf
        except ImportError:
            import fitz as pymupdf
        for page in pymupdf.open(path):
            pix = page.get_pixmap(dpi=200)
            arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.h, pix.w, pix.n)
            images.append(np.ascontiguousarray(arr[:, :, :3]) if pix.n >= 3 else arr)
    else:
        img = cv2.imdecode(np.fromfile(path, dtype=np.uint8), cv2.IMREAD_COLOR)
        if img is None:
            raise SystemExit(f"Cannot read image {path}")
        images.append(img)
    det = cv2.QRCodeDetector()
    for img in images:
        for scale in (1.0, 0.5, 2.0):
            im = img if scale == 1.0 else cv2.resize(img, None, fx=scale, fy=scale)
            text = det.detectAndDecode(im)[0]
            if text.startswith("otpauth://"):
                return text
    raise SystemExit(f"No authenticator QR code found in {path}")


def current_code(spec):
    key, digits, period, digest = g.parse_totp(spec)
    now = time.time()
    return g.totp(key, digits, period, digest, int(now) // period), period - int(now) % period


def setup(args):
    reset_creds = "--reset-creds" in args
    reset_otp = "--reset-otp" in args or reset_creds
    libdir = args[args.index("--libdir") + 1] if "--libdir" in args else None
    try:
        with open(CREDS, encoding="utf-8") as f:
            lines = f.read().splitlines() + ["", "", ""]
    except OSError:
        lines = ["", "", ""]
    user, password, spec = lines[0], lines[1], lines[2].strip()
    if not user or not password or reset_creds:
        user = input("GlobalProtect username: ").strip()
        password = getpass.getpass("GlobalProtect password (hidden): ")
    if not spec or reset_otp:
        print("MFA setup: give the path of the QR code file from the email (PNG/JPG/PDF),")
        print("or leave empty to paste the secret key instead.")
        qr = input("QR code file: ").strip().strip('"').strip("'")
        spec = decode_qr(os.path.expanduser(qr), libdir) if qr else getpass.getpass("Secret key (hidden): ").strip()
    g.parse_totp(spec)  # fail now, not at the first login
    os.makedirs(SECRET_DIR, exist_ok=True)
    with open(CREDS, "w", encoding="utf-8") as f:
        f.write(f"{user}\n{password}\n{spec}\n")
    code, left = current_code(spec)
    print(f"Check: OTP generated on this machine right now = {code}  <- should match your phone's authenticator app")


def otp(args):
    with open(CREDS, encoding="utf-8") as f:
        spec = f.read().splitlines()[2].strip()
    if "--watch" in args:
        try:
            while True:
                code, left = current_code(spec)
                print(f"{code}   (valid for {left:2d}s) ", end="\r", flush=True)
                time.sleep(1)
        except KeyboardInterrupt:
            print()
    else:
        code, left = current_code(spec)
        print(f"{code}   (valid for {left}s)")


if __name__ == "__main__":
    cmd, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if cmd == "run":
        run()
    elif cmd == "setup":
        setup(rest)
    elif cmd == "otp":
        otp(rest)
    elif cmd == "connect":   # child of run(): cookie on stdin
        c = load_conf()
        sys.exit(connect(c["server"], sys.stdin.readline().strip(), c["library"], c.get("script", "")))
    else:
        print(__doc__)
        sys.exit(3)
