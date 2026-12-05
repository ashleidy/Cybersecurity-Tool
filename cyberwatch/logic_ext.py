"""Lógica pura (sin Qt) de los módulos ampliados: LAN, auditoría, persistencia, archivos,
secretos, codificación, IOC, correo, CVE, WHOIS/subdominios y borrado seguro."""
import base64
import binascii
import codecs
import csv
import hashlib
import html
import io
import ipaddress
import math
import os
import re
import socket
import struct
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email import policy
from email.parser import HeaderParser
from email.utils import getaddresses, parseaddr
from urllib.parse import quote, unquote

from .common import L
from .logic import HAS_REQUESTS

if HAS_REQUESTS:
    import requests
try:
    import psutil
except ImportError:
    psutil = None

IS_WIN, IS_MAC = sys.platform == "win32", sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")


def run_cmd(args, timeout=15):
    """Ejecuta un comando sin ventana y devuelve (código, salida)."""
    kw = {"creationflags": 0x08000000} if IS_WIN else {}
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace", **kw)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001
        return -1, str(e)


def ps(script, timeout=20):
    return run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout)


# ═══ Descubrimiento de red local ═════════════════════════════════════════════
LAN_PORTS = (80, 443, 22, 445, 139, 135, 3389, 8080, 53, 62078, 5353, 21, 23)


def local_network():
    """Devuelve la red IPv4 local (máx. /22) donde está este equipo."""
    ip = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))  # UDP: no envía tráfico, solo elige la interfaz
            ip = s.getsockname()[0]
    except OSError:
        ip = socket.gethostbyname(socket.gethostname())
    mask = "255.255.255.0"
    if psutil:
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and a.address == ip and a.netmask:
                    mask = a.netmask
    net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
    if net.prefixlen < 22:
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
    return ip, net


def read_arp():
    table = {}
    if os.path.exists("/proc/net/arp"):
        with open("/proc/net/arp") as f:
            for line in f.read().splitlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                    table[p[0]] = p[3].upper()
        return table
    _, out = run_cmd(["arp", "-a"])
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})", out):
        table[m.group(1)] = m.group(2).replace("-", ":").upper()
    return table


def _probe_host(ip, ports, timeout):
    alive, open_ports = False, []
    for p in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                rc = s.connect_ex((ip, p))
                if rc == 0:
                    alive = True
                    open_ports.append(p)
                elif rc in (111, 10061, 61, 54):  # conexión rechazada = el equipo existe
                    alive = True
        except OSError:
            pass
    return ip, alive, open_ports


def lan_discover(net, ports, timeout, progress, cancelled):
    hosts = [str(h) for h in net.hosts()]
    found, done = {}, 0
    pool = ThreadPoolExecutor(max_workers=128)
    futs = [pool.submit(_probe_host, h, ports, timeout) for h in hosts]
    try:
        for f in as_completed(futs):
            if cancelled():
                break
            ip, alive, op = f.result()
            done += 1
            if alive:
                found[ip] = op
            if done % 8 == 0 or done == len(hosts):
                progress(done, len(hosts))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    arp = read_arp()
    for ip in arp:  # equipos que solo responden a ARP
        if ipaddress.ip_address(ip) in net and ip not in found:
            found[ip] = []

    def name(ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return ""
    with ThreadPoolExecutor(max_workers=32) as ex:
        names = dict(zip(found, ex.map(name, found)))
    rows = [(ip, arp.get(ip, ""), names[ip], ", ".join(f"{p}/{PORT_NAMES.get(p, '?')}" for p in sorted(op)))
            for ip, op in sorted(found.items(), key=lambda kv: ipaddress.ip_address(kv[0]))]
    return rows, done


PORT_NAMES = {80: "HTTP", 443: "HTTPS", 22: "SSH", 445: "SMB", 139: "NetBIOS", 135: "RPC", 3389: "RDP",
              8080: "HTTP-Alt", 53: "DNS", 62078: "iPhone-sync", 5353: "mDNS", 21: "FTP", 23: "Telnet"}


# ═══ Auditoría de configuración del sistema ══════════════════════════════════
def _reg(hive, path, name):
    try:
        import winreg
        with winreg.OpenKey(getattr(winreg, hive), path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except Exception:
        return None


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _win_audit(add):
    cat = L("Windows", "Windows")
    rc, out = ps("(Get-NetFirewallProfile | ForEach-Object { $_.Enabled }) -join ','")
    vals = [v.strip().lower() for v in out.split(",") if v.strip()]
    if rc == 0 and vals:
        off = vals.count("false")
        add(cat, L("Firewall de Windows", "Windows Firewall"), "ok" if not off else "bad",
            L("Activo en todos los perfiles", "Enabled on all profiles") if not off else
            L(f"Desactivado en {off} perfil(es)", f"Disabled on {off} profile(s)"))
    rc, out = ps("$s=Get-MpComputerStatus; \"$($s.RealTimeProtectionEnabled),$($s.AntivirusSignatureAge)\"")
    m = re.match(r"(True|False),(\d+)", out.strip())
    if m:
        add(cat, L("Antivirus (Defender) en tiempo real", "Defender real-time protection"),
            "ok" if m.group(1) == "True" else "bad", L("Activo", "Enabled") if m.group(1) == "True" else L("Desactivado", "Disabled"))
        age = int(m.group(2))
        add(cat, L("Firmas del antivirus", "Antivirus signatures"), "ok" if age <= 3 else "warn",
            L(f"Antigüedad: {age} día(s)", f"Age: {age} day(s)"))
    elif rc == 0:
        add(cat, "Antivirus", "info", L("No se pudo consultar Defender (¿antivirus de terceros?)", "Could not query Defender (third-party AV?)"))
    uac = _reg("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    if uac is not None:
        add(cat, "UAC", "ok" if uac == 1 else "bad", L("Activado", "Enabled") if uac == 1 else L("Desactivado", "Disabled"))
    rdp = _reg("HKEY_LOCAL_MACHINE", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    if rdp is not None:
        add(cat, L("Escritorio remoto (RDP)", "Remote Desktop (RDP)"), "ok" if rdp == 1 else "warn",
            L("Deshabilitado", "Disabled") if rdp == 1 else L("Habilitado: restringe con VPN/NLA", "Enabled: restrict with VPN/NLA"))
    smb1 = _reg("HKEY_LOCAL_MACHINE", r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    add(cat, "SMBv1", "bad" if smb1 == 1 else "ok", L("Habilitado (obsoleto e inseguro)", "Enabled (obsolete, insecure)")
        if smb1 == 1 else L("No habilitado explícitamente", "Not explicitly enabled"))
    auto = _reg("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon")
    add(cat, L("Inicio de sesión automático", "Automatic logon"), "bad" if str(auto) == "1" else "ok",
        L("Habilitado: la contraseña puede quedar en el registro", "Enabled: password may be stored in the registry")
        if str(auto) == "1" else L("Deshabilitado", "Disabled"))
    rc, out = ps("(Get-LocalUser -Name Guest -ErrorAction SilentlyContinue).Enabled")
    if out.strip() in ("True", "False"):
        add(cat, L("Cuenta Invitado", "Guest account"), "bad" if out.strip() == "True" else "ok",
            L("Habilitada", "Enabled") if out.strip() == "True" else L("Deshabilitada", "Disabled"))
    rc, out = ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue).ProtectionStatus")
    if out.strip() in ("On", "Off", "1", "0"):
        on = out.strip() in ("On", "1")
        add(cat, "BitLocker", "ok" if on else "warn", L("Disco del sistema cifrado", "System drive encrypted") if on
            else L("Disco del sistema sin cifrar", "System drive not encrypted"))


def _linux_audit(add):
    cat = "Linux"
    rc, out = run_cmd(["ufw", "status"])
    if rc == 0 and "Status" in out:
        act = "inactive" not in out.lower()
        add(cat, "Firewall (ufw)", "ok" if act else "bad", L("Activo", "Active") if act else L("Inactivo", "Inactive"))
    else:
        rc2, out2 = run_cmd(["systemctl", "is-active", "firewalld"])
        if out2.strip() == "active":
            add(cat, "Firewall (firewalld)", "ok", L("Activo", "Active"))
        else:
            add(cat, "Firewall", "info", L("No se pudo determinar (requiere root o no hay ufw/firewalld)",
                                           "Could not determine (needs root or no ufw/firewalld)"))
    ssh = _read("/etc/ssh/sshd_config")
    if ssh is not None:
        text = ssh
        d = "/etc/ssh/sshd_config.d"
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                text += "\n" + (_read(os.path.join(d, fn)) or "")
        cfg = {}
        for line in text.splitlines():
            m = re.match(r"\s*(\w+)\s+(\S+)", line)
            if m and not line.strip().startswith("#"):
                cfg.setdefault(m.group(1).lower(), m.group(2).lower())
        prl = cfg.get("permitrootlogin", "prohibit-password")
        add(cat, "SSH PermitRootLogin", "bad" if prl == "yes" else "ok", prl)
        pa = cfg.get("passwordauthentication", "yes")
        add(cat, "SSH PasswordAuthentication", "warn" if pa == "yes" else "ok",
            pa + (L(" (usa claves públicas)", " (use public keys)") if pa == "yes" else ""))
        add(cat, "SSH PermitEmptyPasswords", "bad" if cfg.get("permitemptypasswords") == "yes" else "ok",
            cfg.get("permitemptypasswords", "no"))
    for path, bad_mask, expect in (("/etc/passwd", 0o002, "644"), ("/etc/shadow", 0o007, "640/600")):
        try:
            mode = os.stat(path).st_mode & 0o777
            add(cat, L(f"Permisos de {path}", f"Permissions of {path}"), "bad" if mode & bad_mask else "ok",
                f"{mode:o} ({L('esperado', 'expected')} ≤ {expect})")
        except OSError:
            pass
    aslr = _read("/proc/sys/kernel/randomize_va_space")
    if aslr:
        add(cat, "ASLR", "ok" if aslr.strip() == "2" else "bad", f"randomize_va_space={aslr.strip()}")
    sync = _read("/proc/sys/net/ipv4/tcp_syncookies")
    if sync:
        add(cat, "TCP SYN cookies", "ok" if sync.strip() == "1" else "warn", sync.strip())
    fwd = _read("/proc/sys/net/ipv4/ip_forward")
    if fwd:
        add(cat, "IP forwarding", "ok" if fwd.strip() == "0" else "info", fwd.strip())
    aa = _read("/sys/module/apparmor/parameters/enabled")
    rc, se = run_cmd(["getenforce"])
    if (aa and aa.strip() == "Y") or (rc == 0 and se.strip() == "Enforcing"):
        add(cat, "AppArmor / SELinux", "ok", L("Activo", "Active"))
    else:
        add(cat, "AppArmor / SELinux", "warn", L("No detectado/activo", "Not detected/active"))
    rc, out = run_cmd(["lsblk", "-o", "TYPE"])
    if rc == 0:
        enc = "crypt" in out
        add(cat, L("Cifrado de disco (LUKS)", "Disk encryption (LUKS)"), "ok" if enc else "warn",
            L("Volumen cifrado detectado", "Encrypted volume detected") if enc else L("No detectado", "Not detected"))
    if os.path.exists("/etc/apt"):
        auto = os.path.exists("/etc/apt/apt.conf.d/20auto-upgrades")
        add(cat, L("Actualizaciones automáticas", "Automatic updates"), "ok" if auto else "warn",
            "unattended-upgrades" if auto else L("No configuradas", "Not configured"))
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        add(cat, L("Ejecutando como root", "Running as root"), "warn", L("Evita usar la suite como administrador", "Avoid running this suite as admin"))


def _mac_audit(add):
    cat = "macOS"
    rc, out = run_cmd(["defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"])
    if rc == 0:
        on = out.strip() in ("1", "2")
        add(cat, "Firewall", "ok" if on else "bad", L("Activo", "Enabled") if on else L("Desactivado", "Disabled"))
    for name, cmd, good in (("FileVault", ["fdesetup", "status"], "On"), ("SIP", ["csrutil", "status"], "enabled"),
                            ("Gatekeeper", ["spctl", "--status"], "enabled")):
        rc, out = run_cmd(cmd)
        if rc == 0 or out.strip():
            ok = good.lower() in out.lower()
            add(cat, name, "ok" if ok else "bad", out.strip().splitlines()[0][:80] if out.strip() else "")


def hosts_file_entries():
    path = r"C:\Windows\System32\drivers\etc\hosts" if IS_WIN else "/etc/hosts"
    txt = _read(path) or ""
    rows = []
    for line in txt.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            for host in parts[1:]:
                rows.append((parts[0], host))
    return path, rows


def system_audit():
    """Devuelve filas (categoría, control, nivel, detalle). nivel: ok/warn/bad/info."""
    rows = []

    def add(cat, check, level, detail):
        rows.append((cat, check, level, detail))
    if IS_WIN:
        _win_audit(add)
    elif IS_MAC:
        _mac_audit(add)
    else:
        _linux_audit(add)
    if psutil:
        risky = {23: "Telnet", 21: "FTP", 445: "SMB", 3389: "RDP", 5900: "VNC", 6379: "Redis", 27017: "MongoDB",
                 9200: "Elasticsearch", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 135: "RPC", 139: "NetBIOS"}
        try:
            exposed = sorted({c.laddr.port for c in psutil.net_connections("inet")
                              if c.status == "LISTEN" and c.laddr and c.laddr.ip in ("0.0.0.0", "::") and c.laddr.port in risky})
            add(L("Red", "Network"), L("Servicios sensibles expuestos", "Exposed sensitive services"),
                "bad" if exposed else "ok", ", ".join(f"{p} ({risky[p]})" for p in exposed) or L("Ninguno", "None"))
        except (psutil.AccessDenied, PermissionError):
            add(L("Red", "Network"), L("Servicios sensibles expuestos", "Exposed sensitive services"), "info",
                L("Requiere privilegios elevados", "Requires elevated privileges"))
        try:
            du = psutil.disk_usage(os.path.abspath(os.sep))
            add(L("Sistema", "System"), L("Espacio libre en disco", "Free disk space"), "ok" if du.percent < 90 else "warn",
                f"{100 - du.percent:.0f}% {L('libre', 'free')}")
        except OSError:
            pass
    path, entries = hosts_file_entries()
    odd = [(ip, h) for ip, h in entries if h.lower() != "localhost" and not h.lower().startswith(("ip6-", "localhost."))
           and ip not in ("::1", "127.0.1.1", "255.255.255.255", "fe00::0", "ff00::0", "ff02::1", "ff02::2")]
    add(L("Sistema", "System"), L("Archivo hosts", "Hosts file"), "warn" if odd else "ok",
        (f"{len(odd)} " + L("entradas personalizadas: ", "custom entries: ") + ", ".join(h for _, h in odd[:6])) if odd
        else L("Sin entradas inusuales", "No unusual entries"))
    return rows


# ═══ Persistencia / programas de inicio ══════════════════════════════════════
_HIGH = re.compile(r"(-enc\b|-encodedcommand|frombase64string|mshta|certutil.+-urlcache|bitsadmin|/dev/tcp|"
                   r"\|\s*(ba)?sh\b|bash\s+-i|(powershell|curl|wget|iwr|invoke-webrequest).{0,80}https?://)", re.I)
_MED = re.compile(r"(\\temp\\|\\appdata\\local\\temp|/tmp/|/var/tmp/|\\downloads\\|\\users\\public\\|wscript|cscript|"
                  r"regsvr32|rundll32|cmd(\.exe)?\s+/c|powershell|\.vbs\b|\.js\b|\.hta\b)", re.I)


def autorun_risk(cmd):
    if _HIGH.search(cmd or ""):
        return 2
    if _MED.search(cmd or ""):
        return 1
    return 0


def autoruns():
    """Devuelve filas (ubicación, nombre, comando, riesgo 0-2)."""
    items = []

    def add(loc, name, cmd):
        items.append((loc, name, (cmd or "").strip(), autorun_risk(cmd)))
    if IS_WIN:
        try:
            import winreg
            for hive, hn in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
                for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"):
                    try:
                        with winreg.OpenKey(hive, sub) as k:
                            i = 0
                            while True:
                                n, v, _ = winreg.EnumValue(k, i)
                                add(f"{hn}\\{sub.split(chr(92), 1)[1] if sub.startswith('Software') else sub}", n, str(v))
                                i += 1
                    except OSError:
                        pass
        except ImportError:
            pass
        for d in (os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
                  os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp")):
            if os.path.isdir(d):
                for fn in os.listdir(d):
                    if fn.lower() != "desktop.ini":
                        add(L("Carpeta de inicio", "Startup folder"), fn, os.path.join(d, fn))
        rc, out = run_cmd(["schtasks", "/query", "/fo", "csv", "/nh", "/v"], 40)
        for row in csv.reader(io.StringIO(out)):
            if len(row) > 8 and row[1] and not row[1].startswith("\\Microsoft\\") and row[8] not in ("N/A", "", "COM handler"):
                add(L("Tarea programada", "Scheduled task"), row[1], row[8])
        if psutil:
            try:
                for s in psutil.win_service_iter():
                    info = s.as_dict()
                    bp = info.get("binpath", "") or ""
                    if info.get("start_type") == "automatic" and bp and "\\windows\\" not in bp.lower():
                        add(L("Servicio automático", "Auto-start service"), info["name"], bp)
            except Exception:
                pass
    else:
        home = os.path.expanduser("~")
        dirs = ([os.path.join(home, "Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"] if IS_MAC
                else [os.path.join(home, ".config/autostart"), "/etc/xdg/autostart"])
        for d in dirs:
            if os.path.isdir(d):
                for fn in sorted(os.listdir(d)):
                    txt = _read(os.path.join(d, fn)) or ""
                    m = re.search(r"^Exec=(.*)$", txt, re.M) or re.search(r"<string>([^<]*/[^<]*)</string>", txt)
                    add(d.replace(home, "~"), fn, m.group(1) if m else os.path.join(d, fn))
        rc, out = run_cmd(["crontab", "-l"])
        if rc == 0:
            for line in out.splitlines():
                if line.strip() and not line.strip().startswith("#"):
                    add("crontab (user)", "cron", line.strip())
        for d in ("/etc/cron.d",):
            if os.path.isdir(d):
                for fn in os.listdir(d):
                    for line in (_read(os.path.join(d, fn)) or "").splitlines():
                        if line.strip() and not line.strip().startswith("#") and "=" not in line.split()[0]:
                            add(d, fn, line.strip())
        if IS_LINUX:
            for scope, cmd in (("systemd (system)", ["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend"]),
                               ("systemd (user)", ["systemctl", "--user", "list-unit-files", "--type=service", "--state=enabled", "--no-legend"])):
                rc, out = run_cmd(cmd)
                if rc == 0:
                    for line in out.splitlines():
                        if line.strip():
                            name = line.split()[0]
                            rc2, show = run_cmd(["systemctl"] + (["--user"] if "user" in scope else []) + ["show", name, "-p", "ExecStart", "--value"])
                            m = re.search(r"path=(\S+)", show)
                            add(scope, name, m.group(1) if m else name)
    return sorted(items, key=lambda r: (-r[3], r[0], r[1]))


# ═══ Análisis estático de archivos ═══════════════════════════════════════════
MAGIC = [
    (b"MZ", "Windows PE (exe/dll)", {"exe", "dll", "sys", "scr", "ocx", "cpl", "efi", "drv"}, True),
    (b"\x7fELF", "ELF (Linux)", {"", "so", "elf", "bin", "o", "ko", "out"}, True),
    (b"\xcf\xfa\xed\xfe", "Mach-O (macOS)", {"", "dylib", "bundle"}, True),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class", {"", "class", "dylib"}, True),
    (b"%PDF", "PDF", {"pdf"}, False),
    (b"PK\x03\x04", "ZIP / Office / JAR / APK", {"zip", "docx", "xlsx", "pptx", "jar", "apk", "odt", "ods", "epub", "whl", "xpi", "nupkg", "war", "aar"}, False),
    (b"\x89PNG", "PNG", {"png"}, False), (b"\xff\xd8\xff", "JPEG", {"jpg", "jpeg", "jpe"}, False),
    (b"GIF8", "GIF", {"gif"}, False), (b"Rar!", "RAR", {"rar"}, False), (b"7z\xbc\xaf", "7-Zip", {"7z"}, False),
    (b"\x1f\x8b", "GZIP", {"gz", "tgz", "svgz"}, False),
    (b"\xd0\xcf\x11\xe0", "OLE2 (doc/xls/ppt/msi)", {"doc", "xls", "ppt", "msi", "msg", "xlt", "dot"}, False),
    (b"SQLite format 3", "SQLite", {"db", "sqlite", "sqlite3", "db3"}, False),
    (b"{\\rtf", "RTF", {"rtf"}, False), (b"#!", "Script (shebang)", {"", "sh", "py", "pl", "rb", "bash"}, False),
]
SUSP_APIS = ["VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "SetWindowsHookEx",
             "URLDownloadToFile", "WinExec", "ShellExecute", "IsDebuggerPresent", "GetAsyncKeyState",
             "AdjustTokenPrivileges", "NtUnmapViewOfSection", "CryptEncrypt", "InternetOpen", "LoadLibrary",
             "GetProcAddress", "RegSetValue", "CreateService", "OpenProcess", "ReadProcessMemory"]
_DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|rtf)\.(exe|scr|bat|cmd|com|js|jse|vbs|vbe|ps1|hta|lnk|jar)$", re.I)


def entropy_of(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def parse_pe(data):
    try:
        if data[:2] != b"MZ":
            return None
        e = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e:e + 4] != b"PE\0\0":
            return None
        machine, nsec, ts, _, _, optsize, chars = struct.unpack_from("<HHIIIHH", data, e + 4)
        off, secs = e + 24 + optsize, []
        for i in range(min(nsec, 96)):
            name, vsize, va, rsize, rptr = struct.unpack_from("<8sIIII", data, off + i * 40)
            secs.append((name.rstrip(b"\0").decode("latin1"), vsize, rsize, entropy_of(data[rptr:rptr + min(rsize, 8 << 20)])))
        arch = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0xAA64: "ARM64"}.get(machine, hex(machine))
        return {"arch": arch, "dll": bool(chars & 0x2000), "sections": secs,
                "compiled": datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts else "?"}
    except Exception:
        return None


def analyze_file(path, cancelled=lambda: False):
    size = os.path.getsize(path)
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower().lstrip(".")
    with open(path, "rb") as f:
        data = f.read(32 << 20)
    hs = {n: getattr(hashlib, n)() for n in ("md5", "sha1", "sha256")}
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            if cancelled():
                break
            for h in hs.values():
                h.update(chunk)
    kind, kind_exts, is_exec = L("Desconocido / texto", "Unknown / text"), None, False
    for sig, label, exts, ex in MAGIC:
        if data.startswith(sig):
            kind, kind_exts, is_exec = label, exts, ex
            break
    findings = []  # (nivel, texto)
    if "\u202e" in name:
        findings.append(("bad", L("El nombre contiene el carácter RTL-override (U+202E): disfraza la extensión.", "Filename has RTL-override (U+202E): disguises the extension.")))
    if _DOUBLE_EXT.search(name):
        findings.append(("bad", L("Doble extensión engañosa (documento + ejecutable).", "Deceptive double extension (document + executable).")))
    if kind_exts is not None and ext not in kind_exts and not (ext == "" and kind_exts == {""}):
        if is_exec:
            findings.append(("bad", L(f"Es un ejecutable ({kind}) pero la extensión es .{ext or '—'}.", f"It is an executable ({kind}) but the extension is .{ext or '—'}.")))
        elif ext:
            findings.append(("warn", L(f"El contenido ({kind}) no coincide con la extensión .{ext}.", f"Content ({kind}) does not match extension .{ext}.")))
    ent = entropy_of(data[:8 << 20])
    if ent > 7.5 and not kind.startswith(("ZIP", "GZIP", "RAR", "7-Zip", "PNG", "JPEG")):
        findings.append(("warn", L(f"Entropía muy alta ({ent:.2f}/8): posible empaquetado, cifrado u ofuscación.", f"Very high entropy ({ent:.2f}/8): possible packing, encryption or obfuscation.")))
    pe = parse_pe(data)
    if pe:
        for sname, vs, rs, se in pe["sections"]:
            if se > 7.2:
                findings.append(("warn", L(f"Sección {sname} con entropía {se:.2f} (posible packer).", f"Section {sname} entropy {se:.2f} (possible packer).")))
        if len(pe["sections"]) <= 2:
            findings.append(("info", L("Muy pocas secciones PE (común en empaquetados).", "Very few PE sections (common in packed binaries).")))
    strings = re.findall(rb"[\x20-\x7e]{6,}", data[:16 << 20])
    text = [s.decode("ascii") for s in strings]
    urls = sorted({m for s in text for m in re.findall(r"https?://[^\s\"'<>]+", s)})
    ips = sorted({m for s in text for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s) if all(int(x) <= 255 for x in m.split("."))})
    apis = [a for a in SUSP_APIS if any(a in s for s in text)]
    if len(apis) >= 5:
        findings.append(("warn", L(f"Importa/usa {len(apis)} APIs típicas de inyección o persistencia.", f"References {len(apis)} APIs typical of injection/persistence.")))
    if any(re.search(r"powershell.*(-enc|frombase64)", s, re.I) for s in text):
        findings.append(("bad", L("Contiene comandos PowerShell codificados.", "Contains encoded PowerShell commands.")))
    if not findings:
        findings.append(("ok", L("Sin indicadores sospechosos en el análisis estático local.", "No suspicious indicators in local static analysis.")))
    info = [(L("Nombre", "Name"), name), (L("Tamaño", "Size"), f"{size:,} bytes"), (L("Tipo real", "Real type"), kind),
            (L("Entropía", "Entropy"), f"{ent:.3f} / 8"), ("MD5", hs["md5"].hexdigest()), ("SHA-1", hs["sha1"].hexdigest()),
            ("SHA-256", hs["sha256"].hexdigest())]
    if pe:
        info += [(L("Arquitectura PE", "PE architecture"), pe["arch"]), (L("Compilado", "Compiled"), pe["compiled"]),
                 (L("Tipo PE", "PE kind"), "DLL" if pe["dll"] else "EXE")]
        info += [(f"{L('Sección', 'Section')} {n}", f"{rs:,} B · {L('entropía', 'entropy')} {e:.2f}") for n, _, rs, e in pe["sections"]]
    if apis:
        info.append((L("APIs sensibles", "Sensitive APIs"), ", ".join(apis)))
    info += [(f"URL", u[:140]) for u in urls[:20]] + [("IP", ip) for ip in ips[:20]]
    return {"sha256": hs["sha256"].hexdigest(), "info": info, "findings": findings, "strings": text[:2000]}


def vt_lookup(sha256, api_key):
    r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": api_key}, timeout=20)
    if r.status_code == 404:
        return {"known": False}
    if r.status_code == 401:
        raise RuntimeError(L("API key de VirusTotal inválida.", "Invalid VirusTotal API key."))
    if r.status_code == 429:
        raise RuntimeError(L("Límite de consultas de VirusTotal alcanzado.", "VirusTotal rate limit reached."))
    r.raise_for_status()
    a = r.json()["data"]["attributes"]
    return {"known": True, "stats": a.get("last_analysis_stats", {}), "name": a.get("meaningful_name", ""),
            "label": a.get("popular_threat_classification", {}).get("suggested_threat_label", ""),
            "last": a.get("last_analysis_date")}


# ═══ Buscador de secretos ════════════════════════════════════════════════════
SECRET_PATTERNS = [
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 3),
    ("Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY", 3),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", 3),
    ("Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", 3),
    ("Stripe live key", r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b", 3),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b", 3),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", 2),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", 2),
    ("Credentials in URL", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s/@]{3,}@[^\s/]+", 2),
    ("Secret assignment", r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]", 1),
]
_PLACEHOLDER = re.compile(r"(example|changeme|your[_-]|xxxx|<.*>|\$\{|process\.env|os\.environ|\*{4}|dummy|sample|placeholder|todo)", re.I)
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".idea", ".svn", "site-packages"}


def mask(s):
    return s if len(s) <= 8 else s[:4] + "•" * min(len(s) - 6, 12) + s[-2:]


def scan_secrets(root, progress, cancelled):
    files = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        files += [os.path.join(dp, f) for f in fns]
    compiled = [(n, re.compile(p), lvl) for n, p, lvl in SECRET_PATTERNS]
    out = []
    for i, path in enumerate(files, 1):
        if cancelled():
            break
        try:
            if os.path.getsize(path) > 2 << 20:
                continue
            with open(path, "rb") as f:
                raw = f.read()
            if b"\0" in raw[:2048]:
                continue
            for ln, line in enumerate(raw.decode("utf-8", "ignore").splitlines(), 1):
                if len(line) > 2000:
                    continue
                for n, rx, lvl in compiled:
                    m = rx.search(line)
                    if m:
                        val = m.group(m.lastindex or 0)
                        if _PLACEHOLDER.search(val) or _PLACEHOLDER.search(line) and lvl == 1:
                            continue
                        out.append((os.path.relpath(path, root), ln, n, lvl, mask(val)))
        except OSError:
            pass
        if i % 25 == 0 or i == len(files):
            progress(i, len(files))
    return sorted(out, key=lambda r: (-r[3], r[0], r[1])), len(files)


# ═══ Codificación (estilo CyberChef) e identificación de hashes ═════════════
def _b64d(s):
    s = re.sub(r"\s+", "", s)
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=False).decode("utf-8")


def _b64urld(s):
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")


CODECS = {
    "Base64": (lambda s: base64.b64encode(s.encode()).decode(), _b64d),
    "Base64 URL-safe": (lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="), _b64urld),
    "Base32": (lambda s: base64.b32encode(s.encode()).decode(), lambda s: base64.b32decode(s.strip().upper() + "=" * (-len(s.strip()) % 8)).decode()),
    "Hex": (lambda s: s.encode().hex(), lambda s: bytes.fromhex(re.sub(r"[\s:]|0x", "", s)).decode()),
    "URL": (lambda s: quote(s, safe=""), unquote),
    "HTML": (html.escape, html.unescape),
    "ROT13": (lambda s: codecs.encode(s, "rot13"), lambda s: codecs.decode(s, "rot13")),
    "Binary": (lambda s: " ".join(f"{b:08b}" for b in s.encode()), lambda s: bytes(int(x, 2) for x in s.split()).decode()),
    "Unicode \\u": (lambda s: s.encode("unicode_escape").decode(), lambda s: s.encode().decode("unicode_escape")),
    "Reverse": (lambda s: s[::-1], lambda s: s[::-1]),
}


def _printable(s):
    return bool(s) and sum(c.isprintable() or c in "\r\n\t" for c in s) / len(s) > 0.92


def auto_decode(text, max_layers=6):
    """Prueba decodificadores en cadena; devuelve [(operación, resultado)]."""
    chain, cur = [], text
    order = ("Base64", "Hex", "Base32", "URL", "Binary", "Unicode \\u", "HTML")
    for _ in range(max_layers):
        for name in order:
            try:
                res = CODECS[name][1](cur)
            except Exception:
                continue
            if res != cur and _printable(res) and len(res) >= 2:
                chain.append((name, res))
                cur = res
                break
        else:
            break
    return chain


HASH_PATTERNS = [
    (r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt"), (r"^\$argon2(id|i|d)\$", "Argon2"),
    (r"^\$6\$", "SHA-512 crypt (Linux)"), (r"^\$5\$", "SHA-256 crypt (Linux)"), (r"^\$1\$", "MD5 crypt"),
    (r"^\$(P|H)\$", "phpass (WordPress/phpBB)"), (r"^\*[A-F0-9]{40}$", "MySQL 4.1+ (SHA-1 doble)"),
    (r"^pbkdf2[_-]sha\d+\$", "PBKDF2 (Django)"), (r"^[A-Za-z0-9+/]{27}=$", "SHA-1 en Base64 (LDAP {SHA})"),
]
HEX_LENGTHS = {8: "CRC32 / Adler32", 16: "MySQL323 / half-LM", 32: "MD5 / NTLM / MD4", 40: "SHA-1 / RIPEMD-160",
               56: "SHA-224 / SHA3-224", 64: "SHA-256 / SHA3-256 / BLAKE2s", 96: "SHA-384 / SHA3-384",
               128: "SHA-512 / SHA3-512 / BLAKE2b / Whirlpool"}


def identify_hash(h):
    h = h.strip()
    found = [name for pat, name in HASH_PATTERNS if re.match(pat, h)]
    if re.fullmatch(r"[0-9a-fA-F]+", h) and len(h) in HEX_LENGTHS:
        found.append(HEX_LENGTHS[len(h)])
    return found


# ═══ Extractor de IOC ════════════════════════════════════════════════════════
def refang(t):
    t = re.sub(r"\bhxxp(s?)", r"http\1", t, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":"), ("[@]", "@"), ("[at]", "@")):
        t = t.replace(a, b)
    return t


def defang(v):
    return v.replace("http", "hxxp").replace(".", "[.]")


_NOT_TLD = {"exe", "dll", "png", "jpg", "jpeg", "gif", "txt", "py", "js", "html", "css", "json", "xml", "log", "pdf", "doc",
            "docx", "zip", "sys", "ini", "bat", "cfg", "md", "so", "ps1", "yml", "yaml", "csv", "tmp", "conf"}
IOC_PATTERNS = [
    ("URL", r"\bhttps?://[^\s<>\"'\)\]]+"),
    ("IPv4", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    ("Email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ("SHA-256", r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])"),
    ("SHA-1", r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])"),
    ("MD5", r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])"),
    ("CVE", r"\bCVE-\d{4}-\d{4,7}\b"),
]
_DOMAIN = r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b"


def extract_iocs(text):
    text = refang(text)
    found = Counter()
    for kind, pat in IOC_PATTERNS:
        for m in re.findall(pat, text, re.I if kind == "CVE" else 0):
            found[(kind, m.upper() if kind == "CVE" else m)] += 1
    for u in [v for (k, v) in list(found) if k in ("URL", "Email")]:
        host = re.sub(r"^https?://", "", u).split("/")[0].split(":")[0].split("@")[-1].lower()
        found[("Domain", host)] += 0
    for d in re.findall(_DOMAIN, text, re.I):
        d = d.lower()
        if d.rsplit(".", 1)[-1] not in _NOT_TLD and not re.fullmatch(r"[\d.]+", d):
            found[("Domain", d)] += 1
    rows = []
    for (kind, val), n in found.items():
        if kind == "Domain" and n == 0:
            n = 1
        note = ""
        if kind == "IPv4":
            ip = ipaddress.ip_address(val)
            note = L("privada/local", "private/local") if (ip.is_private or ip.is_loopback) else L("pública", "public")
        rows.append((kind, val, n, note))
    order = {k: i for i, (k, _) in enumerate(IOC_PATTERNS)}
    order["Domain"] = 2
    return sorted(rows, key=lambda r: (order.get(r[0], 9), -r[2], r[1]))


# ═══ Cabeceras de correo ═════════════════════════════════════════════════════
def analyze_mail_headers(raw):
    msg = HeaderParser(policy=policy.default).parsestr(raw.strip() + "\n\n")
    findings, hops = [], []
    for rec in reversed(msg.get_all("Received", [])):
        rec = " ".join(str(rec).split())
        frm = re.search(r"from\s+(\S+)", rec, re.I)
        by = re.search(r"by\s+(\S+)", rec, re.I)
        ip = re.search(r"[\[(]((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{6,})[\])]", rec)
        when = rec.rsplit(";", 1)[-1].strip() if ";" in rec else ""
        hops.append((len(hops) + 1, frm.group(1) if frm else "?", by.group(1).rstrip(";") if by else "?", ip.group(1) if ip else "", when[:40]))
    auth = " ".join(str(v) for v in msg.get_all("Authentication-Results", [])) + " " + str(msg.get("Received-SPF", ""))
    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{proto}=(\w+)", auth, re.I) or (re.match(r"\s*(\w+)", str(msg.get("Received-SPF", ""))) if proto == "spf" else None)
        if not m:
            findings.append(("warn", L(f"Sin resultado {proto.upper()} en las cabeceras.", f"No {proto.upper()} result in headers.")))
            continue
        res = m.group(1).lower()
        lvl = "ok" if res == "pass" else ("warn" if res in ("none", "neutral", "softfail", "temperror") else "bad")
        findings.append((lvl, f"{proto.upper()}: {res}"))
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    dom = lambda a: a.rsplit("@", 1)[-1].lower().strip(">") if "@" in a else ""  # noqa: E731
    fd = dom(from_addr)
    rp = dom(parseaddr(str(msg.get("Return-Path", "")))[1])
    if rp and fd and rp != fd and not (rp.endswith("." + fd) or fd.endswith("." + rp)):
        findings.append(("warn", L(f"Return-Path ({rp}) difiere del remitente ({fd}).", f"Return-Path ({rp}) differs from sender ({fd}).")))
    reply = [dom(a) for _, a in getaddresses([str(msg.get("Reply-To", ""))]) if a]
    if reply and fd and any(r != fd for r in reply):
        findings.append(("warn", L(f"Reply-To apunta a otro dominio ({', '.join(reply)}).", f"Reply-To points to another domain ({', '.join(reply)}).")))
    if "@" in from_name or re.search(r"[a-z0-9-]+\.(com|net|org|co|io)\b", from_name, re.I):
        findings.append(("warn", L("El nombre visible incluye un correo/dominio: posible suplantación.", "Display name contains an email/domain: possible spoofing.")))
    mid = dom(str(msg.get("Message-ID", "")))
    if mid and fd and mid != fd and not mid.endswith("." + fd) and not fd.endswith("." + mid):
        findings.append(("info", L(f"El dominio del Message-ID ({mid}) no coincide con el remitente.", f"Message-ID domain ({mid}) does not match sender.")))
    if msg.get("X-Originating-IP"):
        findings.append(("info", f"X-Originating-IP: {msg['X-Originating-IP']}"))
    pub = []
    for h in hops:
        try:
            if h[3] and ipaddress.ip_address(h[3]).is_global:
                pub.append(h[3])
        except ValueError:
            pass
    if pub:
        findings.append(("info", L("IP pública de origen probable: ", "Likely public origin IP: ") + pub[0]))
    summary = [(k, str(msg.get(k, ""))[:140]) for k in ("From", "To", "Subject", "Date", "Return-Path", "Reply-To", "Message-ID") if msg.get(k)]
    return {"summary": summary, "hops": hops, "findings": findings}


# ═══ CVE (NVD) y CISA KEV ════════════════════════════════════════════════════
_KEV = {"ids": None}
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def kev_ids():
    if _KEV["ids"] is None:
        try:
            r = requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=20)
            _KEV["ids"] = {v["cveID"] for v in r.json()["vulnerabilities"]}
        except Exception:
            return set()
    return _KEV["ids"]


def cve_search(query):
    q = query.strip()
    params = {"cveId": q.upper()} if re.fullmatch(r"(?i)CVE-\d{4}-\d{4,7}", q) else {"keywordSearch": q, "resultsPerPage": 40}
    r = requests.get(NVD, params=params, timeout=30, headers={"User-Agent": "CybersecurityTool/3.0"})
    if r.status_code == 403:
        raise RuntimeError(L("NVD limitó las consultas (espera ~30 s).", "NVD rate-limited the request (wait ~30 s)."))
    r.raise_for_status()
    kev = kev_ids()
    out = []
    for v in r.json().get("vulnerabilities", []):
        c = v["cve"]
        score, sev, vec = None, "", ""
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if c.get("metrics", {}).get(key):
                m = c["metrics"][key][0]
                d = m["cvssData"]
                score, sev, vec = d.get("baseScore"), d.get("baseSeverity") or m.get("baseSeverity", ""), d.get("vectorString", "")
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
        out.append({"id": c["id"], "score": score, "severity": sev, "vector": vec, "published": c.get("published", "")[:10],
                    "kev": c["id"] in kev, "desc": desc, "refs": [x["url"] for x in c.get("references", [])][:12]})
    return sorted(out, key=lambda x: x["published"], reverse=True)


# ═══ WHOIS y subdominios (pasivo) ════════════════════════════════════════════
def _whois_query(server, text):
    with socket.create_connection((server, 43), timeout=10) as s:
        s.sendall((text + "\r\n").encode())
        buf = b""
        while chunk := s.recv(4096):
            buf += chunk
    return buf.decode("utf-8", "replace")


def whois(query):
    query = query.strip()
    out = _whois_query("whois.iana.org", query)
    m = re.search(r"^(?:refer|whois):\s*(\S+)", out, re.M | re.I)
    if not m:
        return out
    server = m.group(1)
    out = _whois_query(server, query)
    m2 = re.search(r"Registrar WHOIS Server:\s*(\S+)", out)
    if m2 and m2.group(1).lower() != server.lower():
        try:
            out += "\n\n──── " + m2.group(1) + " ────\n" + _whois_query(m2.group(1), query)
        except OSError:
            pass
    return out


def subdomains(domain, progress, cancelled):
    domain = domain.strip().lower().lstrip("*.")
    r = requests.get("https://crt.sh/", params={"q": "%." + domain, "output": "json"}, timeout=45,
                     headers={"User-Agent": "CybersecurityTool/3.0"})
    r.raise_for_status()
    names = set()
    for row in r.json():
        for n in row.get("name_value", "").splitlines():
            n = n.strip().lower().lstrip("*.")
            if n == domain or n.endswith("." + domain):
                names.add(n)
    names = sorted(names)[:300]

    def res(n):
        try:
            return n, ", ".join(sorted({i[4][0] for i in socket.getaddrinfo(n, None, socket.AF_INET)}))
        except OSError:
            return n, ""
    rows, done = [], 0
    with ThreadPoolExecutor(max_workers=32) as ex:
        for n, ip in ex.map(res, names):
            if cancelled():
                break
            done += 1
            rows.append((n, ip or "—"))
            if done % 5 == 0:
                progress(done, len(names))
    return rows


# ═══ Borrado seguro ══════════════════════════════════════════════════════════
def shred_file(path, passes, progress, cancelled):
    size = os.path.getsize(path)
    os.chmod(path, 0o600)
    total = max(size * passes, 1)
    done = 0
    with open(path, "r+b", buffering=0) as f:
        for p in range(passes):
            f.seek(0)
            left = size
            while left > 0:
                if cancelled():
                    raise RuntimeError(L("Cancelado: el archivo quedó parcialmente sobrescrito.", "Cancelled: file left partially overwritten."))
                n = min(1 << 20, left)
                f.write(os.urandom(n) if p < passes - 1 else b"\0" * n)
                left -= n
                done += n
                progress(done, total)
            os.fsync(f.fileno())
        f.truncate(0)
    new = os.path.join(os.path.dirname(path), binascii.hexlify(os.urandom(8)).decode())
    os.rename(path, new)
    os.remove(new)
    return size
