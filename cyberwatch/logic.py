"""Lógica pura (sin Qt) de todos los módulos. Los textos usan L() según el idioma activo."""
import base64
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import string
import struct
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import unquote, urlparse

from .common import L

try:
    from cryptography import x509
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False


# ═══ Puertos ═════════════════════════════════════════════════════════════════
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    135: "RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch",
    27017: "MongoDB",
}
PORT_RISK = {23: 3, 21: 2, 135: 2, 139: 2, 445: 2, 3389: 2, 1433: 2, 6379: 2, 27017: 2,
             9200: 2, 5900: 1, 3306: 1, 5432: 1}
RISK_COLORS = {3: "#ff4444", 2: "#ff8800", 1: "#ffcc00", 0: "#00ff88"}


def risk_label(level):
    return {3: L("CRÍTICO", "CRITICAL"), 2: L("ALTO", "HIGH"), 1: L("MEDIO", "MEDIUM"), 0: L("BAJO", "LOW")}[level]


def scan_port(ip, port, timeout):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) != 0:
                return port, False, ""
            banner = ""
            try:
                s.settimeout(0.3)
                banner = s.recv(80).decode("utf-8", "ignore").strip().splitlines()[0][:60]
            except Exception:
                pass
            return port, True, banner
    except Exception:
        return port, False, ""


def scan_ports(ip, ports, timeout, progress, cancelled, workers=100):
    found, done = [], 0
    pool = ThreadPoolExecutor(max_workers=workers)
    futures = [pool.submit(scan_port, ip, p, timeout) for p in ports]
    try:
        for fut in as_completed(futures):
            if cancelled():
                break
            port, is_open, banner = fut.result()
            done += 1
            if is_open:
                found.append((port, banner))
            if done % 20 == 0 or done == len(futures):
                progress(done, len(futures))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return sorted(found), done


# ═══ Cifrado ═════════════════════════════════════════════════════════════════
MAGIC = b"CW1"


def derive_key(passphrase, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode()))


def encrypt_bytes(data, mode, secret):
    if mode == "pass":
        salt = os.urandom(16)
        return MAGIC + b"$" + base64.urlsafe_b64encode(salt) + b"$" + Fernet(derive_key(secret, salt)).encrypt(data)
    return Fernet(secret.encode()).encrypt(data)


def decrypt_bytes(blob, mode, secret):
    blob = blob.strip()
    if mode == "pass":
        magic, salt, token = blob.split(b"$", 2)
        if magic != MAGIC:
            raise ValueError("format")
        return Fernet(derive_key(secret, base64.urlsafe_b64decode(salt))).decrypt(token)
    return Fernet(secret.encode()).decrypt(blob)


# ═══ Contraseñas ═════════════════════════════════════════════════════════════
AMBIG = "0O1lI"
SYMBOLS = "!@#$%^&*()_+-=[]{}|;:,.<>?"
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111",
    "1234567", "dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein",
    "shadow", "master", "qwertyuiop", "123321", "mustang", "1234567890", "654321",
    "superman", "1qaz2wsx", "iloveyou", "admin", "welcome", "login", "passw0rd",
    "password1", "qwerty123", "contrasena", "contraseña", "hola123", "123qwe", "000000",
}


def gen_password(length, upper, lower, digits, symbols, no_ambig):
    pools = [p for flag, p in ((upper, string.ascii_uppercase), (lower, string.ascii_lowercase),
                               (digits, string.digits), (symbols, SYMBOLS)) if flag]
    if no_ambig:
        pools = ["".join(c for c in p if c not in AMBIG) for p in pools]
    alphabet = "".join(pools)
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in pwd for c in p) for p in pools):
            return pwd, length * math.log2(len(alphabet))


def analyze_password(pwd):
    pool = (26 if re.search(r"[a-z]", pwd) else 0) + (26 if re.search(r"[A-Z]", pwd) else 0) + \
           (10 if re.search(r"\d", pwd) else 0) + (33 if re.search(r"[^A-Za-z0-9]", pwd) else 0)
    entropy = len(pwd) * math.log2(pool) if pool else 0
    issues = []
    seq = any(ord(pwd[i + 1]) - ord(pwd[i]) == ord(pwd[i + 2]) - ord(pwd[i + 1]) in (1, -1)
              for i in range(len(pwd) - 2))
    if pwd.lower() in COMMON_PASSWORDS:
        entropy = min(entropy, 10)
        issues.append(L("Está en la lista de contraseñas más comunes.", "It is on the common-passwords list."))
    if re.search(r"(.)\1{2,}", pwd):
        entropy *= 0.75
        issues.append(L("Contiene caracteres repetidos (aaa).", "Contains repeated characters (aaa)."))
    if seq:
        entropy *= 0.75
        issues.append(L("Contiene secuencias (abc, 123).", "Contains sequences (abc, 123)."))
    if len(pwd) < 12:
        issues.append(L("Menos de 12 caracteres.", "Shorter than 12 characters."))
    if not re.search(r"[^A-Za-z0-9]", pwd):
        issues.append(L("Sin símbolos.", "No symbols."))
    return entropy, issues


def strength(entropy):
    if entropy >= 100:
        return "#00ff88", L("Excelente", "Excellent")
    if entropy >= 70:
        return "#ffcc00", L("Buena", "Good")
    if entropy >= 45:
        return "#ff8800", L("Media", "Medium")
    return "#ff4444", L("Baja", "Low")


def hibp_count(pwd):
    """k-anonymity: solo se envían los 5 primeros caracteres del SHA-1."""
    sha = hashlib.sha1(pwd.encode()).hexdigest().upper()
    r = requests.get("https://api.pwnedpasswords.com/range/" + sha[:5],
                     headers={"Add-Padding": "true", "User-Agent": "CyberWatch-Pro"}, timeout=8)
    r.raise_for_status()
    for line in r.text.splitlines():
        suffix, _, count = line.partition(":")
        if suffix == sha[5:]:
            return int(count)
    return 0


# ═══ Hashes / integridad ═════════════════════════════════════════════════════
HASH_ALGOS = {
    "MD5": hashlib.md5, "SHA-1": hashlib.sha1, "SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384,
    "SHA-512": hashlib.sha512, "SHA3-256": hashlib.sha3_256, "SHA3-512": hashlib.sha3_512,
    "BLAKE2b": hashlib.blake2b, "BLAKE2s": hashlib.blake2s,
}


def hash_all(data):
    return {n: fn(data).hexdigest() for n, fn in HASH_ALGOS.items()}


def hash_file_all(path, cancelled=lambda: False):
    hs = {n: fn() for n, fn in HASH_ALGOS.items()}
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            if cancelled():
                break
            for h in hs.values():
                h.update(chunk)
    return {n: h.hexdigest() for n, h in hs.items()}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def scan_folder(root, progress, cancelled):
    files = []
    for dp, _, fns in os.walk(root):
        for fn in fns:
            files.append(os.path.join(dp, fn))
    out = {}
    for i, p in enumerate(files, 1):
        if cancelled():
            break
        try:
            out[os.path.relpath(p, root).replace("\\", "/")] = sha256_file(p)
        except OSError:
            pass
        if i % 10 == 0 or i == len(files):
            progress(i, len(files))
    return out


# ═══ HTTP ════════════════════════════════════════════════════════════════════
HEADER_WEIGHTS = {
    "Strict-Transport-Security": 20, "Content-Security-Policy": 25, "X-Frame-Options": 15,
    "X-Content-Type-Options": 15, "Referrer-Policy": 10, "Permissions-Policy": 10,
    "Cross-Origin-Opener-Policy": 5,
}
EXPOSED_PROBES = {
    "/.git/HEAD": lambda b: b.startswith("ref:"),
    "/.env": lambda b: re.search(r"^[A-Z][A-Z0-9_]+=", b, re.M) is not None,
    "/phpinfo.php": lambda b: "PHP Version" in b,
    "/server-status": lambda b: "Apache Server Status" in b,
    "/wp-config.php.bak": lambda b: "DB_PASSWORD" in b,
    "/backup.sql": lambda b: "CREATE TABLE" in b,
}
UA = {"User-Agent": "CyberWatch-Scanner/2.0"}


def analyze_headers(h):
    """Devuelve (filas, puntuación). Fila: (header, estado, puntos, detalle)."""
    hl = {k.lower(): v for k, v in h.items()}
    rows, score = [], 0
    for name, weight in HEADER_WEIGHTS.items():
        val = hl.get(name.lower())
        pts, status, note = weight, "OK", (val or "")[:90]
        if name == "X-Frame-Options" and not val and "frame-ancestors" in hl.get("content-security-policy", ""):
            val, note = "CSP", "frame-ancestors (CSP)"
        if not val:
            pts, status, note = 0, "MISSING", L("Ausente", "Missing")
        elif name == "Strict-Transport-Security":
            m = re.search(r"max-age=(\d+)", val)
            if not m or int(m.group(1)) < 15552000:
                pts, status, note = weight // 2, "WEAK", L("max-age menor a 180 días", "max-age under 180 days")
        elif name == "Content-Security-Policy" and re.search(r"unsafe-inline|unsafe-eval|\*", val):
            pts, status, note = weight // 2, "WEAK", L("Política permisiva (unsafe-*/wildcard)", "Permissive policy (unsafe-*/wildcard)")
        score += pts
        rows.append((name, status, f"{pts}/{weight}", note))
    return rows, score


def http_scan(url, probe):
    if not HAS_REQUESTS:
        raise RuntimeError("requests no instalado / not installed")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        r = requests.get(url, timeout=10, allow_redirects=True, headers=UA)
    except requests.exceptions.SSLError:
        raise RuntimeError(L("Error SSL: certificado inválido o expirado.", "SSL error: invalid or expired certificate."))
    rows, score = analyze_headers(r.headers)
    leaks = []
    for hname in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        v = r.headers.get(hname)
        if v:
            risky = bool(re.search(r"\d", v)) or hname != "Server"
            leaks.append((hname, v, "WARN" if risky else "INFO"))
    if r.headers.get("Access-Control-Allow-Origin") == "*":
        leaks.append(("Access-Control-Allow-Origin", "*", "WARN"))
    cookies = []
    for resp in list(r.history) + [r]:
        try:
            raw = resp.raw.headers.getlist("Set-Cookie")
        except AttributeError:
            raw = []
        for c in raw:
            low = c.lower()
            ss = re.search(r"samesite=(\w+)", low)
            cookies.append((c.split("=", 1)[0], "secure" in low, "httponly" in low, ss.group(1) if ss else None))
    exposed = []
    if probe:
        base = f"{urlparse(r.url).scheme}://{urlparse(r.url).netloc}"
        for path, check in EXPOSED_PROBES.items():
            try:
                pr = requests.get(base + path, timeout=6, allow_redirects=False, headers=UA)
                if pr.status_code == 200 and check(pr.text[:5000]):
                    exposed.append(path)
            except requests.exceptions.RequestException:
                pass
    return {"status": f"{r.status_code} {r.reason}", "time": r.elapsed.total_seconds(), "final": r.url,
            "https": r.url.startswith("https"), "headers": rows, "score": score, "leaks": leaks,
            "cookies": cookies, "exposed": exposed, "probed": probe}


# ═══ SSL/TLS ═════════════════════════════════════════════════════════════════
def tls_supports(host, port, version):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        ctx.minimum_version = ctx.maximum_version = version
        with socket.create_connection((host, port), timeout=6) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                return True
    except Exception:
        return False


def tls_info(host, port):
    host = re.sub(r"^https?://", "", host).split("/")[0]
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=8) as s:
        with ctx.wrap_socket(s, server_hostname=host) as t:
            der, version, cipher = t.getpeercert(binary_form=True), t.version(), t.cipher()
    problem = None
    try:
        with socket.create_connection((host, port), timeout=8) as s:
            with ssl.create_default_context().wrap_socket(s, server_hostname=host):
                pass
    except ssl.SSLCertVerificationError as e:
        problem = e.verify_message
    except ssl.SSLError as e:
        problem = str(e)
    cert = x509.load_der_x509_certificate(der)
    expires = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    starts = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    key = cert.public_key()
    key_desc = (f"RSA {key.key_size}" if isinstance(key, rsa.RSAPublicKey)
                else f"EC {key.curve.name}" if isinstance(key, ec.EllipticCurvePublicKey) else type(key).__name__)
    sig = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "?"
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    findings = []  # (nivel, texto) nivel: bad/warn
    if days < 0:
        findings.append(("bad", L("El certificado está caducado.", "Certificate has expired.")))
    elif days < 30:
        findings.append(("warn", L(f"Caduca en {days} días: renueva pronto.", f"Expires in {days} days: renew soon.")))
    if sig in ("md5", "sha1"):
        findings.append(("bad", L(f"Firma débil ({sig}).", f"Weak signature ({sig}).")))
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        findings.append(("bad", L("Clave RSA menor a 2048 bits.", "RSA key under 2048 bits.")))
    if not any(host == s or (s.startswith("*.") and host.endswith(s[1:])) for s in sans):
        findings.append(("warn", L("El host no figura en los SAN del certificado.", "Host is not listed in the certificate SANs.")))
    if problem:
        findings.insert(0, ("bad", L(f"Validación fallida: {problem}", f"Validation failed: {problem}")))
    fields = [
        (L("Sujeto", "Subject"), cert.subject.rfc4514_string()),
        (L("Emisor", "Issuer"), cert.issuer.rfc4514_string()),
        (L("Válido desde", "Valid from"), starts.strftime("%Y-%m-%d")),
        (L("Válido hasta", "Valid until"), expires.strftime("%Y-%m-%d")),
        (L("Días restantes", "Days left"), str(days)),
        (L("Clave pública", "Public key"), key_desc),
        (L("Algoritmo de firma", "Signature algorithm"), sig),
        (L("Protocolo negociado", "Negotiated protocol"), version),
        ("Cipher", cipher[0]),
        ("SAN", ", ".join(sans[:15]) + (" …" if len(sans) > 15 else "")),
        ("TLS 1.2", "OK" if tls_supports(host, port, ssl.TLSVersion.TLSv1_2) else "NO"),
        ("TLS 1.3", "OK" if tls_supports(host, port, ssl.TLSVersion.TLSv1_3) else "NO"),
    ]
    return {"valid": problem is None, "days": days, "fields": fields, "findings": findings}


# ═══ DNS ═════════════════════════════════════════════════════════════════════
def dq(name, rtype):
    try:
        return [r.to_text().replace('" "', "").strip('"') for r in dns.resolver.resolve(name, rtype, lifetime=5)]
    except Exception:
        return []


def dns_lookup(domain, selectors):
    """Devuelve filas (sección, valor, nivel) con nivel ok/warn/bad/info."""
    rows = []
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(domain, None)})
    except socket.gaierror:
        raise RuntimeError(L("El dominio no resuelve.", "Domain does not resolve."))
    rows.append(("IP", ", ".join(ips), "info"))
    try:
        rows.append(("PTR", socket.gethostbyaddr(ips[0])[0], "info"))
    except Exception:
        pass
    if not HAS_DNS:
        rows.append(("dnspython", L("Instala dnspython para MX, NS, TXT, SPF, DMARC, DKIM y CAA: pip install dnspython",
                                    "Install dnspython for MX, NS, TXT, SPF, DMARC, DKIM and CAA: pip install dnspython"), "warn"))
        return rows
    for rt in ("NS", "MX", "TXT", "CAA"):
        for rec in dq(domain, rt) or ["—"]:
            rows.append((rt, rec, "info"))
    txt = dq(domain, "TXT")
    spf = next((t for t in txt if t.startswith("v=spf1")), None)
    if not spf:
        rows.append(("SPF", L("Ausente", "Missing"), "bad"))
    elif spf.endswith("-all"):
        rows.append(("SPF", spf, "ok"))
    elif spf.endswith("~all"):
        rows.append(("SPF", L("Softfail (~all): ", "Softfail (~all): ") + spf, "warn"))
    else:
        rows.append(("SPF", L("Permisivo: ", "Permissive: ") + spf, "bad"))
    dmarc = next((t for t in dq("_dmarc." + domain, "TXT") if t.startswith("v=DMARC1")), None)
    if not dmarc:
        rows.append(("DMARC", L("Ausente", "Missing"), "bad"))
    else:
        policy = (re.search(r"\bp=(\w+)", dmarc) or [None, "?"])[1]
        rows.append(("DMARC", f"p={policy}: {dmarc}", "ok" if policy in ("quarantine", "reject") else "warn"))
    found = [s for s in selectors if dq(f"{s}._domainkey.{domain}", "TXT")]
    if found:
        rows.append(("DKIM", L("Encontrado: ", "Found: ") + ", ".join(found), "ok"))
    else:
        rows.append(("DKIM", L("No encontrado con los selectores probados", "Not found with the tested selectors"), "warn"))
    return rows


# ═══ JWT ═════════════════════════════════════════════════════════════════════
def b64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


JWT_HMAC = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def jwt_decode(token):
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError(L("Un JWT tiene 3 partes separadas por puntos.", "A JWT has 3 dot-separated parts."))
    header, payload = json.loads(b64url(parts[0])), json.loads(b64url(parts[1]))
    alg, now, findings = str(header.get("alg", "")).upper(), time.time(), []
    if alg in ("NONE", ""):
        findings.append(("bad", L("alg=none: el token no tiene firma y puede ser falsificado.", "alg=none: unsigned token, can be forged.")))
    if alg.startswith("HS"):
        findings.append(("info", L("Algoritmo simétrico (HMAC): depende de un secreto largo y aleatorio.", "Symmetric algorithm (HMAC): relies on a long random secret.")))
    if "exp" not in payload:
        findings.append(("warn", L("Sin `exp`: el token nunca caduca.", "No `exp`: the token never expires.")))
    else:
        exp = float(payload["exp"])
        when = datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        findings.append(("bad", L("Caducado el ", "Expired on ") + when) if exp < now else ("ok", L("Caduca el ", "Expires on ") + when))
    if "nbf" in payload and float(payload["nbf"]) > now:
        findings.append(("warn", L("Aún no es válido (nbf en el futuro).", "Not valid yet (nbf in the future).")))
    for claim in ("iss", "aud", "sub"):
        if claim not in payload:
            findings.append(("info", L(f"Sin claim `{claim}`.", f"No `{claim}` claim.")))
    return header, payload, parts, alg, findings


def jwt_verify(parts, alg, secret):
    expected = hmac.new(secret.encode(), f"{parts[0]}.{parts[1]}".encode(), JWT_HMAC[alg]).digest()
    return hmac.compare_digest(expected, b64url(parts[2]))


# ═══ Logs ════════════════════════════════════════════════════════════════════
IP_RE = r"(\d{1,3}(?:\.\d{1,3}){3})"
SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from " + IP_RE)
SSH_INVALID = re.compile(r"Invalid user (\S+) from " + IP_RE)
SSH_OK = re.compile(r"Accepted (?:password|publickey) for (\S+) from " + IP_RE)
WEB_RE = re.compile(r'^' + IP_RE + r' \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3})')
ATTACKS = {
    "SQL injection": r"(union(\s|%20|\+)+select|or(\s|%20|\+)+1=1|sleep\(\d+\)|information_schema)",
    "XSS": r"(<script|%3cscript|onerror=|javascript:)",
    "Path traversal": r"(\.\./|%2e%2e%2f|/etc/passwd|win\.ini)",
    "Recon / admin": r"(wp-login|xmlrpc\.php|/\.env|/\.git/|phpmyadmin)",
}
SAMPLE_LOG = "\n".join(
    [f"Oct  2 10:0{i}:11 srv sshd[812]: Failed password for root from 203.0.113.50 port 4{i}22 ssh2" for i in range(8)]
    + ["Oct  2 10:09:02 srv sshd[815]: Invalid user admin from 203.0.113.50 port 5511",
       "Oct  2 10:10:44 srv sshd[820]: Accepted password for root from 203.0.113.50 port 5530 ssh2",
       "Oct  2 10:12:01 srv sshd[830]: Accepted publickey for deploy from 198.51.100.7 port 6000 ssh2",
       '192.0.2.9 - - [02/Oct/2026:10:15:01 +0000] "GET /index.php?id=1%20union%20select%20password%20from%20users HTTP/1.1" 200 512',
       '192.0.2.9 - - [02/Oct/2026:10:15:03 +0000] "GET /../../etc/passwd HTTP/1.1" 404 120',
       '192.0.2.9 - - [02/Oct/2026:10:15:05 +0000] "GET /wp-login.php HTTP/1.1" 404 120']
    + [f'192.0.2.77 - - [02/Oct/2026:10:20:0{i} +0000] "POST /login HTTP/1.1" 401 90' for i in range(6)])


def analyze_logs(text, threshold):
    ssh_fail, ssh_ok, users = Counter(), Counter(), Counter()
    web_denied, web_404, attacks = Counter(), Counter(), []
    for line in text.splitlines():
        if m := SSH_FAIL.search(line) or SSH_INVALID.search(line):
            ssh_fail[m.group(2)] += 1
            users[m.group(1)] += 1
        elif m := SSH_OK.search(line):
            ssh_ok[m.group(2)] += 1
        if m := WEB_RE.match(line):
            ip, method, path, status = m.groups()
            if status in ("401", "403"):
                web_denied[ip] += 1
            elif status == "404":
                web_404[ip] += 1
            decoded = unquote(path).lower()
            for kind, pat in ATTACKS.items():
                if re.search(pat, decoded, re.I):
                    attacks.append((ip, kind, f"{method} {path}"[:100], status))
    brute = {ip: n for ip, n in ssh_fail.items() if n >= threshold}
    for ip, n in web_denied.items():
        if n >= threshold:
            brute[ip] = brute.get(ip, 0) + n
    return {
        "ssh_fail_total": sum(ssh_fail.values()), "brute": sorted(brute.items(), key=lambda x: -x[1]),
        "compromised": [ip for ip in brute if ip in ssh_ok], "users": users.most_common(10),
        "attacks": attacks[:300], "scanners": [ip for ip, n in web_404.items() if n >= threshold],
    }


# ═══ URL phishing ════════════════════════════════════════════════════════════
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "work", "support", "loan", "icu", "rest"}
PHISH_WORDS = ["login", "verify", "secure", "account", "update", "bank", "wallet", "signin", "confirm", "password", "paypal", "apple", "microsoft"]


def analyze_url(raw):
    u = urlparse(raw if "//" in raw else "http://" + raw)
    host = (u.hostname or "").lower()
    labels = host.split(".")
    tld = labels[-1] if labels else ""
    checks = []

    def add(cond, pts, es, en):
        if cond:
            checks.append((pts, L(es, en)))
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    add(is_ip, 30, "Usa una dirección IP en lugar de un dominio.", "Uses an IP address instead of a domain.")
    add(u.scheme != "https", 15, "No usa HTTPS.", "Does not use HTTPS.")
    add("@" in u.netloc, 30, "Contiene '@' (puede ocultar el destino real).", "Contains '@' (can hide the real destination).")
    add(host.startswith("xn--") or ".xn--" in host or any(ord(c) > 127 for c in host), 25,
        "Dominio con punycode/caracteres no ASCII (homógrafo).", "Punycode/non-ASCII domain (homograph).")
    add(len(labels) > 4, 15, f"Demasiados subdominios ({len(labels)} niveles).", f"Too many subdomains ({len(labels)} levels).")
    add(tld in RISKY_TLDS, 15, f"TLD de alto abuso (.{tld}).", f"High-abuse TLD (.{tld}).")
    add(host in SHORTENERS, 20, "Acortador de URL: oculta el destino.", "URL shortener: hides the destination.")
    add(len(raw) > 100, 10, "URL muy larga.", "Very long URL.")
    add(host.count("-") >= 3, 10, "Muchos guiones en el dominio.", "Many hyphens in the domain.")
    words = [w for w in PHISH_WORDS if w in host]
    add(bool(words), 20, "Palabras sensibles en el dominio: " + ", ".join(words), "Sensitive words in the domain: " + ", ".join(words))
    brand = [w for w in ("paypal", "apple", "microsoft", "google", "amazon", "bank") if w in ".".join(labels[:-2])]
    add(bool(brand), 25, "Marca conocida usada como subdominio (suplantación probable).", "Known brand used as subdomain (likely impersonation).")
    try:
        port = u.port
    except ValueError:
        port = None
    add(port not in (None, 80, 443), 10, f"Puerto no estándar ({port}).", f"Non-standard port ({port}).")
    return host, min(100, sum(p for p, _ in checks)), checks


# ═══ Subred ══════════════════════════════════════════════════════════════════
def subnet_info(cidr):
    net = ipaddress.ip_network(cidr, strict=False)
    v4 = net.version == 4
    small = v4 and net.prefixlen >= 31
    hosts = net.num_addresses if (not v4 or small) else net.num_addresses - 2
    off = 0 if (not v4 or small) else 1
    rows = [
        (L("Red", "Network"), str(net.network_address)), (L("Máscara", "Netmask"), str(net.netmask)),
        ("Broadcast", str(net.broadcast_address) if v4 else "—"),
        (L("Primer / último host", "First / last host"), f"{net.network_address + off} — {net.broadcast_address - off}"),
        (L("Hosts utilizables", "Usable hosts"), f"{hosts:,}"),
        (L("Tipo", "Type"), L("Privada", "Private") if net.is_private else L("Pública", "Public")),
    ]
    return net, rows


# ═══ TOTP ════════════════════════════════════════════════════════════════════
def totp(secret, t=None, digits=6, period=30, algo="sha1"):
    s = secret.replace(" ", "").upper()
    key = base64.b32decode(s + "=" * (-len(s) % 8))
    counter = int((t or time.time()) // period)
    h = hmac.new(key, struct.pack(">Q", counter), algo).digest()
    o = h[-1] & 0xF
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)


def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


# ═══ Procesos ════════════════════════════════════════════════════════════════
SUSPICIOUS = {"netcat", "nc", "ncat", "nmap", "wireshark", "metasploit", "msfconsole", "hydra",
              "sqlmap", "hashcat", "john", "aircrack-ng", "tcpdump", "ettercap", "mimikatz", "responder"}
