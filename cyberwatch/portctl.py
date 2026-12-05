"""Control de puertos locales: explicación de cada puerto, comprobación de administrador y cierre.

"Cerrar un puerto" = terminar el proceso que lo mantiene en escucha (un puerto no se cierra por sí solo:
se cierra cuando el programa dueño deja de escucharlo). Solo actúa sobre este equipo.
"""
import os
import sys
import time

from PyQt6.QtWidgets import QLabel, QMessageBox

from .common import APP_NAME, L, set_badge, YELLOW, GREEN

try:
    import psutil
except ImportError:
    psutil = None

# puerto: (nombre, explicación ES, explicación EN)
PORT_INFO = {
    20: ("FTP-data", "Canal de datos de FTP. Transfiere archivos sin cifrar.", "FTP data channel. Transfers files unencrypted."),
    21: ("FTP", "Transferencia de archivos sin cifrar (usuario y contraseña viajan en claro). Reemplázalo por SFTP/FTPS.", "File transfer, unencrypted (credentials in clear text). Replace with SFTP/FTPS."),
    22: ("SSH", "Acceso remoto cifrado por consola y SFTP. Seguro si usas claves y no permites root ni contraseñas débiles; blanco habitual de fuerza bruta.", "Encrypted remote shell and SFTP. Safe with keys and no root/weak passwords; a common brute-force target."),
    23: ("Telnet", "Consola remota SIN cifrar y obsoleta. Casi nunca debe estar activa: usa SSH.", "Unencrypted, obsolete remote shell. Should almost never be enabled: use SSH."),
    25: ("SMTP", "Envío/recepción de correo entre servidores. Si no eres servidor de correo, no debería estar expuesto (se abusa para spam).", "Server-to-server mail. If you are not a mail server it should not be exposed (abused for spam)."),
    53: ("DNS", "Resolución de nombres. Normal en routers/servidores DNS; expuesto en un equipo personal puede usarse en ataques de amplificación.", "Name resolution. Normal on routers/DNS servers; exposed on a workstation it can be used for amplification attacks."),
    67: ("DHCP (servidor)", "Reparte direcciones IP en la red. Solo lo tiene un router/servidor DHCP.", "Hands out IP addresses. Only a router/DHCP server should have it."),
    68: ("DHCP (cliente)", "Cliente DHCP que recibe la IP de la red. Normal.", "DHCP client receiving its IP. Normal."),
    80: ("HTTP", "Web sin cifrar. Normal en servidores web; si es una app local, mejor limitarla a 127.0.0.1.", "Unencrypted web. Normal for web servers; for a local app bind it to 127.0.0.1."),
    110: ("POP3", "Correo entrante sin cifrar. Obsoleto: usa POP3S (995).", "Unencrypted inbound mail. Obsolete: use POP3S (995)."),
    111: ("RPCbind", "Portmapper de Linux/Unix (NFS). Rara vez necesario; suele explotarse en amplificación y reconocimiento.", "Linux/Unix portmapper (NFS). Rarely needed; abused for amplification and recon."),
    123: ("NTP", "Sincronización de hora. Normal como cliente; un servidor NTP abierto puede abusarse en ataques DDoS.", "Time sync. Normal as client; an open NTP server can be abused in DDoS."),
    135: ("MS RPC", "Mapeador de endpoints de Windows (DCOM/RPC). Necesario localmente, pero NO debe estar accesible desde Internet.", "Windows endpoint mapper (DCOM/RPC). Needed locally but must NOT be reachable from the Internet."),
    137: ("NetBIOS-NS", "Nombres NetBIOS de Windows. Heredado; filtra información de la red.", "Windows NetBIOS names. Legacy; leaks network information."),
    138: ("NetBIOS-DGM", "Datagramas NetBIOS. Heredado; desactívalo si no usas redes antiguas.", "NetBIOS datagrams. Legacy; disable if not needed."),
    139: ("NetBIOS-SSN", "Compartir archivos en redes Windows antiguas. Riesgo alto si está expuesto.", "File sharing on old Windows networks. High risk if exposed."),
    143: ("IMAP", "Correo entrante sin cifrar. Usa IMAPS (993).", "Unencrypted inbound mail. Use IMAPS (993)."),
    161: ("SNMP", "Gestión y monitoreo de red. Con comunidad 'public' filtra mucha información; usa SNMPv3.", "Network management. With 'public' community it leaks a lot; use SNMPv3."),
    389: ("LDAP", "Directorio (Active Directory). Sin cifrar expone credenciales; usa LDAPS (636).", "Directory (Active Directory). Unencrypted exposes credentials; use LDAPS (636)."),
    443: ("HTTPS", "Web cifrada. Normal en servidores web y APIs.", "Encrypted web. Normal for web servers and APIs."),
    445: ("SMB", "Compartir archivos e impresoras de Windows. Vector de WannaCry/EternalBlue y movimiento lateral: nunca lo expongas a Internet.", "Windows file/printer sharing. WannaCry/EternalBlue and lateral-movement vector: never expose to the Internet."),
    465: ("SMTPS", "Envío de correo cifrado. Normal en servidores de correo.", "Encrypted mail submission. Normal on mail servers."),
    514: ("Syslog", "Recepción de logs remotos (UDP, sin autenticación). Puede falsificarse.", "Remote log intake (UDP, unauthenticated). Can be spoofed."),
    587: ("SMTP submission", "Envío de correo autenticado (STARTTLS). Normal en servidores de correo.", "Authenticated mail submission (STARTTLS). Normal on mail servers."),
    631: ("IPP/CUPS", "Impresión en red (CUPS). Límitalo a localhost si no compartes impresoras.", "Network printing (CUPS). Bind to localhost if you do not share printers."),
    636: ("LDAPS", "LDAP cifrado. Normal en servidores de directorio.", "Encrypted LDAP. Normal on directory servers."),
    902: ("VMware", "Servicio de VMware (autenticación/consola). Normal si usas VMware.", "VMware service (auth/console). Normal if you use VMware."),
    993: ("IMAPS", "Correo entrante cifrado. Normal en servidores de correo.", "Encrypted inbound mail. Normal on mail servers."),
    995: ("POP3S", "Correo entrante cifrado. Normal en servidores de correo.", "Encrypted inbound mail. Normal on mail servers."),
    1433: ("SQL Server", "Base de datos Microsoft SQL Server. No la expongas a Internet; es blanco de fuerza bruta y ransomware.", "Microsoft SQL Server. Do not expose to the Internet; target of brute force and ransomware."),
    1521: ("Oracle DB", "Base de datos Oracle. Debe quedar dentro de la red interna.", "Oracle database. Keep it on the internal network."),
    1723: ("PPTP VPN", "VPN PPTP, considerada insegura/obsoleta. Usa WireGuard u OpenVPN.", "PPTP VPN, considered insecure/obsolete. Use WireGuard or OpenVPN."),
    1900: ("SSDP/UPnP", "Descubrimiento UPnP de dispositivos. Se abusa en DDoS y para abrir puertos del router; desactívalo si puedes.", "UPnP device discovery. Abused in DDoS and to open router ports; disable if possible."),
    2049: ("NFS", "Archivos compartidos de Linux/Unix. Expuesto permite leer datos; restringe por IP.", "Linux/Unix file shares. Exposed it allows data access; restrict by IP."),
    3000: ("Dev server", "Puerto típico de servidores de desarrollo (Node, React, Grafana). Mantén solo en localhost.", "Typical dev-server port (Node, React, Grafana). Keep on localhost."),
    3306: ("MySQL/MariaDB", "Base de datos MySQL. Debe escuchar solo en localhost o red interna.", "MySQL database. Should listen on localhost or the internal network only."),
    3389: ("RDP", "Escritorio remoto de Windows. Principal vector de ransomware si se expone: usa VPN, NLA y MFA.", "Windows Remote Desktop. Main ransomware vector if exposed: use VPN, NLA and MFA."),
    3702: ("WS-Discovery", "Descubrimiento de impresoras/dispositivos Windows. Se abusa en DDoS; ciérralo fuera de redes de confianza.", "Windows device/printer discovery. Abused in DDoS; close it outside trusted networks."),
    4444: ("Puerto de shells/depuración", "Usado por defecto por Metasploit y puertas traseras, aunque también por algunas apps de depuración. Verifica el proceso.", "Default for Metasploit and backdoors, though some debugging apps use it too. Verify the process."),
    4200: ("Dev server (Angular)", "Servidor de desarrollo Angular. Solo en localhost.", "Angular dev server. Localhost only."),
    5000: ("Dev/AirPlay", "Flask/servicios de desarrollo, o AirPlay en macOS. Solo en localhost salvo que lo necesites.", "Flask/dev services, or AirPlay on macOS. Localhost only unless needed."),
    5040: ("Windows (CDPSvc)", "Servicio de dispositivos conectados de Windows. Normal.", "Windows Connected Devices service. Normal."),
    5060: ("SIP", "Telefonía VoIP. Expuesto se abusa para fraude telefónico.", "VoIP telephony. Exposed it is abused for toll fraud."),
    5173: ("Vite dev", "Servidor de desarrollo Vite. Solo en localhost.", "Vite dev server. Localhost only."),
    5353: ("mDNS", "Descubrimiento de dispositivos en la red local (Bonjour/Avahi). Normal en LAN, filtra nombres de equipos.", "Local device discovery (Bonjour/Avahi). Normal on LAN, leaks host names."),
    5357: ("WSDAPI", "Descubrimiento de dispositivos de Windows. Normal en LAN de confianza.", "Windows device discovery. Normal on trusted LAN."),
    5432: ("PostgreSQL", "Base de datos PostgreSQL. Debe escuchar solo en localhost o red interna.", "PostgreSQL database. Should listen on localhost or the internal network only."),
    5555: ("ADB", "Android Debug Bridge por red. Expuesto da control total del dispositivo: cierra.", "Android Debug Bridge over network. Exposed it gives full device control: close it."),
    5900: ("VNC", "Escritorio remoto VNC, a menudo con contraseña débil o sin cifrar. Usa túnel SSH/VPN.", "VNC remote desktop, often weak/unencrypted. Use an SSH tunnel/VPN."),
    5985: ("WinRM HTTP", "Administración remota de Windows (PowerShell remoting) sin TLS. Solo en redes de administración.", "Windows remote management (PowerShell remoting) without TLS. Admin networks only."),
    5986: ("WinRM HTTPS", "Administración remota de Windows con TLS. Restringe por IP.", "Windows remote management over TLS. Restrict by IP."),
    6379: ("Redis", "Base de datos en memoria, sin autenticación por defecto. Expuesta permite tomar el servidor: solo localhost.", "In-memory DB, no auth by default. Exposed it allows server takeover: localhost only."),
    7680: ("Windows Update P2P", "Optimización de distribución de Windows Update entre equipos. Normal; puedes desactivarla en Configuración.", "Windows Update delivery optimization. Normal; can be disabled in Settings."),
    8000: ("Dev/HTTP-Alt", "Servidor web alternativo o de desarrollo (Django, http.server). Solo en localhost.", "Alternative/dev web server (Django, http.server). Localhost only."),
    8080: ("HTTP-Alt", "Web alternativa, proxies y paneles de administración. Si es un panel, protégelo con autenticación.", "Alternative web, proxies and admin panels. Protect admin panels with authentication."),
    8443: ("HTTPS-Alt", "Web cifrada alternativa y paneles de administración.", "Alternative encrypted web and admin panels."),
    8888: ("Jupyter/HTTP-Alt", "Típico de Jupyter Notebook: permite ejecutar código. Nunca lo expongas sin token.", "Typical Jupyter Notebook port: allows code execution. Never expose without a token."),
    9000: ("Dev/Portainer", "Servicios de desarrollo, PHP-FPM o Portainer. Verifica qué proceso es.", "Dev services, PHP-FPM or Portainer. Verify the process."),
    9200: ("Elasticsearch", "Motor de búsqueda/datos. Expuesto sin autenticación ha causado miles de filtraciones.", "Search/data engine. Exposed without auth it has caused thousands of leaks."),
    11211: ("Memcached", "Caché en memoria; sin autenticación y usado en DDoS masivos. Solo localhost.", "In-memory cache; no auth and used in massive DDoS. Localhost only."),
    27017: ("MongoDB", "Base de datos NoSQL. Expuesta sin autenticación ha causado filtraciones y extorsión: solo localhost.", "NoSQL DB. Exposed without auth it caused leaks and extortion: localhost only."),
    31337: ("Puerto 'elite'", "Históricamente usado por puertas traseras (Back Orifice). Sospechoso: verifica el proceso.", "Historically used by backdoors (Back Orifice). Suspicious: verify the process."),
}
# Procesos que el sistema necesita: no se permite terminarlos desde la app.
PROTECTED = {"system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
             "services.exe", "lsass.exe", "memcompression", "systemd", "init", "launchd", "kernel_task", "kthreadd"}
RISKY_HOSTS = {"svchost.exe": "Host de servicios de Windows: puede agrupar varios servicios; terminarlo puede dejar sin red, audio o actualizaciones hasta reiniciar.",
               "sshd": "Terminarlo corta el acceso SSH remoto a este equipo.",
               "sshd.exe": "Terminarlo corta el acceso SSH remoto a este equipo."}


def is_admin():
    try:
        if sys.platform == "win32":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def admin_hint():
    return L("Para cerrar puertos de otros usuarios o servicios, ejecuta la aplicación como administrador "
             "(Windows: clic derecho → «Ejecutar como administrador»; Linux/macOS: sudo python main.py).",
             "To close ports owned by other users or services, run the application as administrator "
             "(Windows: right-click → “Run as administrator”; Linux/macOS: sudo python main.py).")


def admin_banner():
    """Etiqueta con el estado de privilegios, lista para añadir a una pestaña."""
    lbl = QLabel()
    lbl.setWordWrap(True)
    if is_admin():
        set_badge(lbl, "🛡️ " + L("Ejecutando como administrador: puedes cerrar puertos de cualquier proceso (salvo los protegidos del sistema).",
                                 "Running as administrator: you can close ports of any process (except protected system ones)."), GREEN)
    else:
        set_badge(lbl, "⚠ " + admin_hint(), YELLOW)
    return lbl


def split_port(addr):
    """'0.0.0.0:445' / '[::]:445' / '127.0.0.1:80' -> 445"""
    try:
        return int(str(addr).rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return None


def explain_port(port, pid=None, exposed=None):
    """Texto explicativo de un puerto (y del proceso que lo usa, si se conoce)."""
    lines = []
    info = PORT_INFO.get(port)
    if info:
        lines.append(f"{L('Puerto', 'Port')} {port} · {info[0]}")
        lines.append(L("Qué es: ", "What it is: ") + L(info[1], info[2]))
    else:
        kind = (L("puerto de sistema/bien conocido (0-1023): suele pertenecer a un servicio estándar", "well-known system port (0-1023): usually a standard service") if port < 1024 else
                L("puerto registrado (1024-49151): lo elige una aplicación concreta", "registered port (1024-49151): chosen by a specific application") if port < 49152 else
                L("puerto dinámico/efímero (49152+): lo abren programas de forma temporal o aleatoria", "dynamic/ephemeral port (49152+): opened temporarily or randomly by programs"))
        lines.append(f"{L('Puerto', 'Port')} {port} · {L('sin servicio estándar conocido', 'no well-known standard service')}")
        lines.append(L("Qué es: ", "What it is: ") + kind + L(". Identifica el programa por el proceso y su ruta.", ". Identify the program by its process and path."))
    if exposed is not None:
        lines.append(L("Alcance: ", "Scope: ") + (L("ESCUCHA EN TODAS LAS INTERFACES: es accesible desde otros equipos de la red.",
                                                   "LISTENING ON ALL INTERFACES: reachable from other machines on the network.") if exposed
                                                   else L("solo local (127.0.0.1): no accesible desde otros equipos.", "local only (127.0.0.1): not reachable from other machines.")))
    if pid and psutil:
        try:
            p = psutil.Process(pid)
            exe = ""
            try:
                exe = p.exe()
            except (psutil.AccessDenied, OSError):
                pass
            lines.append(f"{L('Proceso', 'Process')}: {p.name()} (PID {pid})" + (f" · {exe}" if exe else ""))
            low = exe.lower()
            if any(t in low for t in ("\\temp\\", "/tmp/", "\\appdata\\local\\temp", "\\downloads\\", "/var/tmp/")):
                lines.append(L("⚠ El programa se ejecuta desde una carpeta temporal/descargas: sospechoso, analízalo.",
                               "⚠ The program runs from a temp/downloads folder: suspicious, analyze it."))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return "\n".join(lines)


def listeners_for_port(port):
    """PIDs que escuchan en un puerto local."""
    if not psutil:
        return []
    try:
        return sorted({c.pid for c in psutil.net_connections("inet") if c.status == "LISTEN" and c.laddr and c.laddr.port == port and c.pid})
    except (psutil.AccessDenied, PermissionError):
        return []


def close_pid(pid):
    """Termina el proceso (primero amable, luego forzado). Devuelve (ok, mensaje)."""
    if not psutil:
        return False, "psutil no instalado / not installed"
    if pid in (0, 4) or (pid == 1 and sys.platform != "win32") or pid == os.getpid():
        return False, L("Proceso protegido o la propia aplicación.", "Protected process or this application itself.")
    try:
        p = psutil.Process(pid)
        name = p.name()
        if name.lower() in PROTECTED:
            return False, L(f"{name} es un proceso crítico del sistema; no se permite terminarlo desde aquí.",
                            f"{name} is a critical system process; terminating it from here is not allowed.")
        p.terminate()
        try:
            p.wait(3)
        except psutil.TimeoutExpired:
            p.kill()
            p.wait(3)
        time.sleep(0.2)
        return True, L(f"{name} (PID {pid}) terminado.", f"{name} (PID {pid}) terminated.")
    except psutil.NoSuchProcess:
        return True, L(f"El PID {pid} ya no existe (el puerto ya está cerrado).", f"PID {pid} no longer exists (port already closed).")
    except psutil.AccessDenied:
        return False, L(f"Acceso denegado al PID {pid}. {admin_hint()}", f"Access denied for PID {pid}. {admin_hint()}")
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"


def close_ports_interactive(parent, targets):
    """targets: lista de (pid, puerto). Pide confirmación y termina los procesos. Devuelve True si se intentó."""
    seen, items = set(), []
    for pid, port in targets:
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            continue
        if pid <= 0 or pid in seen:
            continue
        seen.add(pid)
        try:
            name = psutil.Process(pid).name()
        except Exception:
            name = "?"
        items.append((pid, port, name))
    if not items:
        QMessageBox.information(parent, APP_NAME, L("Selecciona al menos un puerto con un proceso asociado (PID).",
                                                    "Select at least one port that has an associated process (PID)."))
        return False
    detail = "\n".join(f"  • {L('puerto', 'port')} {p} → {n} (PID {pid})" for pid, p, n in items)
    extra = "".join("\n\n⚠ " + RISKY_HOSTS[n.lower()] for _, _, n in items if n.lower() in RISKY_HOSTS)
    warn = "" if is_admin() else "\n\n⚠ " + admin_hint()
    msg = (L("Para cerrar un puerto se TERMINA el programa que lo mantiene abierto (se perderá su trabajo sin guardar y se cerrarán todos sus puertos):\n\n",
             "To close a port the program holding it open is TERMINATED (unsaved work is lost and all its ports close):\n\n")
           + detail + extra + warn + L("\n\n¿Continuar?", "\n\nContinue?"))
    if QMessageBox.question(parent, APP_NAME, msg) != QMessageBox.StandardButton.Yes:
        return False
    QMessageBox.information(parent, APP_NAME, "\n".join(close_pid(pid)[1] for pid, _, _ in items))
    return True
