<<<<<<< HEAD
# Cybersecurity Tool — Suite de Ciberseguridad (PyQt6)

*Developed by Ashleidy Archbold*

Aplicación de escritorio con 27 módulos de ciberseguridad. Es la versión ampliada de tu
herramienta original en PyQt6: mantiene el tema oscuro cian y añade nuevos módulos.
Interfaz en **Español** e **English** (selector arriba a la derecha).

## Instalación

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Requiere Python 3.9 o superior (recomendado 3.10+).

## Ejecución

```bash
python main.py
```

## Estructura

```
cyberwatch-qt/
├── main.py                    # punto de entrada
├── build_exe.py               # genera el ejecutable (PyInstaller)
├── build_windows.bat          # build con doble clic en Windows
├── build_unix.sh              # build en Linux / macOS
├── GUIA_EXE.md                # guía paso a paso del ejecutable
├── assets/                    # logo.png, icon.ico, icon.icns, icon_*.png
├── requirements.txt
├── README.md
└── cyberwatch/
    ├── app.py                 # ventana principal (barra lateral + páginas)
    ├── common.py              # idioma, estilo, hilos (Task) y utilidades
    ├── logic.py               # lógica pura sin Qt (reutilizable y testeable)
    ├── tabs_system.py         # puertos, red, procesos
    ├── tabs_secrets.py        # cifrado, contraseñas, hashes, integridad, TOTP, JWT
    ├── tabs_web.py            # HTTP, SSL/TLS, DNS, URLs
    └── tabs_analysis.py       # logs, subredes
```

Las operaciones lentas (escaneos, red, hashes de archivos) corren en hilos, así que la
interfaz nunca se congela. Cada módulo se crea la primera vez que lo abres.

## Módulos

| Módulo | Qué hace |
|---|---|
| 🔌 Puertos | Escáner con 100 hilos, banners y riesgo por servicio; botón de parada; exporta CSV. Al seleccionar un puerto muestra qué es y su riesgo; en equipos locales permite **cerrar el puerto**. |
| 📡 Red | Tráfico subida/bajada en vivo con gráfico, CPU/RAM, puertos en escucha (marca los expuestos en todas las interfaces) y conexiones establecidas. Selecciona un puerto en escucha para ver su explicación y usa **⛔ Cerrar puerto** (termina el proceso dueño; requiere ejecutar como administrador para procesos ajenos; los procesos críticos del sistema están protegidos). |
| 🔐 Cifrado | Fernet (AES-128) para texto y archivos. Clave aleatoria o passphrase (PBKDF2-SHA256, 600 000 iteraciones, **sal aleatoria por cifrado**). |
| 🔑 Contraseñas | Generador criptográfico y analizador (entropía, patrones, tiempo de cracking) con comprobación de filtraciones en Have I Been Pwned (k-anonymity: solo se envían 5 caracteres del hash). |
| #️⃣ Hashes | MD5, SHA-1/2/3 y BLAKE2 de texto o archivos grandes; verificación en tiempo constante; HMAC. |
| 🧾 Integridad | Línea base SHA-256 de una carpeta (JSON) y detección de archivos modificados, nuevos o ausentes. |
| 🌐 Escáner HTTP | Cabeceras con puntuación, cookies (Secure/HttpOnly/SameSite), divulgación de versiones, CORS y archivos sensibles expuestos (.git, .env…). |
| 📜 SSL/TLS | Validez, caducidad, clave, firma, SAN y soporte de TLS 1.2/1.3. |
| 🧭 DNS y correo | Registros NS/MX/TXT/CAA y evaluación de SPF, DMARC y DKIM. |
| 🎫 JWT | Decodifica localmente, detecta `alg=none`, tokens sin caducidad o caducados y verifica firmas HMAC. |
| 📊 Logs | Fuerza bruta SSH, posible compromiso (acceso exitoso tras fallos), SQLi/XSS/traversal y reconocimiento; exporta las IPs a bloquear. |
| 🎣 URLs / phishing | Heurísticas locales (no contacta la URL): IP en lugar de dominio, homógrafos, marcas en subdominios, TLD de riesgo… |
| 🧮 IP / subred | Calculadora CIDR, pertenencia de una IP y división en subredes. |
| ⏱️ TOTP (2FA) | Generador RFC 6238 con URI otpauth y verificación de códigos. |
| 🖥️ Procesos | Monitor con CPU/MEM, resalta herramientas ofensivas conocidas y procesos con CPU alta; exporta CSV. |
| 🛰️ Equipos en la LAN | Descubre equipos de tu subred (TCP + tabla ARP) con MAC, nombre y puertos abiertos. |
| 🛡️ Auditoría del sistema | Hardening estilo Lynis/CIS: firewall, antivirus, UAC/RDP/SMBv1, SSH, ASLR, cifrado de disco, servicios expuestos, archivo hosts; puntuación 0-100. |
| 🚀 Inicio / persistencia | Estilo Autoruns: claves Run, carpetas de inicio, tareas, servicios, cron, systemd, LaunchAgents; resalta comandos ofuscados. |
| 🦠 Análisis de archivos | Tipo real por magic bytes, doble extensión, entropía, secciones PE, cadenas, APIs sensibles y consulta del hash en VirusTotal (API key propia; nunca sube el archivo). |
| 🗝️ Buscador de secretos | Estilo gitleaks: claves AWS/GitHub/Slack/Stripe…, claves privadas y credenciales en una carpeta (valores enmascarados). |
| 🧰 Codificador / Hash ID | Estilo CyberChef: Base64, Hex, URL, HTML, ROT13, binario, auto-detección de capas e identificación de tipo de hash. |
| 🎯 Extractor de IOC | IPs, URLs, dominios, correos, hashes y CVE desde cualquier texto; admite y genera formato defanged. |
| 📧 Cabeceras de correo | SPF/DKIM/DMARC, ruta de saltos y señales de suplantación (todo local). |
| 🐞 Vulnerabilidades (CVE) | Búsqueda en NVD por ID o producto, con marca de CISA KEV (explotadas activamente). |
| 🌍 WHOIS / Subdominios | WHOIS por puerto 43 y subdominios por Certificate Transparency (crt.sh), con resolución. |
| 💾 Puertos USB | Detecta controladores, puertos y dispositivos USB; indica si el almacenamiento está **bloqueado** (USBSTOR, directivas Deny_*, WriteProtect en Windows; `usb-storage`/`authorized` en Linux), permite **habilitarlo o bloquearlo** (requiere administrador) y copia archivos a una memoria **verificando el SHA-256**. En macOS solo detecta: el sistema no permite cambiarlo desde una app. |
| 🗑️ Borrado seguro | Sobrescribe con datos aleatorios antes de borrar (limitado en SSD). |

## Crear un ejecutable

Resumen (guía completa en **GUIA_EXE.md**):

```bash
pip install -r requirements.txt pyinstaller
python build_exe.py            # carpeta dist/CybersecurityTool/
python build_exe.py --onefile  # un único archivo
```

Con `python build_exe.py --admin` el .exe de Windows pide permisos de administrador al abrirse (necesario para cerrar puertos de servicios). En Windows basta con hacer doble clic en `build_windows.bat`. El logo se usa como icono
del `.exe`. Hay que compilar en cada sistema operativo.

## Notas

- Para cerrar puertos de otros usuarios o servicios ejecuta la app como administrador (Windows: clic derecho → Ejecutar como administrador; Linux/macOS: `sudo python main.py`).
- Listar todas las conexiones en macOS/Linux puede requerir privilegios elevados.
- La lista de procesos "sospechosos" solo compara nombres y también marca herramientas legítimas.
- Las funciones de red (HTTP, SSL, DNS, HIBP) necesitan conexión a Internet.
- Si falta una librería opcional, el módulo correspondiente lo indica en vez de fallar.

---

# English summary

Desktop PyQt6 suite with 27 cybersecurity modules (port scanner, network/process monitors,
encryption, password tools + breach check, hashes, file integrity, HTTP/SSL/DNS checks, JWT,
log analyzer, phishing URL analyzer, subnet calculator, TOTP). Bilingual UI.

```bash
pip install -r requirements.txt
python main.py
```


=======
# Cybersecurity-Tool
>>>>>>> 7a87800a34b0c684376d7d839365e44e55c4cc68
