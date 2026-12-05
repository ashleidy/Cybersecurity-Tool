# Cybersecurity Tool

A desktop cybersecurity suite built with PyQt6, featuring 27 security modules. It includes a dark cyan interface and supports **English and Spanish**.


## Project Structure

```text
cyberwatch-qt/
├── main.py
├── build_exe.py
├── build_windows.bat
├── build_unix.sh
├── GUIA_EXE.md
├── assets/
├── requirements.txt
├── README.md
└── cyberwatch/
    ├── app.py
    ├── common.py
    ├── logic.py
    ├── tabs_system.py
    ├── tabs_secrets.py
    ├── tabs_web.py
    └── tabs_analysis.py
```

Long-running operations, including scans, network requests, and file hashing, run in background threads to keep the interface responsive. Modules are loaded on demand.

## Features

| Module | Description |
|---|---|
| 🔌 **Port Scanner** | Multithreaded port scanning, service banners, risk assessment, CSV export, and local port termination. |
| 📡 **Network Monitor** | Live upload/download traffic, CPU/RAM usage, listening ports, and active connections. Includes port inspection and process termination. |
| 🔐 **Encryption** | Fernet symmetric encryption (AES-128) for text and files. Supports random keys and passphrases using PBKDF2-SHA256 with 600,000 iterations and a unique salt per encryption. |
| 🔑 **Password Security** | Cryptographically secure password generation, entropy analysis, cracking-time estimation, and Have I Been Pwned breach checks using k-anonymity. |
| #️⃣ **Hash Tools** | MD5, SHA-1, SHA-2, SHA-3, and BLAKE2 hashing for text and files, HMAC, and constant-time verification. |
| 🧾 **File Integrity** | SHA-256 directory baselines with detection of modified, new, and missing files. |
| 🌐 **HTTP Security Scanner** | Security headers, cookie attributes, version disclosure, CORS configuration, and exposed sensitive files. |
| 📜 **SSL/TLS Analyzer** | Certificate validity, expiration, public key, signature, SAN, and TLS 1.2/1.3 support. |
| 🧭 **DNS & Email Security** | NS, MX, TXT, and CAA records, plus SPF, DMARC, and DKIM evaluation. |
| 🎫 **JWT Analyzer** | Local JWT decoding, detection of `alg=none`, missing or expired expiration claims, and HMAC signature verification. |
| 📊 **Log Analyzer** | Detects SSH brute-force attempts, suspicious successful logins, SQL injection, XSS, path traversal, and reconnaissance patterns. Supports IP export. |
| 🎣 **Phishing URL Analyzer** | Local heuristic analysis for suspicious IP-based URLs, homoglyphs, brand impersonation, and risky TLDs. Does not visit the analyzed URL. |
| 🧮 **IP & Subnet Calculator** | CIDR calculations, IP membership validation, and subnet division. |
| ⏱️ **TOTP (2FA)** | RFC 6238 authenticator code generation, `otpauth` URI support, and code verification. |
| 🖥️ **Process Monitor** | CPU and memory monitoring, suspicious process name detection, high CPU usage alerts, and CSV export. |
| 🛰️ **LAN Device Discovery** | Discovers devices on the local network using TCP and ARP, displaying MAC addresses, hostnames, and open ports. |
| 🛡️ **System Security Audit** | Lynis/CIS-inspired security checks covering firewall, antivirus, UAC, RDP, SMBv1, SSH, ASLR, disk encryption, exposed services, and hosts configuration. Includes a 0–100 security score. |
| 🚀 **Startup & Persistence Analyzer** | Detects startup entries, scheduled tasks, services, cron jobs, systemd units, and LaunchAgents. Highlights potentially obfuscated commands. |
| 🦠 **File Analyzer** | Magic-byte file identification, double-extension detection, entropy analysis, PE sections, strings, sensitive APIs, and VirusTotal hash lookup. Files are never uploaded. |
| 🗝️ **Secret Scanner** | Gitleaks-inspired detection of AWS, GitHub, Slack, Stripe credentials, private keys, and exposed secrets in directories. Sensitive values are masked. |
| 🧰 **Encoder & Hash Identifier** | Base64, Hex, URL, HTML, ROT13, binary encoding, automatic encoding-layer detection, and hash identification. |
| 🎯 **IOC Extractor** | Extracts IPs, URLs, domains, email addresses, hashes, and CVEs from text. Supports defanged indicators. |
| 📧 **Email Header Analyzer** | SPF, DKIM, DMARC, email routing analysis, and spoofing indicators. All analysis is performed locally. |
| 🐞 **CVE Vulnerability Search** | Searches the NVD database by CVE ID or product and identifies vulnerabilities listed in CISA KEV. |
| 🌍 **WHOIS & Subdomain Discovery** | WHOIS lookups over port 43 and subdomain discovery through Certificate Transparency (crt.sh), including DNS resolution. |
| 💾 **USB Security Manager** | Detects USB controllers, ports, and devices. Checks storage restrictions, allows enabling or blocking USB storage where supported, and copies files with SHA-256 verification. Requires administrator privileges for configuration changes. |
| 🗑️ **Secure File Deletion** | Overwrites files with random data before deletion. Effectiveness is limited on SSDs. |


## Important Notes

- Administrator privileges are required to terminate processes owned by other users or system services.
- Some network and process inspection features may require elevated permissions.
- Suspicious process detection is name-based and may flag legitimate security tools.
- HTTP, SSL, DNS, and Have I Been Pwned checks require an Internet connection.
- Optional dependencies are handled gracefully; unavailable features display an appropriate message instead of crashing the application.
- USB storage configuration changes are supported on Windows and Linux. macOS supports device detection only.
