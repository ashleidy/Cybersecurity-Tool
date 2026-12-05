"""Pestañas ampliadas: LAN, auditoría, inicio, archivos, secretos, codificación, IOC, correo, CVE, WHOIS, borrado."""
import os

from PyQt6.QtCore import QSettings, Qt
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QRadioButton, QSpinBox, QSplitter, QTabWidget,
)

from . import logic, logic_ext as lx
from .common import (
    APP_NAME, CYAN, GREEN, GREY, ORANGE, RED, YELLOW, BaseTab, L, copy_text, export_csv, fill_table, make_table,
    set_badge,
)

LVL_COLOR = {"ok": GREEN, "warn": YELLOW, "bad": RED, "info": None}
LVL_ICON = {"ok": "✅", "warn": "🟠", "bad": "🔴", "info": "ℹ"}
RISK_COLOR = {0: None, 1: YELLOW, 2: RED}


def findings_html(findings):
    col = {"ok": GREEN, "warn": YELLOW, "bad": RED, "info": CYAN}
    return "<br>".join(f"<span style='color:{col[l]}'>{LVL_ICON[l]} {m}</span>" for l, m in findings)


def rich_label():
    lbl = QLabel("")
    lbl.setTextFormat(Qt.TextFormat.RichText)
    lbl.setWordWrap(True)
    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lbl


def run_row(*widgets):
    row = QHBoxLayout()
    for w in widgets:
        row.addWidget(w, 1 if isinstance(w, QLineEdit) else 0)
    return row


# ═══ Descubrimiento LAN ══════════════════════════════════════════════════════
class LanTab(BaseTab):
    NAME = ("Equipos en la LAN", "LAN discovery")

    def build(self):
        self.header(L("DESCUBRIMIENTO DE RED LOCAL", "LOCAL NETWORK DISCOVERY"),
                    L("Detecta equipos activos de tu subred (TCP + tabla ARP), con MAC, nombre y puertos abiertos. Útil para encontrar dispositivos desconocidos.",
                      "Finds live hosts on your subnet (TCP + ARP table) with MAC, name and open ports. Useful to spot unknown devices."))
        self.net_lbl = QLabel("")
        self.root.addWidget(self.net_lbl)
        try:
            self.ip, self.net = lx.local_network()
            set_badge(self.net_lbl, L(f"Tu IP: {self.ip} · Red: {self.net} ({self.net.num_addresses - 2} hosts)",
                                      f"Your IP: {self.ip} · Network: {self.net} ({self.net.num_addresses - 2} hosts)"), CYAN)
        except Exception as e:  # noqa: BLE001
            self.net = None
            set_badge(self.net_lbl, f"❌ {e}", RED)
        self.btn = QPushButton(L("▶ ESCANEAR RED", "▶ SCAN NETWORK"))
        self.stop = QPushButton(L("■ DETENER", "■ STOP"))
        self.stop.setObjectName("danger")
        self.stop.setEnabled(False)
        csv = QPushButton("CSV")
        self.status = QLabel("")
        row = run_row(self.btn, self.stop, csv, self.status)
        self.root.addLayout(row)
        self.progress = QProgressBar()
        self.root.addWidget(self.progress)
        self.table = make_table(["IP", "MAC", L("Nombre", "Hostname"), L("Puertos abiertos", "Open ports")])
        self.root.addWidget(self.table, 1)
        self.btn.clicked.connect(self.start)
        self.stop.clicked.connect(lambda: self.task and self.task.cancel())
        csv.clicked.connect(lambda: export_csv(self, self.table, "lan.csv"))
        self.task = None

    def start(self):
        if not self.net:
            return
        self.btn.setEnabled(False)
        self.stop.setEnabled(True)
        set_badge(self.status, L("Escaneando…", "Scanning…"), CYAN)
        net = self.net
        self.task = self.run_task(lambda p, c: lx.lan_discover(net, lx.LAN_PORTS, 0.35, p, c), self._done, self._fail,
                                  lambda a, b: self.progress.setValue(int(a * 100 / max(b, 1))))

    def _fail(self, msg):
        self.btn.setEnabled(True)
        self.stop.setEnabled(False)
        self.show_error(msg)

    def _done(self, res):
        rows, _ = res
        self.btn.setEnabled(True)
        self.stop.setEnabled(False)
        self.progress.setValue(100)
        fill_table(self.table, [list(r) for r in rows], [CYAN if r[0] == self.ip else None for r in rows])
        set_badge(self.status, L(f"{len(rows)} equipos encontrados", f"{len(rows)} hosts found"), GREEN)


# ═══ Auditoría del sistema ═══════════════════════════════════════════════════
class AuditTab(BaseTab):
    NAME = ("Auditoría del sistema", "System audit")

    def build(self):
        self.header(L("AUDITORÍA DE CONFIGURACIÓN", "SYSTEM HARDENING AUDIT"),
                    L("Revisa firewall, antivirus, cifrado de disco, SSH, RDP, parámetros del kernel, servicios expuestos y archivo hosts.",
                      "Checks firewall, antivirus, disk encryption, SSH, RDP, kernel settings, exposed services and the hosts file."))
        self.btn = QPushButton(L("🛡️ EJECUTAR AUDITORÍA", "🛡️ RUN AUDIT"))
        csv = QPushButton("CSV")
        self.btn.clicked.connect(self.run)
        csv.clicked.connect(lambda: export_csv(self, self.table, "audit.csv"))
        self.root.addLayout(run_row(self.btn, csv))
        self.summary = rich_label()
        self.root.addWidget(self.summary)
        self.table = make_table([L("Categoría", "Category"), L("Control", "Check"), L("Estado", "Status"), L("Detalle", "Detail")])
        self.root.addWidget(self.table, 1)

    def run(self):
        self.btn.setEnabled(False)
        set_badge(self.summary, L("Auditando…", "Auditing…"), CYAN)
        self.run_task(lambda p, c: lx.system_audit(), self._done, self._fail)

    def _fail(self, msg):
        self.btn.setEnabled(True)
        self.show_error(msg)

    def _done(self, rows):
        self.btn.setEnabled(True)
        names = {"ok": L("CORRECTO", "PASS"), "warn": L("REVISAR", "REVIEW"), "bad": L("FALLO", "FAIL"), "info": "INFO"}
        fill_table(self.table, [[c, k, names[l], d] for c, k, l, d in rows], [LVL_COLOR[l] for _, _, l, _ in rows])
        cnt = {k: sum(1 for r in rows if r[2] == k) for k in ("ok", "warn", "bad")}
        graded = sum(cnt.values()) or 1
        score = int((cnt["ok"] + cnt["warn"] * 0.5) * 100 / graded)
        col = GREEN if score >= 80 else YELLOW if score >= 55 else RED
        self.summary.setText(f"<b style='color:{col};font-size:16px'>{L('Puntuación', 'Score')}: {score}/100</b> &nbsp; "
                             f"<span style='color:{GREEN}'>✅ {cnt['ok']}</span> &nbsp; <span style='color:{YELLOW}'>🟠 {cnt['warn']}</span> "
                             f"&nbsp; <span style='color:{RED}'>🔴 {cnt['bad']}</span>")


# ═══ Persistencia ════════════════════════════════════════════════════════════
class AutorunsTab(BaseTab):
    NAME = ("Inicio / persistencia", "Startup / persistence")

    def build(self):
        self.header(L("PROGRAMAS DE INICIO Y PERSISTENCIA", "STARTUP & PERSISTENCE AUDIT"),
                    L("Claves Run, carpetas de inicio, tareas programadas, servicios, cron, systemd y LaunchAgents. Resalta comandos ofuscados o en carpetas temporales.",
                      "Run keys, startup folders, scheduled tasks, services, cron, systemd and LaunchAgents. Flags obfuscated commands or temp-folder paths."))
        self.btn = QPushButton(L("⟳ ESCANEAR", "⟳ SCAN"))
        self.filter = QLineEdit()
        self.filter.setPlaceholderText(L("Filtrar…", "Filter…"))
        self.filter.textChanged.connect(self._apply_filter)
        csv = QPushButton("CSV")
        self.btn.clicked.connect(self.run)
        csv.clicked.connect(lambda: export_csv(self, self.table, "autoruns.csv"))
        self.root.addLayout(run_row(self.btn, self.filter, csv))
        self.summary = QLabel("")
        self.root.addWidget(self.summary)
        self.table = make_table([L("Ubicación", "Location"), L("Nombre", "Name"), L("Comando", "Command"), L("Riesgo", "Risk")])
        self.root.addWidget(self.table, 1)
        self.run()

    def run(self):
        self.btn.setEnabled(False)
        set_badge(self.summary, L("Analizando…", "Scanning…"), CYAN)
        self.run_task(lambda p, c: lx.autoruns(), self._done, lambda m: (self.btn.setEnabled(True), self.show_error(m)))

    def _done(self, items):
        self.btn.setEnabled(True)
        label = {0: L("BAJO", "LOW"), 1: L("MEDIO", "MEDIUM"), 2: L("ALTO", "HIGH")}
        fill_table(self.table, [[a, b, c, label[r]] for a, b, c, r in items], [RISK_COLOR[r] for *_, r in items])
        hi = sum(1 for i in items if i[3] == 2)
        md = sum(1 for i in items if i[3] == 1)
        set_badge(self.summary, L(f"{len(items)} entradas · {hi} riesgo alto · {md} medio", f"{len(items)} entries · {hi} high risk · {md} medium"),
                  RED if hi else YELLOW if md else GREEN)
        self._apply_filter()

    def _apply_filter(self):
        n = self.filter.text().lower()
        for r in range(self.table.rowCount()):
            txt = " ".join((self.table.item(r, c).text() if self.table.item(r, c) else "") for c in range(3)).lower()
            self.table.setRowHidden(r, bool(n) and n not in txt)


# ═══ Análisis de archivos ════════════════════════════════════════════════════
class FileAnalysisTab(BaseTab):
    NAME = ("Análisis de archivos", "File analysis")

    def build(self):
        self.header(L("ANÁLISIS ESTÁTICO DE ARCHIVOS", "STATIC FILE ANALYSIS"),
                    L("Tipo real (magic bytes), entropía, hashes, secciones PE, cadenas, APIs sensibles y consulta del hash en VirusTotal. El archivo nunca se ejecuta ni se sube.",
                      "Real type (magic bytes), entropy, hashes, PE sections, strings, sensitive APIs and VirusTotal hash lookup. The file is never executed or uploaded."))
        self.path = QLineEdit()
        self.path.setPlaceholderText(L("Ruta del archivo…", "File path…"))
        browse = QPushButton(L("Examinar…", "Browse…"))
        self.btn = QPushButton(L("🦠 ANALIZAR", "🦠 ANALYZE"))
        browse.clicked.connect(self.browse)
        self.btn.clicked.connect(self.run)
        self.path.returnPressed.connect(self.run)
        self.root.addLayout(run_row(self.path, browse, self.btn))
        vt = QHBoxLayout()
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText(L("API key de VirusTotal (gratuita, opcional)", "VirusTotal API key (free, optional)"))
        self.key.setText(str(QSettings("CyberWatch", "CybersecurityTool").value("vt_key", "")))
        self.vt_btn = QPushButton(L("Consultar VirusTotal", "Check VirusTotal"))
        self.vt_btn.setEnabled(False)
        self.vt_btn.clicked.connect(self.vt)
        vt.addWidget(self.key, 1)
        vt.addWidget(self.vt_btn)
        self.root.addLayout(vt)
        self.summary = rich_label()
        self.root.addWidget(self.summary)
        self.tabs = QTabWidget()
        self.table = make_table([L("Campo", "Field"), L("Valor", "Value")])
        self.strings = QPlainTextEdit()
        self.strings.setReadOnly(True)
        self.tabs.addTab(self.table, L("Información", "Details"))
        self.tabs.addTab(self.strings, L("Cadenas", "Strings"))
        self.root.addWidget(self.tabs, 1)
        self.sha = None

    def browse(self):
        p, _ = QFileDialog.getOpenFileName(self, APP_NAME)
        if p:
            self.path.setText(p)
            self.run()

    def run(self):
        p = self.path.text().strip().strip('"')
        if not os.path.isfile(p):
            return self.show_error(L("Selecciona un archivo válido.", "Select a valid file."))
        self.btn.setEnabled(False)
        set_badge(self.summary, L("Analizando…", "Analyzing…"), CYAN)
        self.run_task(lambda pr, c: lx.analyze_file(p, c), self._done, lambda m: (self.btn.setEnabled(True), self.show_error(m)))

    def _done(self, r):
        self.btn.setEnabled(True)
        self.sha = r["sha256"]
        self.vt_btn.setEnabled(logic.HAS_REQUESTS)
        self.summary.setText(findings_html(r["findings"]))
        fill_table(self.table, [list(x) for x in r["info"]])
        self.strings.setPlainText("\n".join(r["strings"]))

    def vt(self):
        key = self.key.text().strip()
        if not key:
            return self.show_error(L("Introduce tu API key de VirusTotal (se crea gratis en virustotal.com).",
                                     "Enter your VirusTotal API key (free at virustotal.com)."))
        QSettings("CyberWatch", "CybersecurityTool").setValue("vt_key", key)
        sha = self.sha
        self.vt_btn.setEnabled(False)
        self.run_task(lambda p, c: lx.vt_lookup(sha, key), self._vt_done,
                      lambda m: (self.vt_btn.setEnabled(True), self.show_error(m)))

    def _vt_done(self, r):
        self.vt_btn.setEnabled(True)
        if not r["known"]:
            line = f"<span style='color:{YELLOW}'>🟠 VirusTotal: {L('hash desconocido (nunca analizado).', 'unknown hash (never analyzed).')}</span>"
        else:
            st = r["stats"]
            mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
            total = sum(st.values())
            col = RED if mal else YELLOW if sus else GREEN
            line = (f"<span style='color:{col}'><b>VirusTotal: {mal} {L('maliciosos', 'malicious')} · {sus} {L('sospechosos', 'suspicious')} "
                    f"{L('de', 'of')} {total}</b> {r['label'] or ''}</span>")
        self.summary.setText(self.summary.text() + "<br>" + line)


# ═══ Buscador de secretos ════════════════════════════════════════════════════
class SecretsTab(BaseTab):
    NAME = ("Buscador de secretos", "Secrets scanner")

    def build(self):
        self.header(L("BUSCADOR DE SECRETOS EN CÓDIGO", "SECRETS SCANNER"),
                    L("Encuentra claves API, tokens, claves privadas y credenciales en una carpeta de proyecto. Los valores se muestran enmascarados.",
                      "Finds API keys, tokens, private keys and credentials in a project folder. Values are shown masked."))
        self.path = QLineEdit()
        browse = QPushButton(L("Carpeta…", "Folder…"))
        self.btn = QPushButton(L("🔎 BUSCAR", "🔎 SCAN"))
        self.stop = QPushButton(L("■ DETENER", "■ STOP"))
        self.stop.setObjectName("danger")
        self.stop.setEnabled(False)
        csv = QPushButton("CSV")
        browse.clicked.connect(self.browse)
        self.btn.clicked.connect(self.run)
        self.stop.clicked.connect(lambda: self.task and self.task.cancel())
        csv.clicked.connect(lambda: export_csv(self, self.table, "secrets.csv"))
        self.root.addLayout(run_row(self.path, browse, self.btn, self.stop, csv))
        self.progress = QProgressBar()
        self.root.addWidget(self.progress)
        self.summary = QLabel("")
        self.root.addWidget(self.summary)
        self.table = make_table([L("Archivo", "File"), L("Línea", "Line"), L("Tipo", "Type"), L("Severidad", "Severity"), L("Valor", "Value")])
        self.root.addWidget(self.table, 1)
        self.task = None

    def browse(self):
        d = QFileDialog.getExistingDirectory(self, APP_NAME)
        if d:
            self.path.setText(d)

    def run(self):
        d = self.path.text().strip()
        if not os.path.isdir(d):
            return self.show_error(L("Selecciona una carpeta válida.", "Select a valid folder."))
        self.btn.setEnabled(False)
        self.stop.setEnabled(True)
        self.task = self.run_task(lambda p, c: lx.scan_secrets(d, p, c), self._done,
                                  lambda m: (self.btn.setEnabled(True), self.stop.setEnabled(False), self.show_error(m)),
                                  lambda a, b: self.progress.setValue(int(a * 100 / max(b, 1))))

    def _done(self, res):
        rows, nfiles = res
        self.btn.setEnabled(True)
        self.stop.setEnabled(False)
        self.progress.setValue(100)
        sev = {3: L("CRÍTICA", "CRITICAL"), 2: L("ALTA", "HIGH"), 1: L("MEDIA", "MEDIUM")}
        cols = {3: RED, 2: ORANGE, 1: YELLOW}
        fill_table(self.table, [[f, ln, n, sev[l], v] for f, ln, n, l, v in rows], [cols[r[3]] for r in rows])
        set_badge(self.summary, L(f"{len(rows)} hallazgos en {nfiles} archivos", f"{len(rows)} findings in {nfiles} files"),
                  RED if rows else GREEN)


# ═══ Codificación + identificar hash ═════════════════════════════════════════
class EncodeTab(BaseTab):
    NAME = ("Codificador / Hash ID", "Encoder / Hash ID")

    def build(self):
        self.header(L("CODIFICADOR (ESTILO CYBERCHEF) E IDENTIFICADOR DE HASH", "ENCODER (CYBERCHEF-STYLE) & HASH IDENTIFIER"),
                    L("Base64, Hex, URL, HTML, ROT13, binario… con detección automática de capas, e identificación del tipo de hash.",
                      "Base64, Hex, URL, HTML, ROT13, binary… with automatic layer detection, plus hash type identification."))
        self.op = QComboBox()
        self.op.addItems(list(lx.CODECS))
        self.enc = QRadioButton(L("Codificar", "Encode"))
        self.dec = QRadioButton(L("Decodificar", "Decode"))
        self.dec.setChecked(True)
        run = QPushButton(L("▶ EJECUTAR", "▶ RUN"))
        magic = QPushButton(L("✨ Auto-detectar", "✨ Auto-detect"))
        swap = QPushButton("↕")
        swap.setToolTip(L("Usar la salida como entrada", "Use output as input"))
        copy = QPushButton(L("Copiar salida", "Copy output"))
        run.clicked.connect(self.run)
        magic.clicked.connect(self.magic)
        swap.clicked.connect(lambda: (self.inp.setPlainText(self.out.toPlainText()), self.out.clear()))
        copy.clicked.connect(lambda: copy_text(self.out.toPlainText()))
        self.root.addLayout(run_row(self.op, self.enc, self.dec, run, magic, swap, copy))
        self.inp, self.out = QPlainTextEdit(), QPlainTextEdit()
        self.out.setReadOnly(True)
        self.inp.setPlaceholderText(L("Entrada…", "Input…"))
        self.out.setPlaceholderText(L("Salida…", "Output…"))
        sp = QSplitter(Qt.Orientation.Vertical)
        sp.addWidget(self.inp)
        sp.addWidget(self.out)
        self.root.addWidget(sp, 1)
        self.err = QLabel("")
        self.root.addWidget(self.err)
        self.root.addWidget(QLabel(L("Identificar hash", "Identify hash")))
        self.hash_in = QLineEdit()
        self.hash_in.setPlaceholderText(L("Pega un hash (solo identifica el formato, no lo descifra)", "Paste a hash (identifies the format only)"))
        self.hash_in.textChanged.connect(self.ident)
        self.hash_out = QLabel("")
        self.hash_out.setWordWrap(True)
        self.root.addWidget(self.hash_in)
        self.root.addWidget(self.hash_out)

    def run(self):
        fn = lx.CODECS[self.op.currentText()][0 if self.enc.isChecked() else 1]
        try:
            self.out.setPlainText(fn(self.inp.toPlainText()))
            self.err.setText("")
        except Exception as e:  # noqa: BLE001
            set_badge(self.err, L(f"No se pudo procesar: {type(e).__name__}", f"Could not process: {type(e).__name__}"), RED)

    def magic(self):
        chain = lx.auto_decode(self.inp.toPlainText().strip())
        if not chain:
            self.out.setPlainText("")
            return set_badge(self.err, L("No se detectó ninguna codificación conocida.", "No known encoding detected."), YELLOW)
        self.out.setPlainText(chain[-1][1])
        set_badge(self.err, L("Capas: ", "Layers: ") + " → ".join(n for n, _ in chain), GREEN)

    def ident(self):
        r = lx.identify_hash(self.hash_in.text())
        if not self.hash_in.text().strip():
            return self.hash_out.setText("")
        set_badge(self.hash_out, (L("Posible: ", "Possible: ") + " · ".join(r)) if r else L("Formato no reconocido.", "Unrecognized format."),
                  GREEN if r else YELLOW)


# ═══ IOC ═════════════════════════════════════════════════════════════════════
class IocTab(BaseTab):
    NAME = ("Extractor de IOC", "IOC extractor")

    def build(self):
        self.header(L("EXTRACTOR DE INDICADORES DE COMPROMISO", "IOC EXTRACTOR"),
                    L("Pega un informe, log o correo: extrae IPs, URLs, dominios, correos, hashes y CVE (acepta formato defanged hxxp / [.]).",
                      "Paste a report, log or email: extracts IPs, URLs, domains, emails, hashes and CVEs (accepts defanged hxxp / [.])."))
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText(L("Pega aquí el texto…", "Paste text here…"))
        self.text.setMaximumHeight(170)
        self.root.addWidget(self.text)
        run = QPushButton(L("🔍 EXTRAER", "🔍 EXTRACT"))
        load = QPushButton(L("Abrir archivo…", "Open file…"))
        dfg = QPushButton(L("Copiar defanged", "Copy defanged"))
        csv = QPushButton("CSV")
        run.clicked.connect(self.run)
        load.clicked.connect(self.load)
        dfg.clicked.connect(lambda: copy_text("\n".join(lx.defang(self.table.item(r, 1).text()) for r in range(self.table.rowCount())
                                                       if self.table.item(r, 0).text() in ("URL", "IPv4", "Domain"))))
        csv.clicked.connect(lambda: export_csv(self, self.table, "ioc.csv"))
        self.root.addLayout(run_row(run, load, dfg, csv))
        self.summary = QLabel("")
        self.root.addWidget(self.summary)
        self.table = make_table([L("Tipo", "Type"), L("Valor", "Value"), L("Veces", "Count"), L("Nota", "Note")])
        self.root.addWidget(self.table, 1)

    def load(self):
        p, _ = QFileDialog.getOpenFileName(self, APP_NAME)
        if p:
            with open(p, encoding="utf-8", errors="replace") as f:
                self.text.setPlainText(f.read(5_000_000))
            self.run()

    def run(self):
        rows = lx.extract_iocs(self.text.toPlainText())
        fill_table(self.table, [list(r) for r in rows])
        set_badge(self.summary, L(f"{len(rows)} indicadores únicos", f"{len(rows)} unique indicators"), CYAN if rows else GREY)


# ═══ Cabeceras de correo ═════════════════════════════════════════════════════
class MailTab(BaseTab):
    NAME = ("Cabeceras de correo", "Email headers")

    def build(self):
        self.header(L("ANÁLISIS DE CABECERAS DE CORREO", "EMAIL HEADER ANALYZER"),
                    L("Pega las cabeceras completas ('Mostrar original'): verifica SPF/DKIM/DMARC, la ruta de saltos y señales de suplantación. Todo local.",
                      "Paste the full headers ('Show original'): checks SPF/DKIM/DMARC, hop path and spoofing signals. Fully local."))
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText("Received: from ...\nAuthentication-Results: ...\nFrom: ...")
        self.text.setMaximumHeight(170)
        self.root.addWidget(self.text)
        run = QPushButton(L("📧 ANALIZAR", "📧 ANALYZE"))
        run.clicked.connect(self.run)
        self.root.addLayout(run_row(run))
        self.summary = rich_label()
        self.root.addWidget(self.summary)
        self.tabs = QTabWidget()
        self.t_sum = make_table([L("Campo", "Field"), L("Valor", "Value")])
        self.t_hops = make_table(["#", "From", "By", "IP", L("Fecha", "Date")])
        self.tabs.addTab(self.t_sum, L("Resumen", "Summary"))
        self.tabs.addTab(self.t_hops, L("Ruta de saltos", "Hop path"))
        self.root.addWidget(self.tabs, 1)

    def run(self):
        raw = self.text.toPlainText()
        if ":" not in raw:
            return self.show_error(L("Pega las cabeceras del correo.", "Paste the email headers."))
        try:
            r = lx.analyze_mail_headers(raw)
        except Exception as e:  # noqa: BLE001
            return self.show_error(str(e))
        self.summary.setText(findings_html(r["findings"]))
        fill_table(self.t_sum, [list(x) for x in r["summary"]])
        fill_table(self.t_hops, [list(h) for h in r["hops"]])


# ═══ CVE ═════════════════════════════════════════════════════════════════════
class CveTab(BaseTab):
    NAME = ("Vulnerabilidades (CVE)", "Vulnerabilities (CVE)")

    def build(self):
        self.header(L("CONSULTA DE VULNERABILIDADES (NVD + CISA KEV)", "VULNERABILITY LOOKUP (NVD + CISA KEV)"),
                    L("Busca por ID (CVE-2024-3094) o por producto/versión (openssl 3.0). Marca las que CISA confirma como explotadas activamente.",
                      "Search by ID (CVE-2024-3094) or product/version (openssl 3.0). Flags those CISA confirms as actively exploited."))
        if not logic.HAS_REQUESTS:
            return self.root.addWidget(QLabel("pip install requests"))
        self.q = QLineEdit()
        self.q.setPlaceholderText("CVE-2024-3094 · openssl 3.0 · apache log4j")
        self.q.returnPressed.connect(self.run)
        self.btn = QPushButton(L("🔎 BUSCAR", "🔎 SEARCH"))
        self.btn.clicked.connect(self.run)
        self.root.addLayout(run_row(self.q, self.btn))
        self.summary = QLabel("")
        self.root.addWidget(self.summary)
        self.table = make_table(["CVE", "CVSS", L("Severidad", "Severity"), L("Publicado", "Published"), "KEV", L("Descripción", "Description")])
        self.table.itemSelectionChanged.connect(self.show_detail)
        self.root.addWidget(self.table, 3)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.root.addWidget(self.detail, 2)
        self.data = []

    def run(self):
        q = self.q.text().strip()
        if not q:
            return
        self.btn.setEnabled(False)
        set_badge(self.summary, L("Consultando NVD…", "Querying NVD…"), CYAN)
        self.run_task(lambda p, c: lx.cve_search(q), self._done, lambda m: (self.btn.setEnabled(True), set_badge(self.summary, f"❌ {m}", RED)))

    def _done(self, data):
        self.btn.setEnabled(True)
        self.data = data
        col = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": YELLOW, "LOW": GREEN}
        fill_table(self.table, [[d["id"], d["score"] if d["score"] is not None else "—", d["severity"], d["published"],
                                 "⚠ SÍ" if d["kev"] else "", d["desc"][:150]] for d in data], [col.get(d["severity"].upper()) for d in data])
        set_badge(self.summary, L(f"{len(data)} resultados", f"{len(data)} results") +
                  (L(f" · {sum(d['kev'] for d in data)} explotadas activamente", f" · {sum(d['kev'] for d in data)} actively exploited")
                   if any(d["kev"] for d in data) else ""), CYAN)

    def show_detail(self):
        r = self.table.currentRow()
        if 0 <= r < len(self.data):
            d = self.data[r]
            self.detail.setPlainText(f"{d['id']}  ·  CVSS {d['score']} {d['severity']}\n{d['vector']}\n\n{d['desc']}\n\n" + "\n".join(d["refs"]))


# ═══ WHOIS y subdominios ═════════════════════════════════════════════════════
class WhoisTab(BaseTab):
    NAME = ("WHOIS / Subdominios", "WHOIS / Subdomains")

    def build(self):
        self.header(L("WHOIS Y SUBDOMINIOS (RECONOCIMIENTO PASIVO)", "WHOIS & SUBDOMAINS (PASSIVE RECON)"),
                    L("WHOIS directo por el puerto 43 y descubrimiento de subdominios con los registros públicos de Certificate Transparency (crt.sh).",
                      "Direct WHOIS over port 43 and subdomain discovery through public Certificate Transparency logs (crt.sh)."))
        self.q = QLineEdit()
        self.q.setPlaceholderText("example.com / 8.8.8.8")
        self.q.returnPressed.connect(self.do_whois)
        b1 = QPushButton("WHOIS")
        b2 = QPushButton(L("Subdominios", "Subdomains"))
        b1.clicked.connect(self.do_whois)
        b2.clicked.connect(self.do_subs)
        csv = QPushButton("CSV")
        self.root.addLayout(run_row(self.q, b1, b2, csv))
        self.b1, self.b2 = b1, b2
        self.status = QLabel("")
        self.root.addWidget(self.status)
        self.tabs = QTabWidget()
        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.table = make_table([L("Subdominio", "Subdomain"), "IP"])
        self.tabs.addTab(self.out, "WHOIS")
        self.tabs.addTab(self.table, L("Subdominios", "Subdomains"))
        csv.clicked.connect(lambda: export_csv(self, self.table, "subdomains.csv"))
        self.root.addWidget(self.tabs, 1)

    def do_whois(self):
        q = self.q.text().strip()
        if not q:
            return
        self.tabs.setCurrentIndex(0)
        self.b1.setEnabled(False)
        set_badge(self.status, L("Consultando…", "Querying…"), CYAN)
        self.run_task(lambda p, c: lx.whois(q), self._whois, lambda m: (self.b1.setEnabled(True), set_badge(self.status, f"❌ {m}", RED)))

    def _whois(self, text):
        self.b1.setEnabled(True)
        self.status.setText("")
        self.out.setPlainText(text)

    def do_subs(self):
        q = self.q.text().strip()
        if not q or not logic.HAS_REQUESTS:
            return
        self.tabs.setCurrentIndex(1)
        self.b2.setEnabled(False)
        set_badge(self.status, L("Consultando crt.sh y resolviendo…", "Querying crt.sh and resolving…"), CYAN)
        self.run_task(lambda p, c: lx.subdomains(q, p, c), self._subs, lambda m: (self.b2.setEnabled(True), set_badge(self.status, f"❌ {m}", RED)))

    def _subs(self, rows):
        self.b2.setEnabled(True)
        set_badge(self.status, L(f"{len(rows)} subdominios", f"{len(rows)} subdomains"), GREEN)
        fill_table(self.table, [list(r) for r in rows], [None if r[1] != "—" else GREY for r in rows])


# ═══ Borrado seguro ══════════════════════════════════════════════════════════
class ShredTab(BaseTab):
    NAME = ("Borrado seguro", "Secure delete")

    def build(self):
        self.header(L("BORRADO SEGURO DE ARCHIVOS", "SECURE FILE SHREDDER"),
                    L("Sobrescribe el contenido con datos aleatorios antes de eliminar el archivo. En SSD y discos con journaling no se puede garantizar al 100 %: usa cifrado de disco.",
                      "Overwrites content with random data before deleting. Cannot be 100% guaranteed on SSDs/journaling filesystems: use disk encryption."))
        self.files = QListWidget()
        add = QPushButton(L("Añadir archivos…", "Add files…"))
        rem = QPushButton(L("Quitar", "Remove"))
        self.passes = QSpinBox()
        self.passes.setRange(1, 35)
        self.passes.setValue(3)
        self.btn = QPushButton(L("🗑 DESTRUIR", "🗑 SHRED"))
        self.btn.setObjectName("danger")
        add.clicked.connect(self.add)
        rem.clicked.connect(lambda: [self.files.takeItem(self.files.row(i)) for i in self.files.selectedItems()])
        self.btn.clicked.connect(self.run)
        self.root.addLayout(run_row(add, rem, QLabel(L("Pasadas:", "Passes:")), self.passes, self.btn))
        self.root.addWidget(self.files, 1)
        self.progress = QProgressBar()
        self.root.addWidget(self.progress)
        self.status = QLabel("")
        self.root.addWidget(self.status)

    def add(self):
        ps, _ = QFileDialog.getOpenFileNames(self, APP_NAME)
        for p in ps:
            self.files.addItem(p)

    def run(self):
        paths = [self.files.item(i).text() for i in range(self.files.count())]
        if not paths:
            return
        if QMessageBox.question(self, APP_NAME, L(f"Se destruirán {len(paths)} archivo(s) de forma IRREVERSIBLE. ¿Continuar?",
                                                  f"{len(paths)} file(s) will be IRREVERSIBLY destroyed. Continue?")) != QMessageBox.StandardButton.Yes:
            return
        n = self.passes.value()
        self.btn.setEnabled(False)

        def job(progress, cancelled):
            done = 0
            for p in paths:
                lx.shred_file(p, n, progress, cancelled)
                done += 1
            return done
        self.run_task(job, self._done, lambda m: (self.btn.setEnabled(True), set_badge(self.status, f"❌ {m}", RED)),
                      lambda a, b: self.progress.setValue(int(a * 100 / max(b, 1))))

    def _done(self, n):
        self.btn.setEnabled(True)
        self.progress.setValue(100)
        self.files.clear()
        set_badge(self.status, L(f"✅ {n} archivo(s) destruidos", f"✅ {n} file(s) shredded"), GREEN)
