"""Pestañas de red/web: escáner HTTP, certificados SSL/TLS, DNS y análisis de URLs."""
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox, QHBoxLayout, QLabel, QLineEdit, QProgressBar, QPushButton, QSpinBox,
    QTabWidget,
)

from . import logic
from .common import (
    CYAN, GREEN, GREY, ORANGE, RED, YELLOW, BaseTab, L, export_csv, fill_table, make_table,
    metric_box, set_badge,
)

LEVEL_COLOR = {"ok": GREEN, "warn": YELLOW, "bad": RED, "info": None}
ICON = {"bad": "🔴", "warn": "🟠", "ok": "✅", "info": "ℹ"}


# ═══ Escáner HTTP ═══════════════════════════════════════════════════════════
class WebScannerTab(BaseTab):
    NAME = ("Escáner HTTP", "HTTP scanner")

    def build(self):
        self.header(L("ESCÁNER DE SEGURIDAD HTTP", "HTTP SECURITY SCANNER"),
                    L("requests · cabeceras · cookies · divulgación de información · archivos expuestos",
                      "requests · headers · cookies · information disclosure · exposed files"))
        if not logic.HAS_REQUESTS:
            self.root.addWidget(QLabel(L("Falta requests: pip install requests", "Missing requests: pip install requests")))
            return
        row = QHBoxLayout()
        self.url = QLineEdit("example.com")
        self.url.returnPressed.connect(self.scan)
        self.btn = QPushButton(L("🌐 ESCANEAR", "🌐 SCAN"))
        self.btn.clicked.connect(self.scan)
        row.addWidget(QLabel("URL"))
        row.addWidget(self.url, 1)
        row.addWidget(self.btn)
        self.root.addLayout(row)
        self.probe = QCheckBox(L("Buscar archivos sensibles expuestos (.git, .env, backups…)",
                                 "Look for exposed sensitive files (.git, .env, backups…)"))
        self.root.addWidget(self.probe)
        mrow = QHBoxLayout()
        self.m_status, self.v_status = metric_box("STATUS")
        self.m_time, self.v_time = metric_box(L("TIEMPO", "TIME"))
        self.m_https, self.v_https = metric_box("HTTPS")
        self.m_score, self.v_score = metric_box(L("PUNTUACIÓN", "SCORE"))
        for m in (self.m_status, self.m_time, self.m_https, self.m_score):
            mrow.addWidget(m)
        self.root.addLayout(mrow)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.root.addWidget(self.bar)
        self.verdict = QLabel("")
        self.root.addWidget(self.verdict)
        self.tabs = QTabWidget()
        self.t_head = make_table([L("Cabecera", "Header"), L("Estado", "Status"), L("Puntos", "Points"), L("Detalle", "Detail")])
        self.t_leak = make_table(["Header", L("Valor", "Value"), L("Riesgo", "Risk")])
        self.t_cook = make_table([L("Cookie", "Cookie"), "Secure", "HttpOnly", "SameSite"])
        self.t_file = make_table([L("Archivo expuesto", "Exposed file")])
        for t, n in ((self.t_head, L("Cabeceras", "Headers")), (self.t_leak, L("Divulgación", "Disclosure")),
                     (self.t_cook, "Cookies"), (self.t_file, L("Archivos", "Files"))):
            self.tabs.addTab(t, n)
        self.root.addWidget(self.tabs, 1)

    def scan(self):
        url = self.url.text().strip()
        if not url:
            return
        probe = self.probe.isChecked()
        self.btn.setEnabled(False)
        set_badge(self.verdict, L("Escaneando…", "Scanning…"), CYAN)
        self.run_task(lambda p, c: logic.http_scan(url, probe), self._done, self._failed)

    def _failed(self, msg):
        self.btn.setEnabled(True)
        set_badge(self.verdict, "", RED)
        self.show_error(msg)

    def _done(self, r):
        self.btn.setEnabled(True)
        self.v_status.setText(r["status"])
        self.v_time.setText(f"{r['time']:.2f}s")
        self.v_https.setText("✅" if r["https"] else "❌")
        self.v_score.setText(f"{r['score']}/100")
        s = r["score"]
        color = GREEN if s >= 80 else YELLOW if s >= 50 else RED
        self.bar.setValue(s)
        self.bar.setStyleSheet(f"QProgressBar::chunk{{background:{color};}}")
        set_badge(self.verdict, L("Buena configuración de cabeceras", "Good header configuration") if s >= 80 else
                  L("Seguridad media: mejora las cabeceras", "Medium security: improve headers") if s >= 50 else
                  L("Seguridad baja: faltan cabeceras críticas", "Low security: critical headers missing"), color)
        cmap = {"OK": GREEN, "WEAK": YELLOW, "MISSING": RED}
        fill_table(self.t_head, [list(h) for h in r["headers"]], [cmap[h[1]] for h in r["headers"]])
        fill_table(self.t_leak, [[n, v, L("⚠ Revela versión/tecnología/CORS", "⚠ Reveals version/technology/CORS") if k == "WARN" else "ℹ"]
                                 for n, v, k in r["leaks"]], [YELLOW if k == "WARN" else None for _, _, k in r["leaks"]])
        yn = lambda b: "✅" if b else "❌"  # noqa: E731
        fill_table(self.t_cook, [[n, yn(s_), yn(h_), ss or "❌"] for n, s_, h_, ss in r["cookies"]],
                   [None if (s_ and h_) else YELLOW for _, s_, h_, _ in r["cookies"]])
        if r["probed"]:
            fill_table(self.t_file, [[p] for p in r["exposed"]] or [[L("✅ Ninguno encontrado", "✅ None found")]],
                       [RED] * len(r["exposed"]) or [GREEN])
        else:
            fill_table(self.t_file, [[L("(no se buscó)", "(not checked)")]])


# ═══ SSL/TLS ════════════════════════════════════════════════════════════════
class SslTab(BaseTab):
    NAME = ("SSL/TLS", "SSL/TLS")

    def build(self):
        self.header(L("CERTIFICADOS SSL/TLS", "SSL/TLS CERTIFICATES"),
                    L("ssl · cryptography · caducidad, firma, claves y versiones de protocolo",
                      "ssl · cryptography · expiry, signature, keys and protocol versions"))
        if not logic.HAS_CRYPTO:
            self.root.addWidget(QLabel("pip install cryptography"))
            return
        row = QHBoxLayout()
        self.host = QLineEdit("example.com")
        self.host.returnPressed.connect(self.analyze)
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(443)
        self.btn = QPushButton(L("🔐 ANALIZAR", "🔐 ANALYZE"))
        self.btn.clicked.connect(self.analyze)
        for w, st in ((QLabel("Host"), 0), (self.host, 1), (QLabel(L("Puerto", "Port")), 0), (self.port, 0), (self.btn, 0)):
            row.addWidget(w, st)
        self.root.addLayout(row)
        self.summary = QLabel("")
        self.summary.setTextFormat(Qt.TextFormat.RichText)
        self.summary.setWordWrap(True)
        self.root.addWidget(self.summary)
        self.table = make_table([L("Campo", "Field"), L("Valor", "Value")])
        self.root.addWidget(self.table, 1)

    def analyze(self):
        host, port = self.host.text().strip(), self.port.value()
        if not host:
            return
        self.btn.setEnabled(False)
        set_badge(self.summary, L("Analizando…", "Analyzing…"), CYAN)
        self.run_task(lambda p, c: logic.tls_info(host, port), self._done, self._failed)

    def _failed(self, msg):
        self.btn.setEnabled(True)
        set_badge(self.summary, L(f"❌ No se pudo conectar: {msg}", f"❌ Could not connect: {msg}"), RED)

    def _done(self, r):
        self.btn.setEnabled(True)
        head = (f"<b style='color:{GREEN}'>✅ {L('Certificado válido', 'Valid certificate')}</b>" if r["valid"]
                else f"<b style='color:{RED}'>❌ {L('Certificado NO válido', 'Certificate NOT valid')}</b>")
        lines = [f"<span style='color:{RED if l == 'bad' else YELLOW}'>{ICON[l]} {m}</span>" for l, m in r["findings"]]
        if not r["findings"]:
            lines = [f"<span style='color:{GREEN}'>{L('Sin hallazgos relevantes.', 'No relevant findings.')}</span>"]
        self.summary.setStyleSheet("")
        self.summary.setText(head + "<br>" + "<br>".join(lines))
        colors = [RED if (v == "NO" and k.startswith("TLS 1.2")) else None for k, v in r["fields"]]
        fill_table(self.table, [list(f) for f in r["fields"]], colors)


# ═══ DNS ════════════════════════════════════════════════════════════════════
class DnsTab(BaseTab):
    NAME = ("DNS y correo", "DNS & email")

    def build(self):
        self.header(L("DNS Y SEGURIDAD DE CORREO", "DNS AND EMAIL SECURITY"),
                    L("Resolución, registros, SPF, DMARC, DKIM y CAA (anti-suplantación)",
                      "Resolution, records, SPF, DMARC, DKIM and CAA (anti-spoofing)"))
        row = QHBoxLayout()
        self.domain = QLineEdit("example.com")
        self.domain.returnPressed.connect(self.lookup)
        self.sel = QLineEdit("default,google,selector1,selector2,k1,s1")
        self.sel.setToolTip(L("Selectores DKIM a probar (separados por coma)", "DKIM selectors to try (comma-separated)"))
        self.btn = QPushButton(L("🔎 CONSULTAR", "🔎 LOOKUP"))
        self.btn.clicked.connect(self.lookup)
        row.addWidget(QLabel(L("Dominio", "Domain")))
        row.addWidget(self.domain, 1)
        row.addWidget(QLabel("DKIM"))
        row.addWidget(self.sel, 1)
        row.addWidget(self.btn)
        self.root.addLayout(row)
        if not logic.HAS_DNS:
            note = QLabel(L("Instala dnspython para ver MX, NS, TXT, SPF, DMARC, DKIM y CAA: pip install dnspython",
                            "Install dnspython for MX, NS, TXT, SPF, DMARC, DKIM and CAA: pip install dnspython"))
            set_badge(note, note.text(), YELLOW)
            self.root.addWidget(note)
        self.table = make_table([L("Sección", "Section"), L("Valor", "Value")])
        self.root.addWidget(self.table, 1)

    def lookup(self):
        d = self.domain.text().strip().lower()
        sels = [s.strip() for s in self.sel.text().split(",") if s.strip()]
        if not d:
            return
        self.btn.setEnabled(False)
        self.run_task(lambda p, c: logic.dns_lookup(d, sels), self._done, self._failed)

    def _failed(self, msg):
        self.btn.setEnabled(True)
        self.show_error(msg)

    def _done(self, rows):
        self.btn.setEnabled(True)
        cmap = {"ok": GREEN, "warn": YELLOW, "bad": RED, "info": None}
        fill_table(self.table, [[("✅ " if l == "ok" else "⚠ " if l == "warn" else "❌ " if l == "bad" else "") + s, v]
                                for s, v, l in rows], [cmap[l] for _, _, l in rows])


# ═══ Analizador de URLs ═════════════════════════════════════════════════════
class UrlTab(BaseTab):
    NAME = ("URLs / phishing", "URLs / phishing")

    def build(self):
        self.header(L("ANALIZADOR DE URLs (PHISHING)", "URL ANALYZER (PHISHING)"),
                    L("Heurísticas locales: no se visita ni se contacta la URL.",
                      "Local heuristics: the URL is never visited or contacted."))
        row = QHBoxLayout()
        self.url = QLineEdit("http://secure-login.paypal.com.account-verify.xyz/update?id=1")
        self.url.returnPressed.connect(self.analyze)
        btn = QPushButton(L("🎣 ANALIZAR", "🎣 ANALYZE"))
        btn.clicked.connect(self.analyze)
        row.addWidget(self.url, 1)
        row.addWidget(btn)
        self.root.addLayout(row)
        self.verdict = QLabel("")
        self.verdict.setObjectName("title")
        self.root.addWidget(self.verdict)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.root.addWidget(self.bar)
        self.host = QLabel("")
        self.root.addWidget(self.host)
        self.table = make_table([L("Señal detectada", "Signal detected"), L("Puntos", "Points")])
        self.root.addWidget(self.table, 1)
        note = QLabel(L("Una puntuación baja no garantiza que la URL sea segura.", "A low score does not guarantee the URL is safe."))
        note.setObjectName("subtitle")
        self.root.addWidget(note)
        self.analyze()

    def analyze(self):
        raw = self.url.text().strip()
        if not raw:
            return
        host, score, checks = logic.analyze_url(raw)
        color = RED if score >= 50 else ORANGE if score >= 25 else GREEN
        text = (L("🔴 ALTO RIESGO DE PHISHING", "🔴 HIGH PHISHING RISK") if score >= 50 else
                L("🟠 SOSPECHOSA", "🟠 SUSPICIOUS") if score >= 25 else L("🟢 SIN SEÑALES EVIDENTES", "🟢 NO OBVIOUS SIGNALS"))
        set_badge(self.verdict, f"{text}  ({score}/100)", color)
        self.bar.setValue(score)
        self.bar.setStyleSheet(f"QProgressBar::chunk{{background:{color};}}")
        self.host.setText(f"Host: {host or '—'}")
        fill_table(self.table, [[m, f"+{p}"] for p, m in checks], [color] * len(checks))
