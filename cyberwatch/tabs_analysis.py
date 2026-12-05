"""Pestañas de análisis: logs y calculadora de subredes."""
import ipaddress
import os

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QFileDialog, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit, QPushButton, QSpinBox, QTabWidget,
    QVBoxLayout, QWidget,
)

from . import logic
from .common import CYAN, GREEN, ORANGE, RED, YELLOW, BaseTab, L, fill_table, make_table, metric_box, set_badge


class LogAnalyzerTab(BaseTab):
    NAME = ("Analizador de logs", "Log analyzer")

    def build(self):
        self.header(L("ANALIZADOR DE LOGS", "LOG ANALYZER"),
                    L("Fuerza bruta SSH, ataques web (SQLi, XSS, traversal) y reconocimiento. Todo se procesa localmente.",
                      "SSH brute force, web attacks (SQLi, XSS, traversal) and reconnaissance. All processed locally."))
        row = QHBoxLayout()
        b_open = QPushButton(L("📂 Abrir log…", "📂 Open log…"))
        b_open.clicked.connect(self.open_file)
        b_sample = QPushButton(L("Cargar ejemplo", "Load sample"))
        b_sample.clicked.connect(lambda: self.text.setPlainText(logic.SAMPLE_LOG))
        self.threshold = QSpinBox()
        self.threshold.setRange(3, 50)
        self.threshold.setValue(5)
        b_run = QPushButton(L("📊 ANALIZAR", "📊 ANALYZE"))
        b_run.clicked.connect(self.analyze)
        for w in (b_open, b_sample, QLabel(L("Umbral de fallos por IP", "Failed-attempt threshold per IP")), self.threshold, b_run):
            row.addWidget(w)
        row.addStretch()
        self.root.addLayout(row)
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText(L("Pega aquí auth.log / access.log o ábrelo con el botón…",
                                       "Paste auth.log / access.log here or open it with the button…"))
        self.text.setMaximumHeight(150)
        self.root.addWidget(self.text)
        mrow = QHBoxLayout()
        self.boxes = []
        for cap in (L("SSH FALLIDOS", "FAILED SSH"), L("IPs FUERZA BRUTA", "BRUTE-FORCE IPs"),
                    L("ATAQUES WEB", "WEB ATTACKS"), L("IPs ESCANEANDO", "SCANNING IPs")):
            w, v = metric_box(cap)
            mrow.addWidget(w)
            self.boxes.append(v)
        self.root.addLayout(mrow)
        self.alerts = QLabel("")
        self.alerts.setTextFormat(Qt.TextFormat.RichText)
        self.alerts.setWordWrap(True)
        self.root.addWidget(self.alerts)
        self.tabs = QTabWidget()
        self.t_ips = make_table(["IP", L("Intentos fallidos", "Failed attempts"), L("Acción", "Action")])
        self.t_users = make_table([L("Usuario", "User"), L("Intentos", "Attempts")])
        self.t_att = make_table(["IP", L("Tipo", "Type"), "Request", "Status"])
        self.tabs.addTab(self.t_ips, L("IPs sospechosas", "Suspicious IPs"))
        self.tabs.addTab(self.t_users, L("Usuarios atacados", "Targeted users"))
        self.tabs.addTab(self.t_att, L("Peticiones maliciosas", "Malicious requests"))
        self.root.addWidget(self.tabs, 1)
        b_export = QPushButton(L("⬇ Exportar IPs a bloquear (TXT)", "⬇ Export IPs to block (TXT)"))
        b_export.clicked.connect(self.export_ips)
        self.root.addWidget(b_export, 0, Qt.AlignmentFlag.AlignLeft)
        self.last_ips = []

    def open_file(self):
        p, _ = QFileDialog.getOpenFileName(self, "", "", "Logs (*.log *.txt *);;All (*)")
        if p:
            with open(p, encoding="utf-8", errors="ignore") as f:
                self.text.setPlainText(f.read())

    def analyze(self):
        text, th = self.text.toPlainText(), self.threshold.value()
        if not text.strip():
            return
        self.run_task(lambda p, c: logic.analyze_logs(text, th), self._done, self.show_error)

    def _done(self, r):
        for v, val in zip(self.boxes, (r["ssh_fail_total"], len(r["brute"]), len(r["attacks"]), len(r["scanners"]))):
            v.setText(str(val))
        msgs = [f"<span style='color:{RED}'>🚨 {L(f'{ip} tuvo un acceso exitoso tras múltiples fallos: posible compromiso. Rota credenciales y revisa la sesión.', f'{ip} logged in successfully after many failures: possible compromise. Rotate credentials and review the session.')}</span>"
                for ip in r["compromised"]]
        if not (r["brute"] or r["attacks"] or r["scanners"]):
            msgs.append(f"<span style='color:{GREEN}'>{L('Sin actividad sospechosa con este umbral.', 'No suspicious activity at this threshold.')}</span>")
        self.alerts.setText("<br>".join(msgs))
        self.last_ips = [ip for ip, _ in r["brute"]]
        fill_table(self.t_ips, [[ip, n, L("Bloquear / investigar", "Block / investigate") + (" 🚨" if ip in r["compromised"] else "")]
                                for ip, n in r["brute"]], [RED if ip in r["compromised"] else ORANGE for ip, _ in r["brute"]])
        fill_table(self.t_users, [[u, n] for u, n in r["users"]])
        fill_table(self.t_att, [list(a) for a in r["attacks"]], [RED] * len(r["attacks"]))

    def export_ips(self):
        if not self.last_ips:
            return
        p, _ = QFileDialog.getSaveFileName(self, "", "suspicious_ips.txt", "Text (*.txt)")
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write("\n".join(self.last_ips))


class SubnetTab(BaseTab):
    NAME = ("IP / subred", "IP / subnet")

    def build(self):
        self.header(L("CALCULADORA IP / SUBRED", "IP / SUBNET CALCULATOR"),
                    L("ipaddress · CIDR, rangos, clasificación y división de subredes",
                      "ipaddress · CIDR, ranges, classification and subnet splitting"))
        self.cidr = QLineEdit("192.168.1.0/24")
        self.cidr.textChanged.connect(self.calc)
        self.root.addWidget(self.cidr)
        self.table = make_table([L("Campo", "Field"), L("Valor", "Value")])
        self.table.setMaximumHeight(220)
        self.root.addWidget(self.table)
        row = QHBoxLayout()
        self.ip = QLineEdit()
        self.ip.setPlaceholderText(L("¿Pertenece esta IP a la red?", "Is this IP in the network?"))
        self.ip.textChanged.connect(self.calc)
        self.ip_res = QLabel("")
        self.extra = QSpinBox()
        self.extra.setRange(0, 8)
        self.extra.valueChanged.connect(self.calc)
        for w in (self.ip, self.ip_res, QLabel(L("Dividir (bits extra)", "Split (extra bits)")), self.extra):
            row.addWidget(w, 1 if w is self.ip else 0)
        self.root.addLayout(row)
        self.subs = QPlainTextEdit()
        self.subs.setReadOnly(True)
        self.root.addWidget(self.subs, 1)
        self.calc()

    def calc(self):
        try:
            net, rows = logic.subnet_info(self.cidr.text().strip())
        except ValueError:
            fill_table(self.table, [[L("Entrada inválida", "Invalid input"), ""]], [RED])
            self.subs.clear()
            return
        fill_table(self.table, [list(r) for r in rows])
        ip = self.ip.text().strip()
        if ip:
            try:
                inside = ipaddress.ip_address(ip) in net
                set_badge(self.ip_res, "✅ " + L("Sí", "Yes") if inside else "❌ No", GREEN if inside else RED)
            except ValueError:
                set_badge(self.ip_res, L("IP inválida", "Invalid IP"), RED)
        else:
            self.ip_res.setText("")
        extra = self.extra.value()
        if extra and net.prefixlen + extra <= net.max_prefixlen:
            subs = list(net.subnets(prefixlen_diff=extra))
            self.subs.setPlainText(f"{len(subs)} subredes /{net.prefixlen + extra}\n" + "\n".join(str(s) for s in subs[:256]))
        else:
            self.subs.clear()
