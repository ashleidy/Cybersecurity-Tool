"""Pestañas de sistema: escáner de puertos, monitor de red y monitor de procesos."""
import socket
import time

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QPainter, QPen
from PyQt6.QtWidgets import (
    QTableWidget, QTableWidgetSelectionRange,
    QCheckBox, QComboBox, QDoubleSpinBox, QGridLayout, QGroupBox, QHBoxLayout, QLabel,
    QLineEdit, QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QTabWidget, QWidget,
)

from . import logic, portctl
from .common import (
    CYAN, GREEN, GREY, RED, YELLOW, BaseTab, L, export_csv, fill_table, fmt_bytes, make_table,
    metric_box, set_badge,
)

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


# ═══ Escáner de puertos ═════════════════════════════════════════════════════
class PortScannerTab(BaseTab):
    NAME = ("Puertos", "Ports")

    def build(self):
        self.header(L("ESCÁNER DE PUERTOS", "PORT SCANNER"),
                    L("socket · hilos · detección de servicios y banners", "socket · threads · service and banner detection"))
        box = QGroupBox(L("Objetivo", "Target"))
        g = QGridLayout(box)
        self.host = QLineEdit("127.0.0.1")
        g.addWidget(QLabel("Host / IP"), 0, 0)
        g.addWidget(self.host, 0, 1, 1, 3)
        for i, (name, h) in enumerate((("Localhost", "127.0.0.1"), ("Gateway", "192.168.1.1"), ("DNS Google", "8.8.8.8"))):
            b = QPushButton(name)
            b.clicked.connect(lambda _, h=h: self.host.setText(h))
            g.addWidget(b, 0, 4 + i)
        self.mode = QComboBox()
        self.mode.addItem(L("Servicios comunes", "Common services"), "common")
        self.mode.addItem(L("Rango de puertos", "Port range"), "range")
        self.mode.currentIndexChanged.connect(self._mode_changed)
        self.p1, self.p2 = QSpinBox(), QSpinBox()
        for sp, v in ((self.p1, 1), (self.p2, 1024)):
            sp.setRange(1, 65535)
            sp.setValue(v)
        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(0.2, 3.0)
        self.timeout.setSingleStep(0.1)
        self.timeout.setValue(0.5)
        g.addWidget(QLabel(L("Modo", "Mode")), 1, 0)
        g.addWidget(self.mode, 1, 1)
        g.addWidget(QLabel(L("Desde", "From")), 1, 2)
        g.addWidget(self.p1, 1, 3)
        g.addWidget(QLabel(L("Hasta", "To")), 1, 4)
        g.addWidget(self.p2, 1, 5)
        g.addWidget(QLabel("Timeout (s)"), 1, 6)
        g.addWidget(self.timeout, 1, 7)
        self.root.addWidget(box)
        self._mode_changed()

        row = QHBoxLayout()
        self.btn_start = QPushButton(L("▶ INICIAR ESCANEO", "▶ START SCAN"))
        self.btn_stop = QPushButton(L("■ DETENER", "■ STOP"))
        self.btn_stop.setObjectName("danger")
        self.btn_stop.setEnabled(False)
        self.btn_csv = QPushButton("CSV")
        self.btn_close = QPushButton(L("⛔ CERRAR PUERTO", "⛔ CLOSE PORT"))
        self.btn_close.setObjectName("danger")
        self.btn_close.setEnabled(False)
        self.btn_close.setToolTip(L("Solo para puertos de ESTE equipo: termina el proceso que lo mantiene abierto.",
                                    "Only for ports on THIS machine: terminates the process holding it open."))
        self.btn_close.clicked.connect(self.close_selected)
        self.btn_start.clicked.connect(self.start)
        self.btn_stop.clicked.connect(self.stop)
        self.btn_csv.clicked.connect(lambda: export_csv(self, self.table, "ports.csv"))
        for b in (self.btn_start, self.btn_stop, self.btn_csv, self.btn_close):
            row.addWidget(b)
        row.addStretch()
        self.status = QLabel("")
        row.addWidget(self.status)
        self.root.addLayout(row)
        self.progress = QProgressBar()
        self.root.addWidget(self.progress)
        self.table = make_table([L("Puerto", "Port"), L("Servicio", "Service"), L("Riesgo", "Risk"), "Banner"])
        self.table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.table.itemSelectionChanged.connect(self.explain_selected)
        self.root.addWidget(self.table, 1)
        self.root.addWidget(portctl.admin_banner())
        self.explain = QPlainTextEdit()
        self.explain.setReadOnly(True)
        self.explain.setMaximumHeight(130)
        self.explain.setPlaceholderText(L("Selecciona un puerto para ver qué es y qué riesgo tiene.", "Select a port to see what it is and its risk."))
        self.root.addWidget(self.explain)
        self.task, self.is_local = None, False

    def _selected_ports(self):
        rows = sorted({i.row() for i in self.table.selectedItems()})
        return [int(self.table.item(r, 0).text()) for r in rows]

    def explain_selected(self):
        ports = self._selected_ports()
        self.explain.setPlainText("\n\n".join(portctl.explain_port(p) for p in ports))
        self.btn_close.setEnabled(bool(ports) and self.is_local)

    def close_selected(self):
        targets = [(pid, p) for p in self._selected_ports() for pid in portctl.listeners_for_port(p)]
        if not targets:
            return self.show_error(L("No se encontró ningún proceso local escuchando en ese puerto (¿faltan privilegios?).",
                                     "No local process found listening on that port (missing privileges?)."))
        if portctl.close_ports_interactive(self, targets):
            self.start()  # re-escanea para confirmar el cierre

    def _mode_changed(self):
        custom = self.mode.currentData() == "range"
        self.p1.setEnabled(custom)
        self.p2.setEnabled(custom)

    def start(self):
        host = self.host.text().strip()
        try:
            ip = socket.gethostbyname(host)
        except (socket.gaierror, UnicodeError):
            return self.show_error(L("No se pudo resolver el host.", "Could not resolve host."))
        if self.mode.currentData() == "range":
            if self.p1.value() > self.p2.value():
                return self.show_error(L("Rango inválido.", "Invalid range."))
            ports = list(range(self.p1.value(), self.p2.value() + 1))
        else:
            ports = sorted(logic.COMMON_SERVICES)
        timeout = self.timeout.value()
        local_ips = {"127.0.0.1"}
        if HAS_PSUTIL:
            local_ips |= {a.address for addrs in psutil.net_if_addrs().values() for a in addrs if a.family == socket.AF_INET}
        self.is_local = ip in local_ips or ip.startswith("127.")
        self.ip, self.total = ip, len(ports)
        self.progress.setValue(0)
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        set_badge(self.status, L(f"Escaneando {ip}…", f"Scanning {ip}…"), CYAN)
        self.task = self.run_task(lambda p, c: logic.scan_ports(ip, ports, timeout, p, c), self._done,
                                  self._failed, lambda a, b: self.progress.setValue(int(a * 100 / max(b, 1))))

    def stop(self):
        if self.task:
            self.task.cancel()

    def _failed(self, msg):
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.show_error(msg)

    def _done(self, result):
        found, done = result
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress.setValue(100 if done >= self.total else self.progress.value())
        rows, colors = [], []
        for port, banner in found:
            lvl = logic.PORT_RISK.get(port, 0)
            rows.append([port, logic.COMMON_SERVICES.get(port, "Unknown"), logic.risk_label(lvl), banner])
            colors.append(logic.RISK_COLORS[lvl])
        fill_table(self.table, rows, colors)
        msg = L(f"{len(found)} abiertos de {done} escaneados", f"{len(found)} open of {done} scanned")
        set_badge(self.status, msg, GREEN if not found else YELLOW)


# ═══ Monitor de red ═════════════════════════════════════════════════════════
class SparkChart(QWidget):
    """Gráfico de líneas sencillo (subida / bajada) sin dependencias extra."""

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(120)
        self.up, self.down = [], []

    def push(self, up, down):
        self.up.append(up)
        self.down.append(down)
        del self.up[:-120], self.down[:-120]
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.fillRect(self.rect(), QColor("#0d1220"))
        p.setPen(QPen(QColor("#1a2a3a"), 1))
        for i in range(1, 4):
            y = self.height() * i // 4
            p.drawLine(0, y, self.width(), y)
        top = max(max(self.up, default=0), max(self.down, default=0), 1024)
        for data, color in ((self.down, CYAN), (self.up, GREEN)):
            if len(data) < 2:
                continue
            p.setPen(QPen(QColor(color), 2))
            step = self.width() / 119
            pts = [(self.width() - (len(data) - 1 - i) * step, self.height() - 6 - (v / top) * (self.height() - 12))
                   for i, v in enumerate(data)]
            for a, b in zip(pts, pts[1:]):
                p.drawLine(int(a[0]), int(a[1]), int(b[0]), int(b[1]))
        p.setPen(QColor(GREY))
        p.drawText(6, 14, f"max {fmt_bytes(top)}/s   ■ ↓ {L('bajada', 'down')}  ■ ↑ {L('subida', 'up')}")


class NetworkMonitorTab(BaseTab):
    NAME = ("Red", "Network")

    def build(self):
        self.header(L("MONITOR DE RED", "NETWORK MONITOR"),
                    L("psutil · tráfico en vivo, conexiones y puertos en escucha", "psutil · live traffic, connections and listening ports"))
        if not HAS_PSUTIL:
            self.root.addWidget(QLabel(L("Falta psutil: pip install psutil", "Missing psutil: pip install psutil")))
            return
        row = QHBoxLayout()
        self.m_up, self.v_up = metric_box(L("↑ SUBIDA", "↑ UPLOAD"))
        self.m_down, self.v_down = metric_box(L("↓ BAJADA", "↓ DOWNLOAD"))
        self.m_cpu, self.v_cpu = metric_box("CPU")
        self.m_ram, self.v_ram = metric_box("RAM")
        self.m_sent, self.v_sent = metric_box(L("ENVIADO", "SENT"))
        for m in (self.m_up, self.m_down, self.m_cpu, self.m_ram, self.m_sent):
            row.addWidget(m)
        self.root.addLayout(row)
        self.chart = SparkChart()
        self.root.addWidget(self.chart)
        ctrl = QHBoxLayout()
        self.btn = QPushButton(L("▶ INICIAR MONITOREO", "▶ START MONITORING"))
        self.btn.setObjectName("success")
        self.btn.clicked.connect(self.toggle)
        self.btn_ref = QPushButton(L("⟳ Actualizar conexiones", "⟳ Refresh connections"))
        self.btn_ref.clicked.connect(self.refresh_conns)
        self.btn_close = QPushButton(L("⛔ CERRAR PUERTO SELECCIONADO", "⛔ CLOSE SELECTED PORT"))
        self.btn_close.setObjectName("danger")
        self.btn_close.setEnabled(False)
        self.btn_close.setToolTip(L("Termina el proceso que mantiene abierto el puerto en escucha seleccionado.",
                                    "Terminates the process holding the selected listening port open."))
        self.btn_close.clicked.connect(self.close_selected)
        ctrl.addWidget(self.btn)
        ctrl.addWidget(self.btn_ref)
        ctrl.addWidget(self.btn_close)
        ctrl.addStretch()
        self.note = QLabel("")
        ctrl.addWidget(self.note)
        self.root.addLayout(ctrl)
        self.tabs = QTabWidget()
        self.t_listen = make_table(["PID", L("Proceso", "Process"), L("Dirección", "Address"),
                                    L("Exposición", "Exposure"), L("Riesgo", "Risk")])
        self.t_est = make_table(["PID", L("Proceso", "Process"), L("Local", "Local"), L("Remoto", "Remote")])
        self.tabs.addTab(self.t_listen, L("En escucha", "Listening"))
        self.tabs.addTab(self.t_est, L("Establecidas", "Established"))
        self.root.addWidget(portctl.admin_banner())
        self.t_listen.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.t_listen.itemSelectionChanged.connect(self.explain_selected)
        self.root.addWidget(self.tabs, 3)
        self.explain = QPlainTextEdit()
        self.explain.setReadOnly(True)
        self.explain.setMaximumHeight(150)
        self.explain.setPlaceholderText(L("Selecciona un puerto en escucha para ver qué es, su riesgo y qué proceso lo usa.",
                                          "Select a listening port to see what it is, its risk and which process uses it."))
        self.root.addWidget(self.explain, 1)
        self.listen_meta = {}
        self.timer = self.make_timer(1000, self.tick)
        self.prev, self.ticks = None, 0
        self.refresh_conns()

    def _selected_listeners(self):
        rows = sorted({i.row() for i in self.t_listen.selectedItems()})
        out = []
        for r in rows:
            pid = self.t_listen.item(r, 0).text()
            port = portctl.split_port(self.t_listen.item(r, 2).text())
            exposed = self.t_listen.item(r, 3).text() == L("Todas las interfaces", "All interfaces")
            out.append((pid, port, exposed))
        return out

    def explain_selected(self):
        sel = self._selected_listeners()
        texts = [portctl.explain_port(port, int(pid) if pid.isdigit() else None, exposed) for pid, port, exposed in sel if port]
        self.explain.setPlainText("\n\n".join(texts))
        self.btn_close.setEnabled(bool(sel))

    def close_selected(self):
        if portctl.close_ports_interactive(self, [(pid, port) for pid, port, _ in self._selected_listeners()]):
            self.refresh_conns()

    def toggle(self):
        if self.timer.isActive():
            self.timer.stop()
            self.btn.setText(L("▶ INICIAR MONITOREO", "▶ START MONITORING"))
            self.btn.setObjectName("success")
        else:
            self.prev, self.ticks = None, 0
            self.timer.start()
            self.btn.setText(L("■ DETENER", "■ STOP"))
            self.btn.setObjectName("danger")
        self.btn.setStyleSheet("")
        self.btn.style().unpolish(self.btn)
        self.btn.style().polish(self.btn)

    def tick(self):
        io, now = psutil.net_io_counters(), time.time()
        up = down = 0.0
        if self.prev:
            dt = max(now - self.prev[0], 0.001)
            up, down = max(0, (io.bytes_sent - self.prev[1]) / dt), max(0, (io.bytes_recv - self.prev[2]) / dt)
        self.prev = (now, io.bytes_sent, io.bytes_recv)
        self.v_up.setText(fmt_bytes(up) + "/s")
        self.v_down.setText(fmt_bytes(down) + "/s")
        self.v_cpu.setText(f"{psutil.cpu_percent():.1f}%")
        self.v_ram.setText(f"{psutil.virtual_memory().percent:.1f}%")
        self.v_sent.setText(fmt_bytes(io.bytes_sent))
        self.chart.push(up, down)
        self.ticks += 1
        if self.ticks % 10 == 0:
            self.refresh_conns()

    def refresh_conns(self):
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            set_badge(self.note, L("Permisos insuficientes: ejecuta con privilegios elevados para ver todas las conexiones.",
                                   "Insufficient permissions: run elevated to list all connections."), YELLOW)
            return
        self.note.setText("")
        names = {}

        def pname(pid):
            if not pid:
                return "-"
            if pid not in names:
                try:
                    names[pid] = psutil.Process(pid).name()
                except Exception:
                    names[pid] = "-"
            return names[pid]
        listen, est, lcol = [], [], []
        for c in conns:
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-"
            raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "-"
            if c.status == "LISTEN" and c.laddr:
                exposed = c.laddr.ip in ("0.0.0.0", "::")
                lvl = logic.PORT_RISK.get(c.laddr.port, 0) if exposed else 0
                listen.append([c.pid or "-", pname(c.pid), laddr,
                               L("Todas las interfaces", "All interfaces") if exposed else L("Solo local", "Local only"),
                               logic.risk_label(lvl)])
                lcol.append(logic.RISK_COLORS[lvl] if lvl else None)
            elif c.status == "ESTABLISHED":
                est.append([c.pid or "-", pname(c.pid), laddr, raddr])
        keep = {(self.t_listen.item(i.row(), 0).text(), self.t_listen.item(i.row(), 2).text()) for i in self.t_listen.selectedItems()}
        fill_table(self.t_listen, listen, lcol)
        if keep:
            self.t_listen.blockSignals(True)
            for r, row in enumerate(listen):
                if (str(row[0]), row[2]) in keep:
                    self.t_listen.setRangeSelected(QTableWidgetSelectionRange(r, 0, r, 4), True)
            self.t_listen.blockSignals(False)
        fill_table(self.t_est, est[:300])
        self.tabs.setTabText(0, L(f"En escucha ({len(listen)})", f"Listening ({len(listen)})"))
        self.tabs.setTabText(1, L(f"Establecidas ({len(est)})", f"Established ({len(est)})"))


# ═══ Monitor de procesos ════════════════════════════════════════════════════
class ProcessMonitorTab(BaseTab):
    NAME = ("Procesos", "Processes")

    def build(self):
        self.header(L("MONITOR DE PROCESOS", "PROCESS MONITOR"),
                    L("psutil · detección de herramientas ofensivas y consumo anómalo",
                      "psutil · offensive-tool detection and abnormal resource usage"))
        if not HAS_PSUTIL:
            self.root.addWidget(QLabel(L("Falta psutil: pip install psutil", "Missing psutil: pip install psutil")))
            return
        row = QHBoxLayout()
        self.filter = QLineEdit()
        self.filter.setPlaceholderText(L("Filtrar por nombre…", "Filter by name…"))
        self.filter.textChanged.connect(self.refresh)
        self.auto = QCheckBox(L("Auto-refresh (3 s)", "Auto-refresh (3 s)"))
        self.auto.toggled.connect(lambda on: self.timer.start() if on else self.timer.stop())
        btn = QPushButton(L("⟳ Actualizar", "⟳ Refresh"))
        btn.clicked.connect(self.refresh)
        csv = QPushButton("CSV")
        csv.clicked.connect(lambda: export_csv(self, self.table, "processes.csv"))
        for w in (self.filter, self.auto, btn, csv):
            row.addWidget(w)
        self.root.addLayout(row)
        self.summary = QLabel("")
        self.root.addWidget(self.summary)
        self.table = make_table(["PID", L("Nombre", "Name"), "CPU %", "MEM %", L("Usuario", "User"),
                                 L("Estado", "Status"), L("Alerta", "Alert")])
        self.root.addWidget(self.table, 1)
        self.timer = self.make_timer(3000, self.refresh)
        self.cache = {}
        self.refresh()

    def refresh(self):
        live, rows, colors, flagged = {}, [], [], 0
        needle = self.filter.text().lower()
        for p in psutil.process_iter():
            pp = self.cache.get(p.pid) or p
            live[p.pid] = pp
            try:
                with pp.oneshot():
                    name, cpu, mem, status = pp.name() or "?", pp.cpu_percent(None), pp.memory_percent(), pp.status()
                    try:
                        user = pp.username()
                    except (psutil.AccessDenied, KeyError):
                        user = ""
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            if needle and needle not in name.lower():
                continue
            sus = name.lower().removesuffix(".exe") in logic.SUSPICIOUS
            flagged += sus
            color = RED if sus else (YELLOW if cpu > 80 else None)
            rows.append((cpu, [p.pid, name, f"{cpu:.1f}", f"{mem:.2f}", user, status,
                               L("SOSPECHOSO", "SUSPICIOUS") if sus else ""], color))
        self.cache = live
        rows.sort(key=lambda r: -r[0])
        fill_table(self.table, [r[1] for r in rows[:400]], [r[2] for r in rows[:400]])
        txt = L(f"{len(rows)} procesos", f"{len(rows)} processes")
        if flagged:
            set_badge(self.summary, txt + L(f" · ⚠ {flagged} de herramientas ofensivas/de análisis: verifica que sean legítimos",
                                            f" · ⚠ {flagged} offensive/analysis tools: verify they are legitimate"), RED)
        else:
            set_badge(self.summary, txt, GREY)
