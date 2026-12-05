"""Pestaña de puertos USB: detección, estado del almacenamiento, habilitar/bloquear y copia a memorias."""
import os

from PyQt6.QtWidgets import (
    QComboBox, QFileDialog, QHBoxLayout, QLabel, QListWidget, QMessageBox, QProgressBar, QPushButton, QTabWidget, QWidget,
    QVBoxLayout,
)

from . import logic_usb as usb, portctl
from .common import (
    APP_NAME, CYAN, GREEN, GREY, RED, YELLOW, BaseTab, L, export_csv, fill_table, fmt_bytes, make_table, metric_box, set_badge,
)
from .tabs_tools import rich_label, run_row


class UsbTab(BaseTab):
    NAME = ("Puertos USB", "USB ports")

    def build(self):
        self.header(L("PUERTOS USB Y MEMORIAS", "USB PORTS & DRIVES"),
                    L("Detecta controladores, puertos y dispositivos USB, indica si el almacenamiento está bloqueado, permite habilitarlo y copia archivos a una memoria con verificación.",
                      "Detects USB controllers, ports and devices, tells whether storage is blocked, lets you enable it and copies files to a drive with verification."))
        self.root.addWidget(portctl.admin_banner())
        row = QHBoxLayout()
        self.m_state, self.v_state = metric_box(L("ALMACENAMIENTO USB", "USB STORAGE"))
        self.m_write, self.v_write = metric_box(L("ESCRITURA", "WRITING"))
        self.m_ports, self.v_ports = metric_box(L("PUERTOS / DISPOSITIVOS", "PORTS / DEVICES"))
        for m in (self.m_state, self.m_write, self.m_ports):
            row.addWidget(m)
        self.root.addLayout(row)
        self.btn_scan = QPushButton(L("⟳ DETECTAR", "⟳ DETECT"))
        self.btn_on = QPushButton(L("✅ HABILITAR ALMACENAMIENTO USB", "✅ ENABLE USB STORAGE"))
        self.btn_on.setObjectName("success")
        self.btn_off = QPushButton(L("⛔ BLOQUEAR", "⛔ BLOCK"))
        self.btn_off.setObjectName("danger")
        csv = QPushButton("CSV")
        self.btn_scan.clicked.connect(self.detect)
        self.btn_on.clicked.connect(lambda: self.change(True))
        self.btn_off.clicked.connect(lambda: self.change(False))
        csv.clicked.connect(lambda: export_csv(self, self.t_dev, "usb_devices.csv"))
        self.root.addLayout(run_row(self.btn_scan, self.btn_on, self.btn_off, csv))
        self.reasons = rich_label()
        self.root.addWidget(self.reasons)
        self.tabs = QTabWidget()
        self.t_dev = make_table([L("Dispositivo", "Device"), "VID:PID", L("Tipo", "Type"), L("Estado", "Status"), L("Ruta/ID", "Path/ID")])
        self.t_drv = make_table([L("Unidad", "Drive"), L("Montaje", "Mount"), L("Sistema", "Filesystem"), L("Total", "Total"),
                                 L("Libre", "Free"), L("Modo", "Mode")])
        self.tabs.addTab(self.t_dev, L("Puertos y dispositivos", "Ports & devices"))
        self.tabs.addTab(self.t_drv, L("Memorias conectadas", "Connected drives"))
        self.tabs.addTab(self._transfer_page(), L("Copiar a memoria", "Copy to drive"))
        self.root.addWidget(self.tabs, 1)
        self.drives, self.task = [], None
        self.detect()

    # ── Copia a memoria ──────────────────────────────────────────────────
    def _transfer_page(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        self.src = QListWidget()
        add_f, add_d, rem = QPushButton(L("Añadir archivos…", "Add files…")), QPushButton(L("Añadir carpeta…", "Add folder…")), QPushButton(L("Quitar", "Remove"))
        add_f.clicked.connect(self.add_files)
        add_d.clicked.connect(self.add_folder)
        rem.clicked.connect(lambda: [self.src.takeItem(self.src.row(i)) for i in self.src.selectedItems()])
        lay.addLayout(run_row(add_f, add_d, rem))
        lay.addWidget(self.src, 1)
        self.dest = QComboBox()
        self.btn_copy = QPushButton(L("▶ COPIAR Y VERIFICAR", "▶ COPY & VERIFY"))
        self.btn_copy.setObjectName("success")
        self.btn_stop = QPushButton(L("■ DETENER", "■ STOP"))
        self.btn_stop.setObjectName("danger")
        self.btn_stop.setEnabled(False)
        self.btn_copy.clicked.connect(self.copy)
        self.btn_stop.clicked.connect(lambda: self.task and self.task.cancel())
        lay.addLayout(run_row(QLabel(L("Destino:", "Destination:")), self.dest, self.btn_copy, self.btn_stop))
        self.progress = QProgressBar()
        lay.addWidget(self.progress)
        self.copy_status = QLabel("")
        lay.addWidget(self.copy_status)
        self.t_res = make_table([L("Archivo", "File"), L("Tamaño", "Size"), L("Resultado", "Result")])
        lay.addWidget(self.t_res, 1)
        lay.addWidget(QLabel(L("Al terminar, expulsa la memoria desde el sistema antes de desconectarla.", "When finished, eject the drive from the system before unplugging it.")))
        return w

    def add_files(self):
        ps, _ = QFileDialog.getOpenFileNames(self, APP_NAME)
        for p in ps:
            self.src.addItem(p)

    def add_folder(self):
        d = QFileDialog.getExistingDirectory(self, APP_NAME)
        if d:
            self.src.addItem(d)

    def copy(self):
        paths = [self.src.item(i).text() for i in range(self.src.count())]
        idx = self.dest.currentIndex()
        if not paths:
            return self.show_error(L("Añade al menos un archivo o carpeta.", "Add at least one file or folder."))
        if idx < 0 or idx >= len(self.drives):
            return self.show_error(L("No hay ninguna memoria conectada. Conéctala y pulsa Detectar.", "No drive connected. Plug it in and press Detect."))
        drive = self.drives[idx]
        if drive[5] == L("solo lectura", "read-only"):
            return self.show_error(L("La memoria está en solo lectura (¿protección física o de escritura del sistema?).", "The drive is read-only (physical switch or system write protection?)."))
        dest = drive[1]
        self.btn_copy.setEnabled(False)
        self.btn_stop.setEnabled(True)
        set_badge(self.copy_status, L("Copiando y verificando…", "Copying and verifying…"), CYAN)
        self.task = self.run_task(lambda p, c: usb.copy_verified(paths, dest, p, c), self._copied, self._copy_failed,
                                  lambda a, b: self.progress.setValue(int(a * 100 / max(b, 1))))

    def _copy_failed(self, msg):
        self.btn_copy.setEnabled(True)
        self.btn_stop.setEnabled(False)
        set_badge(self.copy_status, "❌ " + msg, RED)

    def _copied(self, results):
        self.btn_copy.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress.setValue(100)
        ok = sum(1 for r in results if r[2])
        fill_table(self.t_res, [[n, fmt_bytes(s), d] for n, s, _, d in results], [None if r[2] else RED for r in results])
        set_badge(self.copy_status, L(f"{ok} de {len(results)} archivos copiados y verificados", f"{ok} of {len(results)} files copied and verified"),
                  GREEN if ok == len(results) and results else YELLOW)

    # ── Detección y cambio de estado ─────────────────────────────────────
    def detect(self):
        self.btn_scan.setEnabled(False)
        set_badge(self.reasons, L("Detectando…", "Detecting…"), CYAN)
        self.run_task(lambda p, c: (usb.usb_state(), usb.list_usb_devices(), usb.removable_drives()), self._detected,
                      lambda m: (self.btn_scan.setEnabled(True), self.show_error(m)))

    def _detected(self, res):
        self.btn_scan.setEnabled(True)
        state, (devs, ports), drives = res
        self.drives = drives
        s = state["storage"]
        set_badge(self.v_state, "—" if s is None else L("HABILITADO", "ENABLED") if s else L("BLOQUEADO", "BLOCKED"),
                  GREY if s is None else GREEN if s else RED)
        w = state["write_protected"]
        set_badge(self.v_write, "—" if w is None else L("SOLO LECTURA", "READ-ONLY") if w else L("PERMITIDA", "ALLOWED"),
                  GREY if w is None else RED if w else GREEN)
        self.v_ports.setText((f"{ports} / " if ports is not None else "") + str(len(devs)))
        lines = [f"<span style='color:{YELLOW}'>🟠 {r}</span>" for r in state["reasons"]]
        if state["managed"]:
            lines.append(f"<span style='color:{YELLOW}'>⚠ " + L("Esta restricción viene de una directiva (GPO/MDM): si el equipo es de una organización, su administrador puede volver a aplicarla y el cambio debe estar autorizado.",
                                                              "This restriction comes from a policy (GPO/MDM): if the device belongs to an organization, its admin may reapply it and the change must be authorized.") + "</span>")
        if not lines:
            lines = [f"<span style='color:{GREEN}'>✅ " + L("No se detectan bloqueos del almacenamiento USB.", "No USB storage blocks detected.") + "</span>"]
        self.reasons.setText("<br>".join(lines))
        fill_table(self.t_dev, [list(d) for d in devs], [RED if ("BLOQUE" in d[3] or "BLOCK" in d[3]) else None for d in devs])
        fill_table(self.t_drv, [[d[0], d[1], d[2], fmt_bytes(d[3]), fmt_bytes(d[4]), d[5]] for d in drives])
        self.tabs.setTabText(1, L(f"Memorias conectadas ({len(drives)})", f"Connected drives ({len(drives)})"))
        self.dest.clear()
        for d in drives:
            self.dest.addItem(f"{d[1]}  ({d[0]} · {fmt_bytes(d[4])} {L('libres', 'free')})")

    def change(self, enable):
        txt = (L("Se va a HABILITAR el almacenamiento USB de este equipo y a permitir la escritura (se modifican el registro/módulos del sistema).",
                 "USB storage on this computer will be ENABLED and writing allowed (registry/system modules are modified).") if enable else
               L("Se va a BLOQUEAR el almacenamiento USB: no podrás usar memorias hasta volver a habilitarlo.",
                 "USB storage will be BLOCKED: you will not be able to use drives until you enable it again."))
        if not portctl.is_admin():
            txt += "\n\n⚠ " + portctl.admin_hint()
        if QMessageBox.question(self, APP_NAME, txt + L("\n\n¿Continuar?", "\n\nContinue?")) != QMessageBox.StandardButton.Yes:
            return
        self.btn_on.setEnabled(False)
        self.btn_off.setEnabled(False)
        self.run_task(lambda p, c: usb.set_usb_storage(enable), self._changed, self._change_failed)

    def _restore_buttons(self):
        self.btn_on.setEnabled(True)
        self.btn_off.setEnabled(True)

    def _change_failed(self, msg):
        self._restore_buttons()
        if "PermissionError" in msg or "Access" in msg or "denied" in msg.lower() or "Permission" in msg:
            msg = L("Acceso denegado. ", "Access denied. ") + portctl.admin_hint()
        self.show_error(msg)

    def _changed(self, results):
        self._restore_buttons()
        QMessageBox.information(self, APP_NAME, "\n".join(("✅ " if ok else "⚠ ") + m for ok, m in results))
        self.detect()
