"""Ventana principal: barra lateral de módulos + páginas creadas bajo demanda."""
import sys
from datetime import datetime

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QIcon, QPixmap
from PyQt6.QtWidgets import (
    QApplication, QComboBox, QHBoxLayout, QLabel, QListWidget, QMainWindow, QStackedWidget,
    QStatusBar, QVBoxLayout, QWidget,
)

from . import logic
from .common import APP_NAME, DARK_STYLE, DEVELOPER, L, get_lang, resource_path, set_lang
from .tabs_analysis import LogAnalyzerTab, SubnetTab
from .tabs_secrets import EncryptionTab, HashTab, IntegrityTab, JwtTab, PasswordTab, TotpTab
from .tabs_system import HAS_PSUTIL, NetworkMonitorTab, PortScannerTab, ProcessMonitorTab
from .tabs_tools import (
    AuditTab, AutorunsTab, CveTab, EncodeTab, FileAnalysisTab, IocTab, LanTab, MailTab, SecretsTab, ShredTab, WhoisTab,
)
from .tabs_usb import UsbTab
from .tabs_web import DnsTab, SslTab, UrlTab, WebScannerTab

MODULES = [
    ("🔌", PortScannerTab), ("📡", NetworkMonitorTab), ("🔐", EncryptionTab), ("🔑", PasswordTab),
    ("#️⃣", HashTab), ("🧾", IntegrityTab), ("🌐", WebScannerTab), ("📜", SslTab), ("🧭", DnsTab),
    ("🎫", JwtTab), ("📊", LogAnalyzerTab), ("🎣", UrlTab), ("🧮", SubnetTab), ("⏱️", TotpTab),
    ("🖥️", ProcessMonitorTab),
    ("🛰️", LanTab), ("🛡️", AuditTab), ("🚀", AutorunsTab), ("🦠", FileAnalysisTab), ("🗝️", SecretsTab),
    ("🧰", EncodeTab), ("🎯", IocTab), ("📧", MailTab), ("🐞", CveTab), ("🌍", WhoisTab), ("🗑️", ShredTab), ("💾", UsbTab),
]

NAV_STYLE = """
QListWidget#nav { background:#0b1222; border:none; border-right:1px solid #1e3a5f; padding:6px 0;
    font-size:13px; outline:0; }
QListWidget#nav::item { padding:9px 14px; color:#5a7fa0; border-left:3px solid transparent; }
QListWidget#nav::item:hover { background:#122545; color:#00aadd; }
QListWidget#nav::item:selected { background:#0f2040; color:#00d4ff; border-left:3px solid #00d4ff; }
"""


def load_app_icon():
    icon = QIcon()
    for size in (16, 32, 48, 64, 128, 256):
        icon.addFile(resource_path("assets", f"icon_{size}.png"))
    return icon


class CyberWatchPro(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setMinimumSize(1150, 760)
        self.setWindowIcon(load_app_icon())
        self.setStyleSheet(DARK_STYLE + NAV_STYLE)
        self.pages = {}
        self._build_ui()
        self._start_clock()
        self.retranslate()
        self.nav.setCurrentRow(0)

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        top = QHBoxLayout()
        top.setContentsMargins(14, 8, 14, 8)
        self.banner = QLabel()
        logo = QPixmap(resource_path("assets", "logo.png"))
        if not logo.isNull():
            self.banner.setPixmap(logo.scaledToHeight(104, Qt.TransformationMode.SmoothTransformation))
        else:
            self.banner.setText("🛡️  CYBERSECURITY TOOL")
            self.banner.setStyleSheet("font-size:20px;color:#00d4ff;letter-spacing:4px;")
        self.banner.setToolTip(APP_NAME)
        self.lang_label = QLabel()
        self.lang_label.setStyleSheet("color:#5a7fa0;")
        self.lang = QComboBox()
        self.lang.addItem("Español", "es")
        self.lang.addItem("English", "en")
        self.lang.setFixedWidth(120)
        self.lang.currentIndexChanged.connect(self._lang_changed)
        top.addWidget(self.banner)
        top.addStretch()
        top.addWidget(self.lang_label)
        top.addWidget(self.lang)
        outer.addLayout(top)
        body = QHBoxLayout()
        body.setSpacing(0)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setTextElideMode(Qt.TextElideMode.ElideNone)
        self.nav.setFixedWidth(260)
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.stack = QStackedWidget()
        for _ in MODULES:
            self.stack.addWidget(QWidget())
        self.nav.currentRowChanged.connect(self._select)
        body.addWidget(self.nav)
        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)
        self.footer = QLabel(f"Developed by {DEVELOPER}")
        self.footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.footer.setStyleSheet("color:#5a9fd4;background:#0b1222;border-top:1px solid #1e3a5f;"
                                  "padding:5px;font-size:11px;letter-spacing:2px;")
        outer.addWidget(self.footer)
        self.status = QStatusBar()
        self.setStatusBar(self.status)
        self.clock = QLabel()
        self.status.addPermanentWidget(self.clock)

    def _select(self, row):
        if row < 0:
            return
        if row not in self.pages:  # creación diferida de la pestaña
            tab = MODULES[row][1]()
            old = self.stack.widget(row)
            self.stack.removeWidget(old)
            old.deleteLater()
            self.stack.insertWidget(row, tab)
            self.pages[row] = tab
        self.stack.setCurrentIndex(row)

    def _fit_nav(self):
        """Ancho del menú = texto más largo + relleno + barra de scroll, para que ningún nombre quede con «…»."""
        self.nav.ensurePolished()
        fm = self.nav.fontMetrics()
        widest = max((fm.horizontalAdvance(self.nav.item(i).text()) for i in range(self.nav.count())), default=0)
        self.nav.setFixedWidth(max(225, widest + 14 + 3 + 14 + 16 + 12))

    def showEvent(self, e):
        super().showEvent(e)
        self._fit_nav()  # la fuente del estilo ya está aplicada

    def _lang_changed(self):
        set_lang(self.lang.currentData())
        self.retranslate()

    def retranslate(self):
        current = max(self.nav.currentRow(), 0)
        self.nav.blockSignals(True)
        for tab in self.pages.values():
            tab.shutdown()
        for row in list(self.pages):
            self.stack.removeWidget(self.pages[row])
            self.pages[row].deleteLater()
            self.stack.insertWidget(row, QWidget())
        self.pages.clear()
        self.nav.clear()
        for icon, cls in MODULES:
            self.nav.addItem(f"{icon}  {L(*cls.NAME)}")
        self.nav.blockSignals(False)
        self._fit_nav()
        self.setWindowTitle(L(f"{APP_NAME} — Suite de Ciberseguridad", f"{APP_NAME} — Cybersecurity Suite"))
        self.lang_label.setText(L("Idioma:", "Language:"))
        self.nav.setCurrentRow(current)
        self._select(current)
        libs = [n for n, ok in (("psutil", HAS_PSUTIL), ("cryptography", logic.HAS_CRYPTO),
                                ("requests", logic.HAS_REQUESTS), ("dnspython", logic.HAS_DNS)) if ok]
        self.status.showMessage(L("Librerías: ", "Libraries: ") + " | ".join(f"{n} ✓" for n in libs))

    def _start_clock(self):
        self._timer = QTimer(self)
        self._timer.timeout.connect(lambda: self.clock.setText(f"  🕐 {datetime.now():%Y-%m-%d  %H:%M:%S}  "))
        self._timer.start(1000)

    def closeEvent(self, e):
        for tab in self.pages.values():
            tab.shutdown()
        super().closeEvent(e)


def main():
    if sys.platform == "win32":  # que la barra de tareas use nuestro icono y no el de Python
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ashleidy.archbold.cybersecuritytool")
        except Exception:
            pass
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setWindowIcon(load_app_icon())
    win = CyberWatchPro()
    win.show()
    sys.exit(app.exec())
