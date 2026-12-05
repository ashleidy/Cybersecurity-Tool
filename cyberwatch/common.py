"""Idioma, estilo, hilos y utilidades compartidas por todas las pestañas."""
import csv
import os
import sys
from datetime import datetime

from PyQt6.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QApplication, QFileDialog, QHeaderView, QLabel, QMessageBox, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

# ── Recursos (funciona en desarrollo y dentro del .exe de PyInstaller) ─────
def resource_path(*parts):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, *parts)


APP_NAME = "Cybersecurity Tool"
DEVELOPER = "Ashleidy Archbold"


# ── Idioma ──────────────────────────────────────────────────────────────────
_lang = "es"


def set_lang(lang):
    global _lang
    _lang = lang


def get_lang():
    return _lang


def L(es, en):
    return es if _lang == "es" else en


# ── Colores / estilo ────────────────────────────────────────────────────────
GREEN, YELLOW, ORANGE, RED, CYAN, GREY = "#00ff88", "#ffcc00", "#ff8800", "#ff4444", "#00d4ff", "#5a7fa0"

DARK_STYLE = """
QMainWindow, QWidget { background-color:#0a0e1a; color:#e0e6f0;
    font-family:'Consolas','Courier New',monospace; }
QTabWidget::pane { border:1px solid #1e3a5f; background:#0d1220; }
QTabBar::tab { background:#0d1220; color:#5a7fa0; padding:9px 14px; border:1px solid #1e3a5f;
    font-size:12px; }
QTabBar::tab:selected { background:#0f2040; color:#00d4ff; border-bottom:2px solid #00d4ff; }
QTabBar::tab:hover { background:#122545; color:#00aadd; }
QTabBar QToolButton { background:#0f2040; border:1px solid #1e3a5f; }
QPushButton { background:#0f2040; color:#00d4ff; border:1px solid #00d4ff; padding:7px 16px;
    font-size:12px; border-radius:3px; }
QPushButton:hover { background:#00d4ff; color:#0a0e1a; }
QPushButton:pressed { background:#0099bb; }
QPushButton:disabled { border-color:#333; color:#555; background:#111; }
QPushButton#danger { border-color:#ff4444; color:#ff4444; }
QPushButton#danger:hover { background:#ff4444; color:#fff; }
QPushButton#success { border-color:#00ff88; color:#00ff88; }
QPushButton#success:hover { background:#00ff88; color:#0a0e1a; }
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QDoubleSpinBox, QComboBox, QListWidget {
    background:#0d1a2e; color:#00d4ff; border:1px solid #1e3a5f; padding:5px; font-size:12px;
    selection-background-color:#00d4ff; selection-color:#0a0e1a; }
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus { border-color:#00d4ff; }
QComboBox QAbstractItemView { background:#0d1a2e; color:#00d4ff; selection-background-color:#1e3a5f; }
QGroupBox { border:1px solid #1e3a5f; margin-top:10px; padding-top:12px; color:#5a9fd4;
    font-size:11px; }
QGroupBox::title { subcontrol-origin:margin; left:12px; color:#00d4ff; }
QProgressBar { border:1px solid #1e3a5f; background:#0d1220; height:8px; text-align:center;
    color:transparent; }
QProgressBar::chunk { background:#00d4ff; }
QTableWidget { background:#0d1220; color:#b0c8e0; border:1px solid #1e3a5f;
    gridline-color:#1a2a3a; font-size:11px; alternate-background-color:#0f1626; }
QTableWidget::item:selected { background:#1e3a5f; color:#00d4ff; }
QHeaderView::section { background:#0f2040; color:#00d4ff; border:1px solid #1e3a5f; padding:5px;
    font-size:11px; }
QScrollBar:vertical { background:#0d1220; width:10px; border:none; }
QScrollBar::handle:vertical { background:#1e3a5f; border-radius:5px; min-height:20px; }
QScrollBar::handle:vertical:hover { background:#00d4ff; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
QScrollBar:horizontal { background:#0d1220; height:10px; border:none; }
QScrollBar::handle:horizontal { background:#1e3a5f; border-radius:5px; min-width:20px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width:0; }
QLabel { color:#b0c8e0; }
QLabel#title { color:#00d4ff; font-size:18px; font-weight:bold; letter-spacing:2px; }
QLabel#subtitle { color:#5a9fd4; font-size:11px; }
QLabel#metric { color:#00d4ff; font-size:20px; }
QStatusBar { background:#0d1220; color:#5a7fa0; border-top:1px solid #1e3a5f; }
QCheckBox { color:#b0c8e0; }
QCheckBox::indicator { border:1px solid #1e3a5f; background:#0d1220; width:14px; height:14px; }
QCheckBox::indicator:checked { background:#00d4ff; }
QSlider::groove:horizontal { background:#1e3a5f; height:4px; }
QSlider::handle:horizontal { background:#00d4ff; width:14px; height:14px; border-radius:7px;
    margin:-5px 0; }
QToolTip { background:#0f2040; color:#00d4ff; border:1px solid #00d4ff; }
"""


# ── Hilos ───────────────────────────────────────────────────────────────────
class Task(QThread):
    """Ejecuta fn(progress, cancelled) fuera del hilo de la interfaz."""
    progress = pyqtSignal(int, int)
    result = pyqtSignal(object)
    error = pyqtSignal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            self.result.emit(self.fn(lambda a, b: self.progress.emit(a, b), lambda: self._cancel))
        except Exception as e:  # noqa: BLE001
            self.error.emit(f"{type(e).__name__}: {e}")


class BaseTab(QWidget):
    """Pestaña base: construye la UI en build() y se reconstruye al cambiar de idioma."""
    NAME = ("", "")

    def __init__(self):
        super().__init__()
        self._tasks, self._timers = [], []
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(14, 12, 14, 12)
        self.root.setSpacing(8)
        self.build()

    def build(self):
        raise NotImplementedError

    def header(self, title, sub=""):
        lbl = QLabel(title)
        lbl.setObjectName("title")
        self.root.addWidget(lbl)
        if sub:
            s = QLabel(sub)
            s.setObjectName("subtitle")
            s.setWordWrap(True)
            self.root.addWidget(s)

    def run_task(self, fn, on_result, on_error=None, on_progress=None):
        t = Task(fn)
        t.result.connect(on_result)
        t.error.connect(on_error or self.show_error)
        if on_progress:
            t.progress.connect(on_progress)
        t.finished.connect(lambda: self._tasks.remove(t) if t in self._tasks else None)
        self._tasks.append(t)
        t.start()
        return t

    def make_timer(self, ms, slot):
        tm = QTimer(self)
        tm.timeout.connect(slot)
        tm.setInterval(ms)
        self._timers.append(tm)
        return tm

    def show_error(self, msg):
        QMessageBox.warning(self, APP_NAME, msg)

    def shutdown(self):
        for tm in self._timers:
            tm.stop()
        for t in list(self._tasks):
            t.cancel()
            t.wait(3000)


# ── Utilidades de widgets ───────────────────────────────────────────────────
def make_table(headers, stretch_last=True):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setAlternatingRowColors(True)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    t.verticalHeader().setVisible(False)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    t.horizontalHeader().setStretchLastSection(stretch_last)
    return t


def fill_table(table, rows, colors=None):
    """rows: lista de listas; colors: lista opcional (color hex o None) por fila."""
    table.setSortingEnabled(False)
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            item = QTableWidgetItem(str(val))
            if colors and colors[r]:
                item.setForeground(QColor(colors[r]))
            table.setItem(r, c, item)
    table.resizeColumnsToContents()


def set_badge(label, text, color=CYAN):
    label.setText(text)
    label.setStyleSheet(f"color:{color};font-weight:bold;")


def metric_box(caption):
    """Devuelve (widget, label_valor) para mostrar una métrica grande."""
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(8, 4, 8, 4)
    cap = QLabel(caption)
    cap.setObjectName("subtitle")
    val = QLabel("—")
    val.setObjectName("metric")
    lay.addWidget(cap)
    lay.addWidget(val)
    w.setStyleSheet("QWidget{background:#0d1a2e;border:1px solid #1e3a5f;border-radius:4px;}"
                    "QLabel{border:none;background:transparent;}")
    return w, val


def copy_text(text):
    QApplication.clipboard().setText(text)


def export_csv(parent, table, default="export.csv"):
    path, _ = QFileDialog.getSaveFileName(parent, "CSV", default, "CSV (*.csv)")
    if not path:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([table.horizontalHeaderItem(c).text() for c in range(table.columnCount())])
        for r in range(table.rowCount()):
            w.writerow([table.item(r, c).text() if table.item(r, c) else "" for c in range(table.columnCount())])


def fmt_bytes(b):
    for unit in ("B", "KB", "MB", "GB"):
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} TB"


def human_time(seconds):
    if seconds < 1:
        return L("instantáneo", "instant")
    for size, name in ((31557600 * 1000, L("milenios", "millennia")), (31557600, L("años", "years")),
                       (86400, L("días", "days")), (3600, L("horas", "hours")),
                       (60, L("minutos", "minutes")), (1, L("segundos", "seconds"))):
        if seconds >= size:
            v = seconds / size
            return f"{v:,.0f} {name}" if v < 1e12 else L("más que la edad del universo", "longer than the age of the universe")
    return L("instantáneo", "instant")


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
