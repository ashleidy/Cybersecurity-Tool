"""Pestañas de secretos: cifrado, contraseñas, hashes, integridad, TOTP y JWT."""
import hashlib
import hmac as hmac_mod
import json
import os
import time
from urllib.parse import quote

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QGroupBox, QHBoxLayout, QLabel, QLineEdit,
    QPlainTextEdit, QProgressBar, QPushButton, QSlider, QSpinBox, QTabWidget, QVBoxLayout, QWidget,
)

from . import logic
from .common import (
    CYAN, GREEN, GREY, ORANGE, RED, YELLOW, BaseTab, L, copy_text, export_csv, fill_table,
    human_time, make_table, now_str, set_badge,
)

LEVEL_COLOR = {"ok": GREEN, "warn": YELLOW, "bad": RED, "info": GREY}


def inner_tabs(parent_layout, *pages):
    tabs = QTabWidget()
    for widget, title in pages:
        tabs.addTab(widget, title)
    parent_layout.addWidget(tabs, 1)
    return tabs


def page(layout_cls=QVBoxLayout):
    w = QWidget()
    lay = layout_cls(w)
    lay.setContentsMargins(10, 10, 10, 10)
    return w, lay


# ═══ Cifrado ════════════════════════════════════════════════════════════════
class EncryptionTab(BaseTab):
    NAME = ("Cifrado", "Encryption")

    def build(self):
        self.header(L("CIFRADO AES-128 (FERNET)", "AES-128 ENCRYPTION (FERNET)"),
                    L("cryptography · Fernet · PBKDF2-SHA256 (600 000 iteraciones, sal aleatoria)",
                      "cryptography · Fernet · PBKDF2-SHA256 (600,000 iterations, random salt)"))
        if not logic.HAS_CRYPTO:
            self.root.addWidget(QLabel(L("Falta cryptography: pip install cryptography", "Missing cryptography: pip install cryptography")))
            return
        box = QGroupBox(L("Clave", "Key"))
        lay = QHBoxLayout(box)
        self.mode = QComboBox()
        self.mode.addItem(L("Clave aleatoria (Fernet)", "Random key (Fernet)"), "key")
        self.mode.addItem("Passphrase", "pass")
        self.mode.currentIndexChanged.connect(self._mode)
        self.key = QLineEdit()
        self.key.setPlaceholderText(L("Clave Fernet en Base64", "Fernet key in Base64"))
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw.setPlaceholderText("Passphrase")
        self.btn_gen = QPushButton(L("⚙ Generar", "⚙ Generate"))
        self.btn_gen.clicked.connect(lambda: self.key.setText(logic.Fernet.generate_key().decode()))
        self.btn_copy = QPushButton(L("Copiar", "Copy"))
        self.btn_copy.clicked.connect(lambda: copy_text(self.key.text()))
        for w in (self.mode, self.key, self.pw, self.btn_gen, self.btn_copy):
            lay.addWidget(w, 1 if w in (self.key, self.pw) else 0)
        self.root.addWidget(box)
        self.warn = QLabel(L("Guarda la clave en un lugar seguro: sin ella no se puede descifrar.",
                             "Store the key somewhere safe: without it nothing can be decrypted."))
        self.warn.setObjectName("subtitle")
        self.root.addWidget(self.warn)

        # texto
        tp, tl = page()
        self.inp = QPlainTextEdit()
        self.inp.setPlaceholderText(L("Texto de entrada…", "Input text…"))
        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        row = QHBoxLayout()
        b1, b2, b3 = QPushButton(L("🔒 Cifrar", "🔒 Encrypt")), QPushButton(L("🔓 Descifrar", "🔓 Decrypt")), QPushButton(L("Copiar salida", "Copy output"))
        b1.clicked.connect(lambda: self.text_op("enc"))
        b2.clicked.connect(lambda: self.text_op("dec"))
        b3.clicked.connect(lambda: copy_text(self.out.toPlainText()))
        for b in (b1, b2, b3):
            row.addWidget(b)
        row.addStretch()
        tl.addWidget(self.inp)
        tl.addLayout(row)
        tl.addWidget(self.out)
        # archivo
        fp, fl = page()
        frow = QHBoxLayout()
        self.path = QLineEdit()
        self.path.setPlaceholderText(L("Ruta del archivo…", "File path…"))
        pick = QPushButton(L("Examinar…", "Browse…"))
        pick.clicked.connect(lambda: self.path.setText(QFileDialog.getOpenFileName(self, "")[0] or self.path.text()))
        frow.addWidget(self.path, 1)
        frow.addWidget(pick)
        fl.addLayout(frow)
        arow = QHBoxLayout()
        f1, f2 = QPushButton(L("🔒 Cifrar archivo", "🔒 Encrypt file")), QPushButton(L("🔓 Descifrar archivo", "🔓 Decrypt file"))
        f1.clicked.connect(lambda: self.file_op("enc"))
        f2.clicked.connect(lambda: self.file_op("dec"))
        arow.addWidget(f1)
        arow.addWidget(f2)
        arow.addStretch()
        fl.addLayout(arow)
        self.fstatus = QLabel("")
        fl.addWidget(self.fstatus)
        fl.addStretch()
        inner_tabs(self.root, (tp, L("Texto", "Text")), (fp, L("Archivo", "File")))
        self._mode()

    def _mode(self):
        key_mode = self.mode.currentData() == "key"
        for w in (self.key, self.btn_gen, self.btn_copy):
            w.setVisible(key_mode)
        self.pw.setVisible(not key_mode)

    def secret(self):
        mode = self.mode.currentData()
        s = (self.key if mode == "key" else self.pw).text().strip()
        if not s:
            self.show_error(L("Introduce o genera una clave.", "Enter or generate a key."))
            return None
        return mode, s

    def text_op(self, op):
        sec = self.secret()
        txt = self.inp.toPlainText()
        if not sec or not txt:
            return
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            fn = logic.encrypt_bytes if op == "enc" else logic.decrypt_bytes
            self.out.setPlainText(fn(txt.encode(), *sec).decode("utf-8", "replace"))
        except Exception:
            self.out.setPlainText(L("❌ Clave incorrecta, formato inválido o datos corruptos.",
                                    "❌ Wrong key, invalid format or corrupted data."))
        finally:
            QApplication.restoreOverrideCursor()

    def file_op(self, op):
        sec = self.secret()
        src = self.path.text().strip()
        if not sec or not os.path.isfile(src):
            return self.show_error(L("Selecciona un archivo válido.", "Select a valid file."))
        default = src + ".enc" if op == "enc" else (src[:-4] if src.endswith(".enc") else src + ".dec")
        dst, _ = QFileDialog.getSaveFileName(self, L("Guardar como", "Save as"), default)
        if not dst:
            return
        fn = logic.encrypt_bytes if op == "enc" else logic.decrypt_bytes

        def job(p, c):
            with open(src, "rb") as f:
                data = f.read()
            with open(dst, "wb") as f:
                f.write(fn(data, *sec))
            return dst
        set_badge(self.fstatus, L("Procesando…", "Processing…"), CYAN)
        self.run_task(job, lambda d: set_badge(self.fstatus, f"✅ {d}", GREEN),
                      lambda e: set_badge(self.fstatus, L("❌ Clave incorrecta o archivo inválido.", "❌ Wrong key or invalid file."), RED))


# ═══ Contraseñas ════════════════════════════════════════════════════════════
class PasswordTab(BaseTab):
    NAME = ("Contraseñas", "Passwords")

    def build(self):
        self.header(L("CONTRASEÑAS", "PASSWORDS"),
                    L("secrets · entropía · verificación de filtraciones (Have I Been Pwned)",
                      "secrets · entropy · breach check (Have I Been Pwned)"))
        # generador
        gp, gl = page()
        row = QHBoxLayout()
        self.length = QSlider(Qt.Orientation.Horizontal)
        self.length.setRange(8, 128)
        self.length.setValue(20)
        self.len_lbl = QLabel("20")
        self.len_lbl.setStyleSheet(f"color:{CYAN};font-size:14px;")
        self.length.valueChanged.connect(lambda v: self.len_lbl.setText(str(v)))
        self.qty = QSpinBox()
        self.qty.setRange(1, 50)
        self.qty.setValue(5)
        for w in (QLabel(L("Longitud", "Length")), self.length, self.len_lbl, QLabel(L("Cantidad", "Quantity")), self.qty):
            row.addWidget(w, 1 if w is self.length else 0)
        gl.addLayout(row)
        crow = QHBoxLayout()
        self.c_up, self.c_lo, self.c_di, self.c_sy, self.c_am = (QCheckBox(t) for t in (
            "A-Z", "a-z", "0-9", L("Símbolos", "Symbols"), L("Sin ambiguos (0O1lI)", "No ambiguous (0O1lI)")))
        for c in (self.c_up, self.c_lo, self.c_di, self.c_sy, self.c_am):
            c.setChecked(True)
            crow.addWidget(c)
        crow.addStretch()
        gl.addLayout(crow)
        brow = QHBoxLayout()
        gen = QPushButton(L("⚡ GENERAR", "⚡ GENERATE"))
        gen.clicked.connect(self.generate)
        cp = QPushButton(L("Copiar seleccionada", "Copy selected"))
        cp.clicked.connect(self.copy_selected)
        brow.addWidget(gen)
        brow.addWidget(cp)
        brow.addStretch()
        gl.addLayout(brow)
        self.gtable = make_table([L("Contraseña", "Password"), L("Longitud", "Length"),
                                  L("Entropía (bits)", "Entropy (bits)"), L("Fortaleza", "Strength")], stretch_last=False)
        self.gtable.cellDoubleClicked.connect(lambda r, c: copy_text(self.gtable.item(r, 0).text()))
        gl.addWidget(self.gtable)
        # analizador
        ap, al = page()
        arow = QHBoxLayout()
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw.setPlaceholderText(L("Contraseña a analizar…", "Password to analyze…"))
        self.pw.textChanged.connect(self.analyze)
        show = QCheckBox(L("Mostrar", "Show"))
        show.toggled.connect(lambda on: self.pw.setEchoMode(QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password))
        arow.addWidget(self.pw, 1)
        arow.addWidget(show)
        al.addLayout(arow)
        self.a_strength, self.a_entropy, self.a_crack = QLabel("—"), QLabel(""), QLabel("")
        for w in (self.a_strength, self.a_entropy, self.a_crack):
            al.addWidget(w)
        self.a_bar = QProgressBar()
        al.addWidget(self.a_bar)
        self.a_issues = QLabel("")
        self.a_issues.setWordWrap(True)
        al.addWidget(self.a_issues)
        hrow = QHBoxLayout()
        self.btn_hibp = QPushButton(L("🔎 Comprobar filtraciones (HIBP)", "🔎 Check breaches (HIBP)"))
        self.btn_hibp.clicked.connect(self.check_hibp)
        hrow.addWidget(self.btn_hibp)
        self.hibp = QLabel("")
        hrow.addWidget(self.hibp, 1)
        al.addLayout(hrow)
        note = QLabel(L("El análisis es local. HIBP solo recibe 5 caracteres del hash SHA-1 (k-anonymity). "
                        "*Tiempo estimado con ataque offline de 10 000 millones de intentos/s.",
                        "Analysis is local. HIBP only receives 5 characters of the SHA-1 hash (k-anonymity). "
                        "*Time estimated for an offline attack at 10 billion guesses/s."))
        note.setObjectName("subtitle")
        note.setWordWrap(True)
        al.addWidget(note)
        al.addStretch()
        inner_tabs(self.root, (gp, L("Generador", "Generator")), (ap, L("Analizador", "Analyzer")))

    def generate(self):
        if not any(c.isChecked() for c in (self.c_up, self.c_lo, self.c_di, self.c_sy)):
            return self.show_error(L("Selecciona al menos un tipo de carácter.", "Select at least one character type."))
        rows, colors = [], []
        for _ in range(self.qty.value()):
            pwd, ent = logic.gen_password(self.length.value(), self.c_up.isChecked(), self.c_lo.isChecked(),
                                          self.c_di.isChecked(), self.c_sy.isChecked(), self.c_am.isChecked())
            color, label = logic.strength(ent)
            rows.append([pwd, len(pwd), f"{ent:.1f}", label])
            colors.append(color)
        fill_table(self.gtable, rows, colors)

    def copy_selected(self):
        r = self.gtable.currentRow()
        if r >= 0:
            copy_text(self.gtable.item(r, 0).text())

    def analyze(self):
        pwd = self.pw.text()
        self.hibp.setText("")
        if not pwd:
            self.a_strength.setText("—")
            self.a_entropy.setText("")
            self.a_crack.setText("")
            self.a_bar.setValue(0)
            self.a_issues.setText("")
            return
        ent, issues = logic.analyze_password(pwd)
        color, label = logic.strength(ent)
        set_badge(self.a_strength, L("Fortaleza: ", "Strength: ") + label, color)
        self.a_entropy.setText(L(f"Entropía estimada: {ent:.0f} bits", f"Estimated entropy: {ent:.0f} bits"))
        self.a_crack.setText(L("Tiempo de cracking*: ", "Cracking time*: ") + human_time((2 ** min(ent, 200)) / 2 / 1e10))
        self.a_bar.setValue(min(100, int(ent / 128 * 100)))
        self.a_bar.setStyleSheet(f"QProgressBar::chunk{{background:{color};}}")
        self.a_issues.setText("<br>".join(f"⚠ {i}" for i in issues) or L("✅ Sin debilidades evidentes.", "✅ No obvious weaknesses."))

    def check_hibp(self):
        pwd = self.pw.text()
        if not pwd:
            return
        if not logic.HAS_REQUESTS:
            return self.show_error("pip install requests")
        set_badge(self.hibp, L("Consultando…", "Checking…"), CYAN)

        def done(n):
            if n:
                set_badge(self.hibp, L(f"⚠ Aparece {n:,} veces en filtraciones. No la uses.", f"⚠ Found {n:,} times in breaches. Do not use it."), RED)
            else:
                set_badge(self.hibp, L("✅ No aparece en filtraciones conocidas.", "✅ Not found in known breaches."), GREEN)
        self.run_task(lambda p, c: logic.hibp_count(pwd), done, lambda e: set_badge(self.hibp, f"HIBP: {e}", YELLOW))


# ═══ Hashes ═════════════════════════════════════════════════════════════════
class HashTab(BaseTab):
    NAME = ("Hashes", "Hashes")

    def build(self):
        self.header(L("ANALIZADOR DE HASHES", "HASH ANALYZER"), "hashlib · hmac · MD5 · SHA-1/2/3 · BLAKE2")
        hp, hl = page()
        self.src = QComboBox()
        self.src.addItem(L("Texto", "Text"), "text")
        self.src.addItem(L("Archivo", "File"), "file")
        self.src.currentIndexChanged.connect(self._src)
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText(L("Texto a hashear…", "Text to hash…"))
        self.text.setMaximumHeight(90)
        self.text.textChanged.connect(self.compute)
        self.frow = QWidget()
        fl = QHBoxLayout(self.frow)
        fl.setContentsMargins(0, 0, 0, 0)
        self.path = QLineEdit()
        pick = QPushButton(L("Examinar…", "Browse…"))
        pick.clicked.connect(self.pick_file)
        fl.addWidget(self.path, 1)
        fl.addWidget(pick)
        hl.addWidget(self.src)
        hl.addWidget(self.text)
        hl.addWidget(self.frow)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        hl.addWidget(self.progress)
        self.table = make_table([L("Algoritmo", "Algorithm"), "Hash", "Bits", L("Estado", "Status")], stretch_last=False)
        self.table.cellDoubleClicked.connect(lambda r, c: copy_text(self.table.item(r, 1).text()))
        hl.addWidget(self.table, 1)
        vrow = QHBoxLayout()
        self.expected = QLineEdit()
        self.expected.setPlaceholderText(L("Verificar contra este hash…", "Verify against this hash…"))
        self.expected.textChanged.connect(self.verify)
        self.vres = QLabel("")
        vrow.addWidget(self.expected, 1)
        vrow.addWidget(self.vres)
        hl.addLayout(vrow)
        hint = QLabel(L("Doble clic en una fila para copiar el hash.", "Double-click a row to copy the hash."))
        hint.setObjectName("subtitle")
        hl.addWidget(hint)
        # hmac
        mp, ml = page()
        self.hkey = QLineEdit()
        self.hkey.setEchoMode(QLineEdit.EchoMode.Password)
        self.hkey.setPlaceholderText(L("Clave secreta…", "Secret key…"))
        self.hmsg = QPlainTextEdit()
        self.hmsg.setPlaceholderText(L("Mensaje…", "Message…"))
        self.halgo = QComboBox()
        self.halgo.addItems(["sha256", "sha384", "sha512", "sha3_256"])
        self.hout = QLineEdit()
        self.hout.setReadOnly(True)
        for w in (self.hkey, self.hmsg, self.halgo, self.hout):
            ml.addWidget(w)
        ml.addStretch()
        for w in (self.hkey, self.hmsg):
            (w.textChanged).connect(self.do_hmac)
        self.halgo.currentIndexChanged.connect(self.do_hmac)
        inner_tabs(self.root, (hp, "Hash"), (mp, "HMAC"))
        self.hashes = {}
        self._src()

    def _src(self):
        is_text = self.src.currentData() == "text"
        self.text.setVisible(is_text)
        self.frow.setVisible(not is_text)

    def pick_file(self):
        p, _ = QFileDialog.getOpenFileName(self, "")
        if not p:
            return
        self.path.setText(p)
        self.progress.show()
        self.run_task(lambda pr, c: logic.hash_file_all(p, c), self._show, lambda e: (self.progress.hide(), self.show_error(e)))

    def compute(self):
        data = self.text.toPlainText().encode()
        self._show(logic.hash_all(data) if data else {})

    def _show(self, hashes):
        self.progress.hide()
        self.hashes = hashes
        rows, colors = [], []
        for n, h in hashes.items():
            weak = n in ("MD5", "SHA-1")
            rows.append([n, h, len(h) * 4, L("⚠ Débil (colisiones)", "⚠ Weak (collisions)") if weak else "✅"])
            colors.append(YELLOW if weak else None)
        fill_table(self.table, rows, colors)
        self.verify()

    def verify(self):
        exp = self.expected.text().strip().lower()
        if not exp or not self.hashes:
            self.vres.setText("")
            return
        hit = [n for n, h in self.hashes.items() if hmac_mod.compare_digest(h, exp)]
        if hit:
            set_badge(self.vres, L(f"✅ Coincide ({', '.join(hit)})", f"✅ Match ({', '.join(hit)})"), GREEN)
        else:
            set_badge(self.vres, L("❌ No coincide", "❌ No match"), RED)

    def do_hmac(self):
        k, m = self.hkey.text(), self.hmsg.toPlainText()
        self.hout.setText(hmac_mod.new(k.encode(), m.encode(), self.halgo.currentText()).hexdigest() if k and m else "")


# ═══ Integridad ═════════════════════════════════════════════════════════════
class IntegrityTab(BaseTab):
    NAME = ("Integridad", "Integrity")

    def build(self):
        self.header(L("INTEGRIDAD DE ARCHIVOS", "FILE INTEGRITY"),
                    L("Línea base SHA-256 de una carpeta y detección de cambios.",
                      "SHA-256 baseline of a folder and change detection."))
        row = QHBoxLayout()
        self.folder = QLineEdit()
        self.folder.setPlaceholderText(L("Carpeta a vigilar…", "Folder to watch…"))
        pick = QPushButton(L("Examinar…", "Browse…"))
        pick.clicked.connect(lambda: self.folder.setText(QFileDialog.getExistingDirectory(self) or self.folder.text()))
        row.addWidget(self.folder, 1)
        row.addWidget(pick)
        self.root.addLayout(row)
        brow = QHBoxLayout()
        self.b_create = QPushButton(L("Crear línea base", "Create baseline"))
        self.b_save = QPushButton(L("Guardar JSON", "Save JSON"))
        self.b_verify = QPushButton(L("Verificar con línea base…", "Verify against baseline…"))
        self.b_save.setEnabled(False)
        self.b_create.clicked.connect(self.create)
        self.b_save.clicked.connect(self.save)
        self.b_verify.clicked.connect(self.verify)
        for b in (self.b_create, self.b_save, self.b_verify):
            brow.addWidget(b)
        brow.addStretch()
        self.status = QLabel("")
        brow.addWidget(self.status)
        self.root.addLayout(brow)
        self.progress = QProgressBar()
        self.root.addWidget(self.progress)
        self.table = make_table([L("Estado", "Status"), L("Archivo", "File"), "SHA-256"])
        self.root.addWidget(self.table, 1)
        self.baseline = None

    def _scan(self, root, done):
        self.progress.setValue(0)
        set_badge(self.status, L("Calculando hashes…", "Hashing…"), CYAN)
        self.run_task(lambda p, c: logic.scan_folder(root, p, c), done, self.show_error,
                      lambda a, b: self.progress.setValue(int(a * 100 / max(b, 1))))

    def create(self):
        root = self.folder.text().strip()
        if not os.path.isdir(root):
            return self.show_error(L("Selecciona una carpeta válida.", "Select a valid folder."))

        def done(files):
            self.baseline = {"created": now_str(), "root": root, "sha256": files}
            fill_table(self.table, [["OK", n, h] for n, h in sorted(files.items())])
            self.b_save.setEnabled(True)
            self.progress.setValue(100)
            set_badge(self.status, L(f"{len(files)} archivos", f"{len(files)} files"), GREEN)
        self._scan(root, done)

    def save(self):
        p, _ = QFileDialog.getSaveFileName(self, "", "baseline.json", "JSON (*.json)")
        if p and self.baseline:
            with open(p, "w", encoding="utf-8") as f:
                json.dump(self.baseline, f, indent=2)

    def verify(self):
        p, _ = QFileDialog.getOpenFileName(self, "", "", "JSON (*.json)")
        if not p:
            return
        try:
            with open(p, encoding="utf-8") as f:
                base = json.load(f)
            old, root = base["sha256"], self.folder.text().strip() or base.get("root", "")
        except Exception:
            return self.show_error(L("Línea base inválida.", "Invalid baseline."))
        if not os.path.isdir(root):
            return self.show_error(L("Selecciona la carpeta a verificar.", "Select the folder to verify."))

        def done(now):
            rows, colors, bad = [], [], 0
            for n in sorted(set(old) | set(now)):
                if n not in now:
                    st, col = L("AUSENTE", "MISSING"), YELLOW
                elif n not in old:
                    st, col = L("NUEVO", "NEW"), YELLOW
                elif now[n] != old[n]:
                    st, col = L("MODIFICADO", "MODIFIED"), RED
                else:
                    continue
                bad += 1
                rows.append([st, n, now.get(n, "—")])
                colors.append(col)
            fill_table(self.table, rows, colors)
            self.progress.setValue(100)
            if bad:
                set_badge(self.status, L(f"⚠ {bad} diferencias", f"⚠ {bad} differences"), RED)
            else:
                set_badge(self.status, L("✅ Todo coincide con la línea base", "✅ Everything matches the baseline"), GREEN)
        self._scan(root, done)


# ═══ TOTP ═══════════════════════════════════════════════════════════════════
class TotpTab(BaseTab):
    NAME = ("TOTP (2FA)", "TOTP (2FA)")

    def build(self):
        self.header(L("GENERADOR TOTP (2FA)", "TOTP GENERATOR (2FA)"),
                    L("RFC 6238 · compatible con Google Authenticator, Authy y 1Password",
                      "RFC 6238 · compatible with Google Authenticator, Authy and 1Password"))
        row = QHBoxLayout()
        self.secret = QLineEdit()
        self.secret.setPlaceholderText(L("Secreto Base32…", "Base32 secret…"))
        gen = QPushButton(L("⚙ Generar", "⚙ Generate"))
        gen.clicked.connect(lambda: self.secret.setText(logic.new_totp_secret()))
        row.addWidget(self.secret, 1)
        row.addWidget(gen)
        self.root.addLayout(row)
        self.account = QLineEdit("CyberWatch:usuario")
        self.root.addWidget(self.account)
        self.code = QLabel("——————")
        self.code.setStyleSheet(f"color:{CYAN};font-size:44px;letter-spacing:10px;padding:10px;")
        self.code.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.root.addWidget(self.code)
        self.bar = QProgressBar()
        self.bar.setRange(0, 30)
        self.root.addWidget(self.bar)
        self.uri = QLineEdit()
        self.uri.setReadOnly(True)
        self.root.addWidget(QLabel("otpauth URI"))
        self.root.addWidget(self.uri)
        vrow = QHBoxLayout()
        self.check = QLineEdit()
        self.check.setMaxLength(6)
        self.check.setPlaceholderText(L("Verificar un código (±1 ventana)…", "Verify a code (±1 window)…"))
        self.vres = QLabel("")
        vrow.addWidget(self.check, 1)
        vrow.addWidget(self.vres)
        self.root.addLayout(vrow)
        self.root.addStretch()
        self.secret.textChanged.connect(self.tick)
        self.account.textChanged.connect(self.tick)
        self.check.textChanged.connect(self.tick)
        self.make_timer(1000, self.tick).start()
        self.tick()

    def tick(self):
        s = self.secret.text().strip()
        if not s:
            self.code.setText("——————")
            self.uri.setText("")
            self.vres.setText("")
            self.bar.setValue(0)
            return
        try:
            now = time.time()
            self.code.setText(logic.totp(s, now))
        except Exception:
            self.code.setText(L("Secreto inválido", "Invalid secret"))
            return
        self.bar.setValue(30 - int(now) % 30)
        label = self.account.text().partition(":")[0]
        self.uri.setText(f"otpauth://totp/{quote(self.account.text(), safe=':@')}?secret={s.replace(' ', '')}&issuer={quote(label)}")
        c = self.check.text()
        if c:
            ok = any(hmac_mod.compare_digest(c, logic.totp(s, now + d * 30)) for d in (-1, 0, 1))
            set_badge(self.vres, "✅" if ok else "❌", GREEN if ok else RED)
        else:
            self.vres.setText("")


# ═══ JWT ════════════════════════════════════════════════════════════════════
class JwtTab(BaseTab):
    NAME = ("JWT", "JWT")

    def build(self):
        self.header(L("DECODIFICADOR JWT", "JWT DECODER"),
                    L("Inspección local, banderas de riesgo y verificación HMAC. El token no sale de tu equipo.",
                      "Local inspection, risk flags and HMAC verification. The token never leaves your machine."))
        self.token = QPlainTextEdit()
        self.token.setPlaceholderText("eyJhbGciOi…")
        self.token.setMaximumHeight(100)
        self.token.textChanged.connect(self.decode)
        self.root.addWidget(self.token)
        row = QHBoxLayout()
        self.h_view, self.p_view = QPlainTextEdit(), QPlainTextEdit()
        for v, t in ((self.h_view, "Header"), (self.p_view, "Payload")):
            v.setReadOnly(True)
            col = QVBoxLayout()
            col.addWidget(QLabel(t))
            col.addWidget(v)
            row.addLayout(col)
        self.root.addLayout(row, 1)
        self.findings = QLabel("")
        self.findings.setWordWrap(True)
        self.findings.setTextFormat(Qt.TextFormat.RichText)
        self.root.addWidget(self.findings)
        vrow = QHBoxLayout()
        self.secret = QLineEdit()
        self.secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.secret.setPlaceholderText(L("Secreto para verificar la firma (HS256/384/512)…", "Secret to verify signature (HS256/384/512)…"))
        self.secret.textChanged.connect(self.verify)
        self.vres = QLabel("")
        vrow.addWidget(self.secret, 1)
        vrow.addWidget(self.vres)
        self.root.addLayout(vrow)
        self.parts, self.alg = None, ""

    def decode(self):
        t = self.token.toPlainText().strip()
        self.parts = None
        self.vres.setText("")
        if not t:
            for w in (self.h_view, self.p_view):
                w.clear()
            self.findings.setText("")
            return
        try:
            header, payload, parts, alg, findings = logic.jwt_decode(t)
        except Exception as e:
            self.findings.setText(f"<span style='color:{RED}'>{L('No se pudo decodificar', 'Could not decode')}: {e}</span>")
            return
        self.parts, self.alg = parts, alg
        self.h_view.setPlainText(json.dumps(header, indent=2, ensure_ascii=False))
        self.p_view.setPlainText(json.dumps(payload, indent=2, ensure_ascii=False))
        icons = {"ok": "✅", "warn": "⚠", "bad": "🔴", "info": "ℹ"}
        self.findings.setText("<br>".join(f"<span style='color:{LEVEL_COLOR[l]}'>{icons[l]} {m}</span>" for l, m in findings))
        self.verify()

    def verify(self):
        s = self.secret.text()
        if not (self.parts and s and self.alg in logic.JWT_HMAC):
            self.vres.setText("")
            return
        ok = logic.jwt_verify(self.parts, self.alg, s)
        set_badge(self.vres, L("✅ Firma válida", "✅ Valid signature") if ok else L("❌ Firma inválida", "❌ Invalid signature"),
                  GREEN if ok else RED)
