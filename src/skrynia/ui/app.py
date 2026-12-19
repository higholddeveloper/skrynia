"""Desktop UI (PySide6). The UI never touches crypto: it only calls Vault."""
from __future__ import annotations

import os
import sys
import time

from PySide6.QtCore import QEvent, QObject, QSize, Qt, QTimer
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout,
    QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMessageBox, QPlainTextEdit,
    QMenu, QPushButton, QSpinBox, QSplitter, QToolBar, QToolButton, QVBoxLayout, QWidget,
)

from .. import config, generator, importers, keyfile, totp
from ..crypto import KdfParams
from ..vault import HIDDEN_FIELDS, Vault, VaultError
from .clipboard import SecretClipboard
from .icons import icon

try:
    from zxcvbn import zxcvbn
except ImportError:  # strength meter degrades to length only
    zxcvbn = None

# field name -> label, per item type: (key, label, hidden, multiline)
SCHEMA = {
    "login": [("username", "Логин", False, False), ("password", "Пароль", True, False),
              ("urls", "Адреса (через запятую)", False, False), ("totp_secret", "TOTP-секрет", True, False)],
    "card": [("cardholder", "Владелец", False, False), ("number", "Номер", True, False),
             ("exp_month", "Месяц", False, False), ("exp_year", "Год", False, False),
             ("cvv", "CVV/CVC", True, False), ("pin", "PIN", True, False),
             ("brand", "Система", False, False), ("bank", "Банк", False, False)],
    "secret": [("kind", "Вид (pin/recovery/seed)", False, False), ("value", "Значение", True, False)],
    "note": [("body", "Текст", False, True)],
}
TYPE_NAMES = {"login": "Учётная запись", "card": "Банковская карта", "secret": "Секретный код", "note": "Заметка"}
REPROMPT = {"cvv", "pin"}


def strength(pw: str) -> tuple[int, str]:
    if zxcvbn is None:
        return (min(4, len(pw) // 8), "")
    r = zxcvbn(pw[:72])
    return r["score"], r["feedback"].get("warning", "")


class IdleFilter(QObject):
    """Resets the idle clock on any user input."""
    def __init__(self, on_activity):
        super().__init__()
        self._cb = on_activity

    def eventFilter(self, obj, ev):
        if ev.type() in (QEvent.MouseMove, QEvent.MouseButtonPress, QEvent.KeyPress, QEvent.Wheel):
            self._cb()
        return False


class PasswordField(QWidget):
    def __init__(self, with_strength=False):
        super().__init__()
        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.Password)
        eye = QPushButton(); eye.setIcon(icon("show")); eye.setCheckable(True); eye.setFixedWidth(34)
        eye.setToolTip("Показать / скрыть пароль")
        def toggle(on):
            self.edit.setEchoMode(QLineEdit.Normal if on else QLineEdit.Password)
            eye.setIcon(icon("hide" if on else "show"))
        eye.toggled.connect(toggle)
        lay = QHBoxLayout(self); lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.edit); lay.addWidget(eye)
        self.meter = QLabel("") if with_strength else None
        if self.meter:
            self.edit.textChanged.connect(self._upd)

    def _upd(self, text):
        score, warn = strength(text)
        names = ["очень слабый", "слабый", "средний", "хороший", "сильный"]
        self.meter.setText(f"Надёжность: {names[score]}" + (f" ({warn})" if warn else ""))

    def text(self):
        return self.edit.text()


class PathEdit(QLineEdit):
    """Line edit for a file path: widens to show the whole path and scrolls to its start (drive letter)."""
    MIN_W = 360

    def __init__(self, text=""):
        super().__init__()
        self.setText(text)
        self.editingFinished.connect(lambda: (self._fit(), self.setToolTip(self.text())))

    def setText(self, text):
        super().setText(text)
        self.setToolTip(text)
        self._fit()
        self.home(False)  # show "D:/..." rather than the tail of a long path
        win = self.window()
        if win is not self and win.isVisible():
            win.adjustSize()

    def _fit(self):
        screen = self.screen()
        max_w = int(screen.availableGeometry().width() * 0.6) if screen else 1000
        need = self.fontMetrics().horizontalAdvance(self.text()) + 24
        self.setMinimumWidth(max(self.MIN_W, min(need, max_w)))


class CreateDialog(QDialog):
    def __init__(self, parent=None, weak=False):
        super().__init__(parent)
        self.setWindowTitle("Новое хранилище")
        self.weak = weak
        self.path = PathEdit(); self.kf = PathEdit()
        pb = QPushButton(icon("folder"), "Обзор…"); pb.clicked.connect(self._pick_path)
        kb = QPushButton(icon("credentials"), "Создать keyfile…"); kb.clicked.connect(self._make_kf)
        kb2 = QPushButton(icon("folder"), "Выбрать…"); kb2.clicked.connect(self._pick_kf)
        self.pw = PasswordField(True); self.pw2 = PasswordField()
        self.rec = QCheckBox("Создать код восстановления"); self.rec.setChecked(True)
        form = QFormLayout()
        r1 = QHBoxLayout(); r1.addWidget(self.path); r1.addWidget(pb)
        r2 = QHBoxLayout(); r2.addWidget(self.kf); r2.addWidget(kb); r2.addWidget(kb2)
        form.addRow("Файл хранилища", r1); form.addRow("Keyfile", r2)
        form.addRow("Мастер-пароль", self.pw); form.addRow("", self.pw.meter)
        form.addRow("Повтор", self.pw2); form.addRow("", self.rec)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        lay = QVBoxLayout(self); lay.addLayout(form)
        note = QLabel("Без keyfile и пароля данные не открыть. Сделайте копию keyfile отдельно от базы.")
        note.setWordWrap(True); lay.addWidget(note); lay.addWidget(bb)
        self.result_code = None
        self.vault = None

    def _pick_path(self):
        p, _ = QFileDialog.getSaveFileName(self, "Файл хранилища", "vault.skr", "Skrynia (*.skr)")
        if p: self.path.setText(p)

    def _pick_kf(self):
        p, _ = QFileDialog.getOpenFileName(self, "Keyfile", "", "Keyfile (*.skrk);;Все файлы (*)")
        if p: self.kf.setText(p)

    def _make_kf(self):
        p, _ = QFileDialog.getSaveFileName(self, "Сохранить keyfile", "vault.skrk", "Keyfile (*.skrk)")
        if not p: return
        try:
            keyfile.write(p, keyfile.generate())
        except OSError as e:
            QMessageBox.warning(self, "Keyfile", str(e)); return
        self.kf.setText(p)
        QMessageBox.information(self, "Резервная копия keyfile",
                                "Keyfile создан. Запишите его запасную копию (HEX) и храните отдельно:\n\n"
                                + keyfile.to_hex(keyfile.read(p)))

    def _ok(self):
        try:
            if self.pw.text() != self.pw2.text():
                raise VaultError("пароли не совпадают")
            if strength(self.pw.text())[0] < 3 and not self.weak:
                raise VaultError("пароль слишком слабый (нужна оценка не ниже «хороший»)")
            kf = keyfile.read(self.kf.text())
            params = KdfParams(64, 1, 1) if self.weak else KdfParams()
            self.vault, self.result_code = Vault.create(self.path.text(), self.pw.text(), kf, params=params,
                                                        recovery=self.rec.isChecked(), allow_weak=self.weak)
            self.keyfile_bytes = kf
        except (VaultError, keyfile.KeyfileError, OSError, ValueError) as e:
            QMessageBox.warning(self, "Не удалось создать", str(e)); return
        self.accept()


class UnlockDialog(QDialog):
    def __init__(self, parent=None, weak=False, last_path="", last_kf="", remember=False):
        super().__init__(parent)
        self.setWindowTitle("Skrynia: разблокировка")
        self.weak = weak
        self.path = PathEdit(last_path); self.kf = PathEdit(last_kf); self.pw = PasswordField()
        pb = QPushButton(icon("folder"), "Обзор…"); pb.clicked.connect(lambda: self._pick(self.path, "Skrynia (*.skr)"))
        kb = QPushButton(icon("folder"), "Обзор…"); kb.clicked.connect(lambda: self._pick(self.kf, "Keyfile (*.skrk);;Все файлы (*)"))
        form = QFormLayout()
        r1 = QHBoxLayout(); r1.addWidget(self.path); r1.addWidget(pb)
        r2 = QHBoxLayout(); r2.addWidget(self.kf); r2.addWidget(kb)
        form.addRow("Хранилище", r1); form.addRow("Keyfile", r2); form.addRow("Мастер-пароль", self.pw)
        self.remember = QCheckBox("Запомнить пути к хранилищу и keyfile")
        self.remember.setToolTip("Пути сохраняются в " + str(config.config_path()) + ".\n"
                                 "Пароль и содержимое keyfile туда не пишутся.")
        self.remember.setChecked(remember)
        self.remember.toggled.connect(self._remember_toggled)
        form.addRow("", self.remember)
        self.err = QLabel(""); self.err.setStyleSheet("color:#b00020")
        ok = QPushButton("Открыть"); ok.setDefault(True); ok.clicked.connect(self._open)
        new = QPushButton("Создать новое…"); new.clicked.connect(self._new)
        rec = QPushButton("Код восстановления…"); rec.clicked.connect(self._recover)
        btns = QHBoxLayout(); btns.addWidget(new); btns.addWidget(rec); btns.addStretch(); btns.addWidget(ok)
        lay = QVBoxLayout(self); lay.addLayout(form); lay.addWidget(self.err); lay.addLayout(btns)
        self.vault = None; self.keyfile_bytes = b""
        if not last_path: self.path.setFocus()
        elif not last_kf: self.kf.setFocus()
        else: self.pw.edit.setFocus()

    def _pick(self, edit, filt):
        start = os.path.dirname(edit.text()) if edit.text() else ""
        p, _ = QFileDialog.getOpenFileName(self, "Выбор файла", start, filt)
        if p: edit.setText(p)

    def _remember_toggled(self, on):
        if not on:  # unchecked: forget saved paths right away
            self._persist()

    def _persist(self):
        try:
            config.remember_paths(self.remember.isChecked(), self.path.text(), self.kf.text())
        except OSError:
            pass  # settings are a convenience; never block unlocking because of them

    def accept(self):
        self._persist()
        super().accept()

    def _open(self):
        try:
            kf = keyfile.read(self.kf.text())
            self.vault = Vault.open(self.path.text(), self.pw.text(), kf, allow_weak=self.weak)
            self.keyfile_bytes = kf
        except (VaultError, keyfile.KeyfileError, OSError) as e:
            self.err.setText(str(e)); self.pw.edit.clear(); return
        self.accept()

    def _recover(self):
        code, ok = QInputDialog.getText(self, "Восстановление", "Код восстановления:")
        if not ok: return
        try:
            self.vault = Vault.open_recovery(self.path.text(), code, allow_weak=self.weak)
        except (VaultError, OSError) as e:
            self.err.setText(str(e)); return
        QMessageBox.information(self, "Восстановление",
                                "Хранилище открыто по коду. Сразу задайте новый пароль и keyfile "
                                "(Файл → Сменить пароль и keyfile): старый код после этого перестанет работать.")
        self.force_change = True
        self.accept()

    def _new(self):
        d = CreateDialog(self, self.weak)
        if d.exec() == QDialog.Accepted:
            self.vault, self.keyfile_bytes = d.vault, d.keyfile_bytes
            if d.result_code:
                QMessageBox.information(self, "Код восстановления",
                                        "Запишите код и храните его отдельно. Он показывается один раз:\n\n"
                                        + d.result_code)
            self.path.setText(d.path.text()); self.kf.setText(d.kf.text())
            self.accept()


class ItemDialog(QDialog):
    def __init__(self, type_: str, item: dict | None, parent=None):
        super().__init__(parent)
        self.type_ = type_
        self.setWindowTitle(("Изменить: " if item else "Новая запись: ") + TYPE_NAMES[type_])
        self.title = QLineEdit(item["title"] if item else "")
        form = QFormLayout(); form.addRow("Название", self.title)
        self.widgets = {}
        fields = item["fields"] if item else {}
        for key, label, hidden, multi in SCHEMA[type_]:
            val = fields.get(key, "")
            if key == "urls":
                val = ", ".join(val or [])
            if multi:
                w = QPlainTextEdit(str(val))
            elif hidden:
                pf = PasswordField(); pf.edit.setText(str(val)); w = pf
            else:
                w = QLineEdit(str(val))
            self.widgets[key] = w
            if key == "password":
                row = QHBoxLayout(); row.addWidget(w)
                g = QPushButton(icon("generate"), "Сгенерировать"); g.clicked.connect(self._gen); row.addWidget(g)
                form.addRow(label, row)
            else:
                form.addRow(label, w)
        self.notes = QPlainTextEdit(item["notes"] if item else "")
        self.notes.setFixedHeight(70); form.addRow("Заметки", self.notes)
        bb = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        bb.accepted.connect(self._save); bb.rejected.connect(self.reject)
        lay = QVBoxLayout(self); lay.addLayout(form); lay.addWidget(bb)

    def _gen(self):
        self.widgets["password"].edit.setText(generator.password(20))

    def _save(self):
        if not self.title.text().strip():
            QMessageBox.warning(self, "Запись", "Укажите название"); return
        self.accept()

    def values(self) -> dict:
        out = {}
        for key, w in self.widgets.items():
            v = w.toPlainText() if isinstance(w, QPlainTextEdit) else w.text()
            out[key] = [u.strip() for u in v.split(",") if u.strip()] if key == "urls" else v
        return {"title": self.title.text().strip(), "fields": out, "notes": self.notes.toPlainText()}


class MainWindow(QMainWindow):
    def __init__(self, vault: Vault, keyfile_bytes: bytes, *, weak=False, autolock_s=300,
                 clipboard_ms=30_000):
        super().__init__()
        self.vault = vault; self.kf = keyfile_bytes; self.weak = weak
        self.autolock_s = autolock_s
        self.clip = SecretClipboard(clipboard_ms)
        self.locked = False
        self._last = time.monotonic()
        self.setWindowTitle("Skrynia"); self.resize(900, 560)
        self.search = QLineEdit(); self.search.setPlaceholderText("Поиск…")
        self.search.addAction(icon("search"), QLineEdit.LeadingPosition)
        self.search.textChanged.connect(self.refresh)
        self.list = QListWidget(); self.list.setIconSize(QSize(18, 18)); self.list.currentItemChanged.connect(self.show_item)
        left = QWidget(); ll = QVBoxLayout(left); ll.addWidget(self.search); ll.addWidget(self.list)
        self.detail = QWidget(); self.detail_lay = QFormLayout(self.detail)
        split = QSplitter(); split.addWidget(left); split.addWidget(self.detail); split.setStretchFactor(1, 2)
        self.setCentralWidget(split)
        self.totp_label = None; self.totp_secret = None
        self._build_toolbar()
        self.tick = QTimer(self); self.tick.timeout.connect(self._tick); self.tick.start(1000)
        self.refresh()

    # ----- toolbar / menu -----
    def _build_toolbar(self):
        tb = QToolBar("Действия"); tb.setObjectName("main_toolbar"); tb.setMovable(False)
        tb.setIconSize(QSize(20, 20)); tb.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        self.addToolBar(tb); self.toolbar = tb
        def act(name, text, fn, key=None, tip=None):
            a = QAction(icon(name), text, self); a.triggered.connect(fn)
            tip = tip or text.rstrip("…")
            if key:
                a.setShortcut(QKeySequence(key))
                tip += f" ({QKeySequence(key).toString(QKeySequence.NativeText)})"
            a.setToolTip(tip)
            tb.addAction(a); return a
        # one "Add" button with a menu keeps the toolbar short enough to fit the window
        menu = QMenu(self)
        for t in ("login", "card", "secret", "note"):
            a = menu.addAction(icon(t), TYPE_NAMES[t]); a.triggered.connect(lambda _=False, t=t: self.add(t))
        add = QToolButton(); add.setIcon(icon("add")); add.setText("Добавить"); add.setToolTip("Добавить запись")
        add.setToolButtonStyle(Qt.ToolButtonTextBesideIcon); add.setPopupMode(QToolButton.InstantPopup)
        add.setMenu(menu); tb.addWidget(add); self.add_menu = menu
        tb.addSeparator()
        act("edit", "Изменить", self.edit, "Ctrl+E"); act("delete", "Удалить", self.delete, "Del")
        tb.addSeparator()
        act("import", "Импорт…", self.do_import, tip="Импорт из Bitwarden JSON или CSV")
        act("credentials", "Пароль и keyfile…", self.change_creds, tip="Сменить мастер-пароль и keyfile")
        tb.addSeparator()
        act("lock", "Заблокировать", self.lock, "Ctrl+L")

    # ----- list / detail -----
    def refresh(self, *_):
        self.list.clear()
        for it in self.vault.list_items(self.search.text()):
            li = QListWidgetItem(f"{it['title']}  —  {it['username']}" if it["username"] else it["title"])
            if it["type"] in TYPE_NAMES: li.setIcon(icon(it["type"]))
            li.setData(Qt.UserRole, it["id"]); self.list.addItem(li)
        if self.list.count(): self.list.setCurrentRow(0)
        else: self.show_item(None, None)

    def _current_id(self):
        li = self.list.currentItem()
        return bytes.fromhex(li.data(Qt.UserRole)) if li else None

    def _clear_detail(self):
        while self.detail_lay.rowCount():
            self.detail_lay.removeRow(0)
        self.totp_label = None; self.totp_secret = None

    def show_item(self, cur, _prev):
        self._clear_detail()
        iid = self._current_id() if cur else None
        if not iid:
            self.detail_lay.addRow(QLabel("Выберите запись или добавьте новую")); return
        item = self.vault.get_item(iid)
        self.detail_lay.addRow(QLabel(f"<h3>{item['title']}</h3>"))
        hidden = HIDDEN_FIELDS.get(item["type"], ())
        for key, label, _h, multi in SCHEMA[item["type"]]:
            val = item["fields"].get(key, "")
            if key == "urls": val = ", ".join(val or [])
            if val in ("", None): continue
            self.detail_lay.addRow(label, self._field_row(key, str(val), key in hidden or key in item.get("reprompt", [])))
        if item["fields"].get("totp_secret"):
            self.totp_secret = item["fields"]["totp_secret"]
            self.totp_label = QLabel(); self._update_totp()
            cp = QPushButton(icon("copy"), "Копировать"); cp.clicked.connect(lambda: self.clip.copy(totp.code(self.totp_secret)))
            row = QHBoxLayout(); row.addWidget(self.totp_label, 1); row.addWidget(cp)
            self.detail_lay.addRow("TOTP-код", row)
        if item["notes"]:
            self.detail_lay.addRow("Заметки", QLabel(item["notes"]))

    def _field_row(self, key, value, secret):
        row = QHBoxLayout()
        lab = QLabel("••••••••" if secret else value); lab.setTextInteractionFlags(Qt.TextSelectableByMouse)
        row.addWidget(lab, 1)
        if secret:
            eye = QPushButton(icon("show"), "Показать"); eye.setCheckable(True)
            def toggle(on, lab=lab, key=key, value=value, eye=eye):
                if on and key in REPROMPT and not self._reprompt():
                    eye.setChecked(False); return
                lab.setText(value if on else "••••••••"); eye.setText("Скрыть" if on else "Показать")
                eye.setIcon(icon("hide" if on else "show"))
            eye.toggled.connect(toggle); row.addWidget(eye)
        cp = QPushButton(icon("copy"), "Копировать")
        def do_copy(_=False, key=key, value=value):
            if key in REPROMPT and not self._reprompt(): return
            self.clip.copy(value)
        cp.clicked.connect(do_copy); row.addWidget(cp)
        w = QWidget(); w.setLayout(row); row.setContentsMargins(0, 0, 0, 0); return w

    def _reprompt(self) -> bool:
        pw, ok = QInputDialog.getText(self, "Подтверждение", "Мастер-пароль:", QLineEdit.Password)
        if not ok: return False
        try:
            Vault.open(self.vault.path, pw, self.kf, allow_weak=self.weak)
            return True
        except (VaultError, OSError):
            QMessageBox.warning(self, "Подтверждение", "Неверный пароль"); return False

    def _update_totp(self):
        if self.totp_label and self.totp_secret:
            try:
                c = totp.code(self.totp_secret)
                self.totp_label.setText(f"{c[:3]} {c[3:]}   ({totp.seconds_left()} с)")
            except Exception:
                self.totp_label.setText("неверный секрет")

    # ----- actions -----
    def add(self, type_):
        d = ItemDialog(type_, None, self)
        if d.exec() == QDialog.Accepted:
            v = d.values()
            self.vault.add_item(type_, v["title"], v["fields"], notes=v["notes"]); self.vault.save(); self.refresh()

    def edit(self):
        iid = self._current_id()
        if not iid: return
        item = self.vault.get_item(iid)
        d = ItemDialog(item["type"], item, self)
        if d.exec() == QDialog.Accepted:
            v = d.values()
            self.vault.update_item(iid, title=v["title"], fields=v["fields"], notes=v["notes"])
            self.vault.save(); self.refresh()

    def delete(self):
        iid = self._current_id()
        if iid and QMessageBox.question(self, "Удалить", "Удалить запись?") == QMessageBox.Yes:
            self.vault.delete_item(iid); self.vault.save(); self.refresh()

    def do_import(self):
        p, _ = QFileDialog.getOpenFileName(self, "Импорт", "", "Bitwarden JSON или CSV (*.json *.csv)")
        if not p: return
        try:
            items = list(importers.bitwarden_json(p) if p.lower().endswith(".json") else importers.browser_csv(p))
            n = self.vault.import_items(items); self.vault.save(); self.refresh()
        except (ValueError, OSError, KeyError) as e:
            QMessageBox.warning(self, "Импорт", str(e)); return
        QMessageBox.information(self, "Импорт", f"Импортировано записей: {n}.\n"
                                "Удалите файл экспорта: в нём пароли в открытом виде.")

    def change_creds(self):
        if not self._reprompt(): return
        pw, ok = QInputDialog.getText(self, "Новый пароль", "Новый мастер-пароль (≥ 12 символов):", QLineEdit.Password)
        if not ok: return
        kfp, _ = QFileDialog.getOpenFileName(self, "Новый keyfile (отмена = оставить текущий)", "", "Keyfile (*.skrk)")
        try:
            kf = keyfile.read(kfp) if kfp else self.kf
            params = KdfParams(64, 1, 1) if self.weak else None
            code = self.vault.change_credentials(pw, kf, params=params); self.vault.save(); self.kf = kf
        except (VaultError, keyfile.KeyfileError, OSError) as e:
            QMessageBox.warning(self, "Смена", str(e)); return
        msg = "Пароль и keyfile изменены."
        if code: msg += f"\n\nНОВЫЙ код восстановления (старый больше не работает):\n{code}"
        QMessageBox.information(self, "Готово", msg)

    # ----- locking -----
    def _tick(self):
        self._update_totp()
        if not self.locked and time.monotonic() - self._last >= self.autolock_s:
            self.lock()

    def touch(self):
        self._last = time.monotonic()

    def lock(self):
        if self.locked: return
        self.locked = True
        self.clip.clear()
        self._clear_detail(); self.list.clear(); self.search.clear()
        self.vault.lock()
        self.hide(); self.lock_requested() if callable(getattr(self, "lock_requested", None)) else None

    def closeEvent(self, ev):
        self.clip.clear(); self.vault.lock(); super().closeEvent(ev)
        QApplication.instance().exit(0)


class Controller:
    """Owns the unlock -> main window -> lock -> unlock cycle."""
    def __init__(self, app: QApplication, weak=False, autolock_s=300):
        self.app, self.weak, self.autolock_s = app, weak, autolock_s
        self.win: MainWindow | None = None
        self.filter = IdleFilter(self._activity); app.installEventFilter(self.filter)
        cfg = config.load()
        self.remember = bool(cfg.get("remember_paths"))
        self.last_path = str(cfg.get("vault_path", "")) if self.remember else ""
        self.last_kf = str(cfg.get("keyfile_path", "")) if self.remember else ""

    def _activity(self):
        if self.win: self.win.touch()

    def run(self) -> int:
        while True:
            d = UnlockDialog(None, self.weak, self.last_path, self.last_kf, self.remember)
            if d.exec() != QDialog.Accepted or d.vault is None:
                return 0
            self.last_path, self.last_kf = d.path.text(), d.kf.text()
            self.remember = d.remember.isChecked()
            self.win = MainWindow(d.vault, d.keyfile_bytes, weak=self.weak, autolock_s=self.autolock_s)
            closed = []
            self.win.lock_requested = lambda: (closed.append(1), self.app.exit(0))
            self.win.show()
            self.app.exec()
            if not closed:
                return 0
            self.win.deleteLater(); self.win = None


def main(argv=None) -> int:
    app = QApplication(argv or sys.argv)
    app.setQuitOnLastWindowClosed(False)
    weak = os.environ.get("SKRYNIA_WEAK_KDF") == "1"  # tests/demo only
    return Controller(app, weak=weak).run()


if __name__ == "__main__":
    sys.exit(main())
