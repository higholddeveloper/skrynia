import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest

pytest.importorskip("PySide6")
from PySide6.QtWidgets import QApplication

from skrynia import keyfile
from skrynia.crypto import KdfParams
from skrynia.ui.app import MainWindow, strength
from skrynia.vault import Vault


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def win(qapp, tmp_path):
    kf = keyfile.generate()
    v, _ = Vault.create(str(tmp_path / "v.skr"), "long enough password", kf, params=KdfParams(64, 1, 1),
                        allow_weak=True)
    v.add_item("login", "GitHub", {"username": "me", "password": "S3cret!", "urls": ["https://github.com"],
                                   "totp_secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"})
    v.add_item("card", "Visa", {"number": "4111111111111111", "cvv": "123"})
    v.save()
    w = MainWindow(v, kf, weak=True, autolock_s=1, clipboard_ms=200)
    yield w
    w.close()


def test_list_and_search(win):
    assert win.list.count() == 2
    win.search.setText("git")
    assert win.list.count() == 1 and "GitHub" in win.list.item(0).text()
    win.search.setText("")


def test_secret_hidden_by_default(win, qapp):
    win.search.setText("git")
    texts = [w.text() for w in win.detail.findChildren(type(win.totp_label))] if win.totp_label else []
    assert "S3cret!" not in " ".join(texts)
    assert win.totp_label is not None and len(win.totp_label.text().split()[0]) == 3


def test_clipboard_cleared(win, qapp):
    import time
    win.clip.copy("S3cret!")
    assert qapp.clipboard().text() == "S3cret!"
    t = time.time()
    while time.time() - t < 0.6:
        qapp.processEvents()
    assert qapp.clipboard().text() == ""


def test_lock_wipes_state(win):
    called = []
    win.lock_requested = lambda: called.append(1)
    win.lock()
    assert win.locked and called and win.list.count() == 0
    assert win.vault._records == {}


def test_autolock_after_idle(win):
    called = []
    win.lock_requested = lambda: called.append(1)
    win._last -= 5
    win._tick()
    assert win.locked and called


def test_screenshot(win, tmp_path):
    win.show()
    win.grab().save(str(tmp_path / "main.png"))
    assert (tmp_path / "main.png").stat().st_size > 1000


def test_strength():
    assert strength("123456")[0] <= 1
    assert strength("correct-Horse-battery-9-staple-zebra")[0] >= 3


LONG_VAULT = "D:/dev/skrynia/base/some/longer/folder/name/vault.skr"
LONG_KF = "D:/dev/skrynia/base/some/longer/folder/name/vault.skrk"


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    p = tmp_path / "cfg" / "config.json"
    monkeypatch.setenv("SKRYNIA_CONFIG", str(p))
    return p


def test_unlock_shows_full_paths(qapp, cfg, tmp_path):
    from skrynia.ui.app import UnlockDialog
    d = UnlockDialog(None, True, LONG_VAULT, LONG_KF)
    d.show(); qapp.processEvents()
    for edit, text in ((d.path, LONG_VAULT), (d.kf, LONG_KF)):
        assert edit.cursorPosition() == 0  # start of path (drive letter) is visible
        assert edit.width() >= edit.fontMetrics().horizontalAdvance(text)
    d.grab().save(str(tmp_path / "unlock.png"))
    d.close()


def test_remember_paths_saved_and_cleared(qapp, cfg, tmp_path):
    from skrynia import config
    from skrynia.ui.app import UnlockDialog
    kf = keyfile.generate()
    vp, kp = str(tmp_path / "v.skr"), str(tmp_path / "k.skrk")
    keyfile.write(kp, kf)
    Vault.create(vp, "long enough password", kf, params=KdfParams(64, 1, 1), allow_weak=True)

    d = UnlockDialog(None, True, vp, kp)
    assert not d.remember.isChecked() and not cfg.exists()  # off by default, nothing written
    d.remember.setChecked(True)
    d.pw.edit.setText("long enough password"); d._open()
    assert d.vault is not None
    assert config.load() == {"remember_paths": True, "vault_path": vp, "keyfile_path": kp}
    assert "long enough password" not in cfg.read_text(encoding="utf-8")

    d2 = UnlockDialog(None, True, vp, kp, remember=True)
    d2.remember.setChecked(False)  # unticking forgets paths immediately
    assert config.load() == {"remember_paths": False}


def test_remember_off_writes_no_paths(qapp, cfg, tmp_path):
    from skrynia import config
    from skrynia.ui.app import UnlockDialog
    kf = keyfile.generate()
    vp, kp = str(tmp_path / "v.skr"), str(tmp_path / "k.skrk")
    keyfile.write(kp, kf)
    Vault.create(vp, "long enough password", kf, params=KdfParams(64, 1, 1), allow_weak=True)
    d = UnlockDialog(None, True, vp, kp)
    d.pw.edit.setText("long enough password"); d._open()
    assert d.vault is not None and "vault_path" not in config.load()


def test_main_actions_have_icons(win):
    acts = [a for a in win.toolbar.actions() if not a.isSeparator() and a.text()]
    assert len(acts) >= 5 and all(not a.icon().isNull() for a in acts)
    assert [a.text() for a in win.add_menu.actions()] == ["Учётная запись", "Банковская карта", "Секретный код", "Заметка"]
    assert all(not a.icon().isNull() for a in win.add_menu.actions())
    assert all(not win.list.item(i).icon().isNull() for i in range(win.list.count()))
