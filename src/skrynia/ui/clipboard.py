"""Clipboard helper: marks the data as secret for OS clipboard history and clears it later."""
from __future__ import annotations

from PySide6.QtCore import QByteArray, QMimeData, QTimer
from PySide6.QtWidgets import QApplication

CLEAR_AFTER_MS = 30_000


class SecretClipboard:
    def __init__(self, clear_after_ms: int = CLEAR_AFTER_MS):
        self._ms = clear_after_ms
        self._timer = QTimer()
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.clear)
        self._text: str | None = None

    def copy(self, text: str) -> None:
        mime = QMimeData()
        mime.setText(text)
        # Windows: keep out of clipboard history and cloud clipboard
        mime.setData("ExcludeClipboardContentFromMonitorProcessing", QByteArray(b"\x01"))
        mime.setData("CanIncludeInClipboardHistory", QByteArray(b"\x00\x00\x00\x00"))
        mime.setData("CanUploadToCloudClipboard", QByteArray(b"\x00\x00\x00\x00"))
        # KDE/Klipper and some other managers
        mime.setData("x-kde-passwordManagerHint", QByteArray(b"secret"))
        QApplication.clipboard().setMimeData(mime)
        self._text = text
        self._timer.start(self._ms)

    def clear(self) -> None:
        cb = QApplication.clipboard()
        # only clear if the clipboard still holds what we put there
        if self._text is not None and cb.text() == self._text:
            cb.clear()
        self._text = None
        self._timer.stop()
