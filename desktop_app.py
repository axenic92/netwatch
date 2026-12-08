#!/usr/bin/env python3
"""
NetWatch Native Linux Desktop Application Window (PyQt6 + QtWebEngine).
Ensures the background NetWatch scanner service is running and displays
the dark-green dashboard in a standalone native window with system tray support.
"""

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

# Restrict Chromium / QtWebEngine memory & background renderer threads before QApplication initializes
os.environ.setdefault(
    "QTWEBENGINE_CHROMIUM_FLAGS",
    "--process-per-site --renderer-process-limit=1 --num-raster-threads=1 "
    "--disable-gpu-shader-disk-cache --disable-background-networking "
    "--js-flags=--max-old-space-size=64",
)

from PyQt6.QtCore import QTimer, QUrl, Qt, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QDesktopServices, QIcon, QPalette
from PyQt6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import QApplication, QMainWindow, QMenu, QSystemTrayIcon

BASE_DIR = Path(__file__).resolve().parent
ICON_PATH = BASE_DIR / "static" / "netwatch.svg"
PORT = int(os.environ.get("NETWATCH_PORT", "8765"))
URL = f"http://127.0.0.1:{PORT}"


def is_server_running() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", PORT), timeout=0.6):
            return True
    except OSError:
        return False


def ensure_backend_started():
    if is_server_running():
        return
    # Try starting systemd user service first, fallback to direct background process
    try:
        subprocess.run(
            ["systemctl", "--user", "start", "netwatch.service"],
            timeout=3.0,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass

    for _ in range(15):
        if is_server_running():
            return
        time.sleep(0.15)

    # Fallback direct launch
    subprocess.Popen(
        [sys.executable, str(BASE_DIR / "server.py")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    for _ in range(20):
        if is_server_running():
            return
        time.sleep(0.15)


class _PopupCapturePage(QWebEnginePage):
    """Captures target='_blank' / window.open URLs and routes them either in-app or to system browser."""

    def __init__(self, main_view: QWebEngineView):
        super().__init__(main_view)
        self._main_view = main_view
        self.urlChanged.connect(self._on_url)

    def _on_url(self, url: QUrl):
        if not url.isEmpty():
            host = url.host()
            if host in ("127.0.0.1", "localhost") or url.port() == PORT:
                self._main_view.setUrl(url)
            else:
                QDesktopServices.openUrl(url)
        self.deleteLater()


class NetWatchWebPage(QWebEnginePage):
    def __init__(self, profile: QWebEngineProfile, view: QWebEngineView):
        super().__init__(profile, view)
        self._view = view

    def createWindow(self, _window_type):
        return _PopupCapturePage(self._view)


class NetWatchWindow(QMainWindow):
    tray_stats_ready = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.tray_stats_ready.connect(self._apply_tray_stats)
        self.setWindowTitle("NetWatch — Live Internet Connection Monitor")
        self.resize(1340, 840)
        self.setMinimumSize(900, 600)

        if ICON_PATH.exists():
            self.setWindowIcon(QIcon(str(ICON_PATH)))

        # Pitch dark background to avoid white flash while loading
        self.setStyleSheet("background-color: #070b14; color: #f1f5f9;")

        profile = QWebEngineProfile.defaultProfile()
        profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.MemoryHttpCache)
        profile.setHttpCacheMaximumSize(8 * 1024 * 1024)  # 8 MB max cache

        self.webview = QWebEngineView(self)
        self.webpage = NetWatchWebPage(profile, self.webview)
        self.webpage.setBackgroundColor(QColor("#070b14"))
        self.webview.setPage(self.webpage)
        self.webview.setUrl(QUrl(URL))
        self.setCentralWidget(self.webview)

        self._init_tray()

    def hideEvent(self, event):
        super().hideEvent(event)
        try:
            self.webview.page().setLifecycleState(QWebEnginePage.LifecycleState.Frozen)
        except Exception:
            pass

    def showEvent(self, event):
        super().showEvent(event)
        try:
            self.webview.page().setLifecycleState(QWebEnginePage.LifecycleState.Active)
        except Exception:
            pass

    def _init_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        icon = QIcon(str(ICON_PATH)) if ICON_PATH.exists() else self.windowIcon()
        self.tray = QSystemTrayIcon(icon, self)
        self.tray.setToolTip("NetWatch — Live Internet Monitor")

        menu = QMenu()
        menu.setStyleSheet(
            "QMenu { background-color: #0b101e; color: #f1f5f9; border: 1px solid #1e293b; }"
            "QMenu::item:selected { background-color: #38bdf8; color: #070b14; }"
        )

        show_action = QAction("Open NetWatch Window", self)
        show_action.triggered.connect(self.show_and_raise)
        menu.addAction(show_action)

        self.speed_action = QAction("Live Traffic: Scanning...", self)
        self.speed_action.setEnabled(False)
        menu.addAction(self.speed_action)
        menu.addSeparator()

        pause15_action = QAction("⏸️ Pause All Internet (15 mins)", self)
        pause15_action.triggered.connect(lambda: self._post_parental({"action": "pause", "minutes": 15}))
        menu.addAction(pause15_action)

        pause30_action = QAction("⏸️ Pause All Internet (30 mins)", self)
        pause30_action.triggered.connect(lambda: self._post_parental({"action": "pause", "minutes": 30}))
        menu.addAction(pause30_action)

        resume_action = QAction("▶️ Resume Internet Now", self)
        resume_action.triggered.connect(lambda: self._post_parental({"action": "pause", "minutes": 0}))
        menu.addAction(resume_action)

        study_action = QAction("🎓 Toggle Study-Only Whitelist Mode", self)
        study_action.triggered.connect(self._toggle_study_mode)
        menu.addAction(study_action)
        menu.addSeparator()

        quit_action = QAction("Close Window (Keep Scanner Running)", self)
        quit_action.triggered.connect(QApplication.instance().quit)
        menu.addAction(quit_action)

        stop_all_action = QAction("Stop Background Scanner & Quit", self)
        stop_all_action.triggered.connect(self.stop_all_and_quit)
        menu.addAction(stop_all_action)

        self.tray.setContextMenu(menu)
        menu.aboutToShow.connect(self._refresh_tray_stats)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

        self._study_enabled = False
        self._pin = ""
        self._tray_timer = QTimer(self)
        self._tray_timer.timeout.connect(self._refresh_tray_stats)
        self._tray_timer.start(15000)
        self._refresh_tray_stats()

    def _post_parental(self, payload: dict):
        try:
            body_obj = dict(payload)
            if self._pin:
                body_obj["pin"] = self._pin
            req = urllib.request.Request(
                f"{URL}/api/parental/block",
                data=json.dumps(body_obj).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=1.5).read()
            except urllib.error.HTTPError as he:
                if he.code == 403:
                    from PyQt6.QtWidgets import QInputDialog, QLineEdit
                    pin, ok = QInputDialog.getText(
                        self,
                        "Parental Control PIN",
                        "Enter Parental Control PIN:",
                        QLineEdit.EchoMode.Password,
                    )
                    if not ok or not pin:
                        return
                    self._pin = pin.strip()
                    body_obj["pin"] = self._pin
                    req2 = urllib.request.Request(
                        f"{URL}/api/parental/block",
                        data=json.dumps(body_obj).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    urllib.request.urlopen(req2, timeout=1.5).read()
                else:
                    raise
            self.webview.reload()
        except Exception:
            self._pin = ""

    def _toggle_study_mode(self):
        try:
            with urllib.request.urlopen(f"{URL}/api/parental/status", timeout=1.2) as r:
                st = json.loads(r.read().decode("utf-8"))
                self._study_enabled = bool(st.get("study_mode", self._study_enabled))
        except Exception:
            pass
        self._study_enabled = not self._study_enabled
        self._post_parental({"action": "study_mode", "enabled": self._study_enabled})

    def _apply_tray_stats(self, label: str):
        if hasattr(self, "speed_action"):
            self.speed_action.setText(label)
        if hasattr(self, "tray"):
            self.tray.setToolTip(f"NetWatch — {label}")

    def _refresh_tray_stats(self):
        def _worker():
            try:
                with urllib.request.urlopen(f"{URL}/api/snapshot?bg=1", timeout=1.2) as r:
                    snap = json.loads(r.read().decode("utf-8"))
                    s = snap.get("summary") or {}
                    down_kb = round((s.get("down_bps") or 0) / 1024.0, 1)
                    up_kb = round((s.get("up_bps") or 0) / 1024.0, 1)
                    label = f"↓ {down_kb} KB/s  •  ↑ {up_kb} KB/s  ({s.get('active_apps', 0)} apps)"
                    self.tray_stats_ready.emit(label)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _on_tray_activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            if self.isVisible():
                self.hide()
            else:
                self.show_and_raise()

    def show_and_raise(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def stop_all_and_quit(self):
        subprocess.run(
            ["systemctl", "--user", "stop", "netwatch.service"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["pkill", "-f", str(BASE_DIR / "server.py")],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        QApplication.instance().quit()


def main():
    ensure_backend_started()
    app = QApplication(sys.argv)
    app.setApplicationName("NetWatch")
    app.setDesktopFileName("netwatch")

    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor("#050706"))
    palette.setColor(QPalette.ColorRole.WindowText, QColor("#e6f4ed"))
    app.setPalette(palette)

    win = NetWatchWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
