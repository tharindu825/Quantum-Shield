"""Main QuantumShield 2.0 PySide6 Dark Cyber desktop dashboard."""

from pathlib import Path
import sys
from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from config.settings import QuantumShieldSettings
from interface.decryption_ui import DecryptionFrame
from interface.encryption_ui import EncryptionFrame
from interface.settings_ui import (
    AboutFrame,
    AuditFrame,
    LicenseFrame,
    PQCKeysFrame,
    SettingsFrame,
)
from interface.theme import DARK_CYBER_QSS
from licensing.license_manager import LicenseManager


class QuantumShieldApp(QMainWindow):
    """PySide6 desktop application window for QuantumShield 2.0."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("QuantumShield 2.0 — Post-Quantum File Encryption")
        self.resize(1160, 840)
        self.setMinimumSize(980, 660)
        self.setStyleSheet(DARK_CYBER_QSS)

        icon_dir = Path(__file__).resolve().parent.parent / "QuantumShieldS Icon"
        ico_path = icon_dir / "ChatGPT Image Jul 22, 2025, 02_04_18 PM - Copy.ico"
        png_path = icon_dir / "ChatGPT Image Jul 22, 2025, 02_04_18 PM - Copy.png"
        if ico_path.is_file():
            self.setWindowIcon(QIcon(str(ico_path)))
        elif png_path.is_file():
            self.setWindowIcon(QIcon(str(png_path)))

        self.settings = QuantumShieldSettings.load()
        self._logo_path = png_path if png_path.is_file() else None
        self._build_layout()
        self._show_view("encrypt_file")

    def _get_settings(self) -> QuantumShieldSettings:
        return self.settings

    def _on_settings_saved(self, updated: QuantumShieldSettings) -> None:
        self.settings = updated

    def _build_layout(self) -> None:
        root = QWidget()
        root.setObjectName("RootWindow")
        self.setCentralWidget(root)

        main_row = QHBoxLayout(root)
        main_row.setContentsMargins(0, 0, 0, 0)
        main_row.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(250)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(16, 18, 16, 16)
        side_layout.setSpacing(6)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        if self._logo_path:
            logo_lbl = QLabel()
            pix = QPixmap(str(self._logo_path)).scaled(
                38, 38, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            logo_lbl.setPixmap(pix)
            brand_row.addWidget(logo_lbl)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(1)
        b_title = QLabel("QuantumShield 2.0")
        b_title.setObjectName("BrandTitle")
        b_sub = QLabel("NIST FIPS 203 / 204 / 205")
        b_sub.setObjectName("BrandSub")
        brand_text.addWidget(b_title)
        brand_text.addWidget(b_sub)
        brand_row.addLayout(brand_text)
        side_layout.addLayout(brand_row)
        side_layout.addSpacing(12)

        self.nav_buttons: dict[str, QPushButton] = {}
        menu_items = [
            ("encrypt_file", "Encrypt Files"),
            ("decrypt_file", "Decrypt Files"),
            ("encrypt_folder", "Encrypt Folder"),
            ("decrypt_folder", "Decrypt Folder"),
            ("recovery", "Recovery Management"),
            ("pqc_keys", "PQC Key Management"),
            ("license", "License Management"),
            ("settings", "Security Settings"),
            ("audit", "Security Audit"),
            ("about", "About QuantumShield"),
        ]
        for key, label in menu_items:
            btn = QPushButton(label)
            btn.setObjectName("NavButton")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, k=key: self._show_view(k))
            side_layout.addWidget(btn)
            self.nav_buttons[key] = btn

        side_layout.addStretch()

        self.lic_badge = QLabel("")
        self.lic_badge.setWordWrap(True)
        side_layout.addWidget(self.lic_badge)
        self._refresh_license_badge()

        main_row.addWidget(sidebar)

        # Stacked content area
        content_wrap = QWidget()
        content_layout = QVBoxLayout(content_wrap)
        content_layout.setContentsMargins(24, 20, 20, 18)

        self.stack = QStackedWidget()
        self.encrypt_frame = EncryptionFrame(self._get_settings, folder_mode=False)
        self.decrypt_frame = DecryptionFrame(self._get_settings, folder_mode=False)
        self.pqc_frame = PQCKeysFrame(self._get_settings)
        self.license_frame = LicenseFrame(self._refresh_license_badge)
        self.settings_frame = SettingsFrame(self.settings, self._on_settings_saved)
        self.audit_frame = AuditFrame(self._get_settings)
        self.about_frame = AboutFrame()

        for frame in (
            self.encrypt_frame,
            self.decrypt_frame,
            self.pqc_frame,
            self.license_frame,
            self.settings_frame,
            self.audit_frame,
            self.about_frame,
        ):
            self.stack.addWidget(frame)

        content_layout.addWidget(self.stack)
        main_row.addWidget(content_wrap, stretch=1)

    def _refresh_license_badge(self) -> None:
        ok, lic, _ = LicenseManager().check_status()
        if ok and lic:
            self.lic_badge.setObjectName("LicenseBadgeOk")
            self.lic_badge.setText(
                f"License Active ({lic.signature_algorithm.value})\nIssued to: {lic.issued_to}"
            )
        else:
            self.lic_badge.setObjectName("LicenseBadgeBad")
            self.lic_badge.setText("License: Invalid or Missing")
        self.lic_badge.style().polish(self.lic_badge)

    def _show_view(self, key: str) -> None:
        for k, btn in self.nav_buttons.items():
            btn.setChecked(k == key)

        if key == "encrypt_file":
            self.encrypt_frame.set_folder_mode(False)
            self.stack.setCurrentWidget(self.encrypt_frame)
        elif key == "encrypt_folder":
            self.encrypt_frame.set_folder_mode(True)
            self.stack.setCurrentWidget(self.encrypt_frame)
        elif key == "decrypt_file":
            self.decrypt_frame.configure_mode(folder_mode=False, recovery_mode=False)
            self.stack.setCurrentWidget(self.decrypt_frame)
        elif key == "decrypt_folder":
            self.decrypt_frame.configure_mode(folder_mode=True, recovery_mode=False)
            self.stack.setCurrentWidget(self.decrypt_frame)
        elif key == "recovery":
            self.decrypt_frame.configure_mode(folder_mode=False, recovery_mode=True)
            self.stack.setCurrentWidget(self.decrypt_frame)
        elif key == "pqc_keys":
            self.pqc_frame.refresh_keys()
            self.stack.setCurrentWidget(self.pqc_frame)
        elif key == "license":
            self.license_frame.refresh()
            self.stack.setCurrentWidget(self.license_frame)
        elif key == "settings":
            self.stack.setCurrentWidget(self.settings_frame)
        elif key == "audit":
            self.stack.setCurrentWidget(self.audit_frame)
        elif key == "about":
            self.stack.setCurrentWidget(self.about_frame)


def ensure_qapp(argv: Optional[list[str]] = None) -> QApplication:
    """Return existing QApplication instance or create one."""
    app = QApplication.instance()
    if app is None:
        app = QApplication(argv or sys.argv)
    app.setStyle("Fusion")
    return app


def launch_gui() -> int:
    """Launch the QuantumShield 2.0 PySide6 desktop GUI."""
    app = ensure_qapp()
    window = QuantumShieldApp()
    window.show()
    return app.exec()
