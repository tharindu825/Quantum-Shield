"""Main QuantumShield 2.0 PySide6 Dark Cyber desktop dashboard."""

from pathlib import Path
import sys
from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication, QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QScrollArea,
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
        self._apply_responsive_window_geometry()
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

    def _apply_responsive_window_geometry(self) -> None:
        """Fit initial window size and minimum bounds to the active display."""
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            target_w = min(1140, max(680, int(avail.width() * 0.88)))
            target_h = min(820, max(500, int(avail.height() * 0.88)))
            self.setMinimumSize(min(680, avail.width()), min(480, avail.height()))
            self.resize(target_w, target_h)
            x = avail.x() + (avail.width() - target_w) // 2
            y = avail.y() + (avail.height() - target_h) // 2
            self.move(x, y)
        else:
            self.setMinimumSize(680, 480)
            self.resize(1024, 720)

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

        # Sidebar (collapsible rail + expandable function groups)
        self.sidebar = QFrame()
        self.sidebar.setObjectName("Sidebar")
        self.sidebar_collapsed = False
        self.sidebar.setMinimumWidth(225)
        self.sidebar.setMaximumWidth(255)
        self._side_layout = QVBoxLayout(self.sidebar)
        self._side_layout.setContentsMargins(12, 14, 12, 12)
        self._side_layout.setSpacing(8)

        self._brand_row = QHBoxLayout()
        self._brand_row.setSpacing(8)
        self.logo_lbl = QLabel()
        if self._logo_path:
            pix = QPixmap(str(self._logo_path)).scaled(
                30, 30, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            self.logo_lbl.setPixmap(pix)
            self._brand_row.addWidget(self.logo_lbl)
        self.brand_wrap = QWidget()
        brand_text = QVBoxLayout(self.brand_wrap)
        brand_text.setContentsMargins(0, 0, 0, 0)
        brand_text.setSpacing(1)
        b_title = QLabel("QuantumShield 2.0")
        b_title.setObjectName("BrandTitle")
        b_sub = QLabel("NIST FIPS 203 / 204 / 205")
        b_sub.setObjectName("BrandSub")
        brand_text.addWidget(b_title)
        brand_text.addWidget(b_sub)
        self._brand_row.addWidget(self.brand_wrap, stretch=1)

        self.sidebar_toggle_btn = QPushButton("◀")
        self.sidebar_toggle_btn.setObjectName("SidebarToggleBtn")
        self.sidebar_toggle_btn.setToolTip("Collapse sidebar for wider workspace")
        self.sidebar_toggle_btn.setFixedSize(28, 28)
        self.sidebar_toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sidebar_toggle_btn.clicked.connect(self.toggle_sidebar)
        self._brand_row.addWidget(self.sidebar_toggle_btn)
        self._side_layout.addLayout(self._brand_row)

        self._nav_scroll = QScrollArea()
        self._nav_scroll.setWidgetResizable(True)
        self._nav_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._nav_container = QWidget()
        self._nav_container.setStyleSheet("background: transparent;")
        nav_layout = QVBoxLayout(self._nav_container)
        nav_layout.setContentsMargins(0, 4, 2, 4)
        nav_layout.setSpacing(4)

        self.nav_buttons: dict[str, QPushButton] = {}
        self._nav_meta: dict[str, tuple[str, str]] = {}
        self._group_headers: list[tuple[QPushButton, QWidget, str]] = []

        groups = [
            (
                "FILE / FOLDER VAULT",
                [
                    ("encrypt_file", "Encrypt Files", "EF"),
                    ("decrypt_file", "Decrypt Files", "DF"),
                    ("encrypt_folder", "Encrypt Folder", "E+"),
                    ("decrypt_folder", "Decrypt Folder", "D+"),
                ],
            ),
            (
                "KEYS / RECOVERY",
                [
                    ("recovery", "Recovery Management", "RK"),
                    ("pqc_keys", "PQC Key Management", "PQ"),
                ],
            ),
            (
                "SYSTEM / SECURITY",
                [
                    ("license", "License Management", "LC"),
                    ("settings", "Security Settings", "ST"),
                    ("audit", "Security Audit", "AU"),
                    ("about", "About QuantumShield", "AB"),
                ],
            ),
        ]

        for group_title, items in groups:
            hdr_btn = QPushButton(f"▾  {group_title}")
            hdr_btn.setObjectName("GroupHeaderBtn")
            hdr_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            group_body = QWidget()
            group_body.setStyleSheet("background: transparent;")
            body_layout = QVBoxLayout(group_body)
            body_layout.setContentsMargins(0, 0, 0, 4)
            body_layout.setSpacing(3)

            for key, label, short_code in items:
                btn = QPushButton(label)
                btn.setObjectName("NavButton")
                btn.setProperty("collapsed", False)
                btn.setCheckable(True)
                btn.setToolTip(label)
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.clicked.connect(lambda _checked=False, k=key: self._show_view(k))
                body_layout.addWidget(btn)
                self.nav_buttons[key] = btn
                self._nav_meta[key] = (label, short_code)

            hdr_btn.clicked.connect(
                lambda _checked=False, hb=hdr_btn, gb=group_body, gt=group_title: self._toggle_group(hb, gb, gt)
            )
            nav_layout.addWidget(hdr_btn)
            nav_layout.addWidget(group_body)
            self._group_headers.append((hdr_btn, group_body, group_title))

        nav_layout.addStretch()
        self._nav_scroll.setWidget(self._nav_container)
        self._side_layout.addWidget(self._nav_scroll, stretch=1)

        self.lic_badge = QLabel("")
        self.lic_badge.setWordWrap(True)
        self._side_layout.addWidget(self.lic_badge)
        self._refresh_license_badge()

        main_row.addWidget(self.sidebar)

        # Stacked content area
        content_wrap = QWidget()
        content_layout = QVBoxLayout(content_wrap)
        content_layout.setContentsMargins(18, 14, 14, 14)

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

    def _toggle_group(self, hdr_btn: QPushButton, group_body: QWidget, group_title: str) -> None:
        """Expand or collapse a function category in the sidebar."""
        will_show = group_body.isHidden()
        group_body.setVisible(will_show)
        hdr_btn.setText(f"{'▾' if will_show else '▸'}  {group_title}")

    def toggle_sidebar(self) -> None:
        """Toggle sidebar between full navigation view and compact icon rail."""
        self.sidebar_collapsed = not self.sidebar_collapsed
        if self.sidebar_collapsed:
            self.sidebar.setMinimumWidth(68)
            self.sidebar.setMaximumWidth(68)
            self._side_layout.setContentsMargins(8, 12, 8, 12)
            self._brand_row.setSpacing(0)
            self.brand_wrap.setVisible(False)
            self.logo_lbl.setVisible(False)
            self.lic_badge.setVisible(False)
            self.sidebar_toggle_btn.setText("☰")
            self.sidebar_toggle_btn.setToolTip("Expand sidebar")
            self._nav_container.setMaximumWidth(50)
            for hdr_btn, group_body, _ in self._group_headers:
                hdr_btn.setVisible(False)
                group_body.setVisible(True)
            for key, btn in self.nav_buttons.items():
                _, short_code = self._nav_meta[key]
                btn.setText(short_code)
                btn.setFixedWidth(48)
                btn.setProperty("collapsed", True)
                btn.style().polish(btn)
        else:
            self.sidebar.setMinimumWidth(225)
            self.sidebar.setMaximumWidth(255)
            self._side_layout.setContentsMargins(12, 14, 12, 12)
            self._brand_row.setSpacing(8)
            self.brand_wrap.setVisible(True)
            self.logo_lbl.setVisible(bool(self._logo_path))
            self.lic_badge.setVisible(True)
            self.sidebar_toggle_btn.setText("◀")
            self.sidebar_toggle_btn.setToolTip("Collapse sidebar for wider workspace")
            self._nav_container.setMaximumWidth(16777215)
            for hdr_btn, group_body, group_title in self._group_headers:
                hdr_btn.setVisible(True)
                hdr_btn.setText(f"{'▸' if group_body.isHidden() else '▾'}  {group_title}")
            for key, btn in self.nav_buttons.items():
                label, _ = self._nav_meta[key]
                btn.setText(label)
                btn.setMinimumWidth(0)
                btn.setMaximumWidth(16777215)
                btn.setProperty("collapsed", False)
                btn.style().polish(btn)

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
