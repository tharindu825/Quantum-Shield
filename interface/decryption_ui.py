"""PySide6 Decryption and Recovery UI view supporting .qspq, recovery keys, password rewrap, and QS 1.x."""

from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from config.settings import QuantumShieldSettings
from core.decryption import decrypt_file, decrypt_folder, decrypt_legacy_v1_file
from core.encryption import rewrap_file_password
from interface.theme import DropTargetCard, PasswordInputRow, run_in_background
from licensing.license_manager import LicenseManager
from pqc.pqc_manager import PQCKeyManager
from recovery.recovery_decrypt import recover_file, recover_folder
from security.password_security import AuthRateLimiter


class DecryptionFrame(QWidget):
    """PySide6 panel for decrypting files/folders, recovery mode, and DEK password rotation."""

    def __init__(
        self,
        settings_getter: Callable[[], QuantumShieldSettings],
        folder_mode: bool = False,
        recovery_mode: bool = False,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.settings_getter = settings_getter
        self.folder_mode = folder_mode
        self.recovery_mode = recovery_mode
        self._worker = None

        settings = settings_getter()
        self.rate_limiter = AuthRateLimiter(
            max_attempts=settings.auth_max_attempts,
            lockout_seconds=settings.auth_lockout_seconds,
        )
        self._build_ui()
        self.reset()

    def configure_mode(self, folder_mode: bool = False, recovery_mode: bool = False) -> None:
        self.folder_mode = folder_mode
        self.recovery_mode = recovery_mode
        if recovery_mode:
            self.title_lbl.setText("Recovery Management (.qspq)")
            self.sub_lbl.setText("Recover encrypted files independently using your 256-bit QSREC key or .qsrec file.")
            self.auth_radios["recovery"].setChecked(True)
        elif folder_mode:
            self.title_lbl.setText("Decrypt Folder (.qspq)")
            self.sub_lbl.setText("Recursively verify and decrypt all .qspq archives inside a folder.")
        else:
            self.title_lbl.setText("Decrypt Files (.qspq / Legacy .qs)")
            self.sub_lbl.setText("Verify header & stream integrity and restore original files.")
        self.drop_card.set_folder_mode(folder_mode)
        self._update_method_fields()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 2, 10, 8)
        layout.setSpacing(10)

        self.title_lbl = QLabel("Decrypt Files (.qspq / Legacy .qs)")
        self.title_lbl.setObjectName("PageTitle")
        self.sub_lbl = QLabel("Verify header & stream integrity and restore original files.")
        self.sub_lbl.setObjectName("PageSubtitle")
        self.sub_lbl.setWordWrap(True)
        layout.addWidget(self.title_lbl)
        layout.addWidget(self.sub_lbl)

        self.drop_card = DropTargetCard(
            folder_mode=self.folder_mode,
            file_filter="All Files (*.*);;QuantumShield Encrypted (*.qspq *.qs)",
        )
        layout.addWidget(self.drop_card)

        # Unlock Method Card
        auth_card = QFrame()
        auth_card.setObjectName("Card")
        auth_layout = QVBoxLayout(auth_card)
        auth_layout.setContentsMargins(16, 10, 16, 10)
        auth_layout.setSpacing(4)

        sec1 = QLabel("Unlock Method")
        sec1.setObjectName("SectionTitle")
        auth_layout.addWidget(sec1)

        self.auth_group = QButtonGroup(self)
        self.auth_radios: dict[str, QRadioButton] = {}
        methods = [
            ("password", "Password (Mode 1 or Mode 3)"),
            ("pqc", "ML-KEM Private Key (.qskey)"),
            ("dual", "Dual-Factor (Password + ML-KEM Key)"),
            ("recovery", "Recovery Key (QSREC / .qsrec)"),
            ("legacy_v1", "Legacy QS 1.x (.qs) Password"),
        ]
        for idx, (val, text) in enumerate(methods):
            rb = QRadioButton(text)
            rb.toggled.connect(self._update_method_fields)
            self.auth_group.addButton(rb, idx)
            self.auth_radios[val] = rb
            auth_layout.addWidget(rb)
        layout.addWidget(auth_card)

        # Credentials Card
        cred_card = QFrame()
        cred_card.setObjectName("Card")
        grid = QGridLayout(cred_card)
        grid.setContentsMargins(16, 10, 16, 10)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(1, 1)

        sec2 = QLabel("Credentials")
        sec2.setObjectName("SectionTitle")
        grid.addWidget(sec2, 0, 0, 1, 3)

        grid.addWidget(QLabel("File Password:"), 1, 0)
        self.pw_row = PasswordInputRow("Enter file encryption password...")
        grid.addWidget(self.pw_row, 1, 1, 1, 2)

        grid.addWidget(QLabel("ML-KEM Key (.qskey):"), 2, 0)
        self.priv_edit = QLineEdit()
        self.priv_edit.setPlaceholderText("Select encrypted ML-KEM private key (.qskey)...")
        grid.addWidget(self.priv_edit, 2, 1)
        self.priv_btn = QPushButton("Select .qskey...")
        self.priv_btn.setObjectName("SecondaryButton")
        self.priv_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.priv_btn.clicked.connect(self._browse_priv)
        grid.addWidget(self.priv_btn, 2, 2)

        grid.addWidget(QLabel("Keystore Passphrase:"), 3, 0)
        self.priv_pw_row = PasswordInputRow("Enter passphrase for .qskey...")
        grid.addWidget(self.priv_pw_row, 3, 1, 1, 2)

        grid.addWidget(QLabel("Recovery Key / .qsrec:"), 4, 0)
        self.rec_edit = QLineEdit()
        self.rec_edit.setPlaceholderText("Paste QSREC-... key or select .qsrec file...")
        grid.addWidget(self.rec_edit, 4, 1)
        self.rec_btn = QPushButton("Load .qsrec...")
        self.rec_btn.setObjectName("SecondaryButton")
        self.rec_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rec_btn.clicked.connect(self._browse_rec)
        grid.addWidget(self.rec_btn, 4, 2)

        self.chk_preserve = QCheckBox("Preserve encrypted .qspq file(s) after decryption")
        grid.addWidget(self.chk_preserve, 5, 1, 1, 2)
        layout.addWidget(cred_card)

        # Progress & Action Card
        act_card = QFrame()
        act_card.setObjectName("Card")
        act_layout = QVBoxLayout(act_card)
        act_layout.setContentsMargins(16, 14, 16, 14)
        act_layout.setSpacing(10)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        act_layout.addWidget(self.progress)

        self.status_lbl = QLabel("Ready.")
        self.status_lbl.setObjectName("MutedLabel")
        self.status_lbl.setWordWrap(True)
        act_layout.addWidget(self.status_lbl)

        bottom_row = QHBoxLayout()
        bottom_row.addStretch()

        self.reset_btn = QPushButton("Reset")
        self.reset_btn.setObjectName("SecondaryButton")
        self.reset_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reset_btn.clicked.connect(self.reset)
        bottom_row.addWidget(self.reset_btn)

        self.rewrap_btn = QPushButton("Change Password")
        self.rewrap_btn.setToolTip("Rotate password via DEK rewrap without re-encrypting payload")
        self.rewrap_btn.setObjectName("SecondaryButton")
        self.rewrap_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rewrap_btn.clicked.connect(self._change_password)
        bottom_row.addWidget(self.rewrap_btn)

        self.decrypt_btn = QPushButton("Decrypt / Recover")
        self.decrypt_btn.setObjectName("PrimaryButton")
        self.decrypt_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.decrypt_btn.clicked.connect(self._start_decrypt)
        bottom_row.addWidget(self.decrypt_btn)

        act_layout.addLayout(bottom_row)
        layout.addWidget(act_card)
        layout.addStretch()

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def reset(self) -> None:
        """Clear all inputs, passwords, key paths, progress bar, and status."""
        self.drop_card.clear()
        self.auth_radios["recovery" if self.recovery_mode else "password"].setChecked(True)
        self.pw_row.setText("")
        self.priv_edit.setText("")
        self.priv_pw_row.setText("")
        self.rec_edit.setText("")
        self.chk_preserve.setChecked(True)
        self.progress.setValue(0)
        self.status_lbl.setText("Ready.")
        self._update_method_fields()

    def _current_method(self) -> str:
        for val, rb in self.auth_radios.items():
            if rb.isChecked():
                return val
        return "password"

    def _update_method_fields(self) -> None:
        method = self._current_method()
        needs_pw = method in ("password", "dual", "legacy_v1")
        needs_pqc = method in ("pqc", "dual")
        needs_rec = method == "recovery"

        self.pw_row.setEnabled(needs_pw)
        self.priv_edit.setEnabled(needs_pqc)
        self.priv_btn.setEnabled(needs_pqc)
        self.priv_pw_row.setEnabled(needs_pqc)
        self.rec_edit.setEnabled(needs_rec)
        self.rec_btn.setEnabled(needs_rec)

    def _browse_priv(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select ML-KEM Private Key (.qskey)",
            "",
            "QuantumShield Private Key (*.qskey);;All Files (*.*)",
        )
        if path:
            self.priv_edit.setText(path)

    def _browse_rec(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Recovery Key File (.qsrec / .key)",
            "",
            "Recovery Key (*.qsrec *.key);;All Files (*.*)",
        )
        if path:
            self.rec_edit.setText(path)

    def _set_busy(self, busy: bool) -> None:
        self.decrypt_btn.setEnabled(not busy)
        self.reset_btn.setEnabled(not busy)
        self.rewrap_btn.setEnabled(not busy)

    def _start_decrypt(self) -> None:
        try:
            LicenseManager().get_active_license(required_features={"decryption"})
        except Exception as exc:
            QMessageBox.critical(self, "License Required", str(exc))
            return

        target = self.drop_card.path()
        if not target:
            QMessageBox.warning(self, "Missing Target", "Please drop or browse for an encrypted file or folder.")
            return

        method = self._current_method()
        pw = self.pw_row.text() or None
        pqc_priv = None
        if method in ("pqc", "dual"):
            priv_path = self.priv_edit.text().strip()
            if not priv_path:
                QMessageBox.warning(self, "Missing Private Key", "Select your .qskey ML-KEM private key file.")
                return
            try:
                ktype, _, pqc_priv, _ = PQCKeyManager.load_private_key(priv_path, self.priv_pw_row.text())
                if ktype != "KEM":
                    raise ValueError("Selected key is not an ML-KEM key.")
            except Exception as exc:
                QMessageBox.critical(self, "Keystore Error", str(exc))
                return

        rec_val = self.rec_edit.text().strip()
        preserve = self.chk_preserve.isChecked()
        folder_mode = self.folder_mode

        self._set_busy(True)
        self.progress.setValue(0)
        self.status_lbl.setText("Verifying credentials and decrypting...")

        def _work(progress_cb):
            if method == "recovery":
                if folder_mode:
                    return ("folder", *recover_folder(target, rec_val, preserve_original=preserve))
                return ("file", recover_file(target, rec_val, preserve_original=preserve, progress_cb=progress_cb), [])
            if method == "legacy_v1":
                if folder_mode:
                    raise ValueError("Select a single .qs file for legacy QS 1.x decryption.")
                out = decrypt_legacy_v1_file(target, password=pw, preserve_original=preserve)
                return ("legacy", out, [])

            if folder_mode:
                res_list, errs = decrypt_folder(
                    folder_path=target,
                    password=pw if method in ("password", "dual") else None,
                    pqc_private_key=pqc_priv,
                    preserve_original=preserve,
                    rate_limiter=self.rate_limiter,
                )
                return ("folder", res_list, errs)

            res = decrypt_file(
                input_path=target,
                password=pw if method in ("password", "dual") else None,
                pqc_private_key=pqc_priv,
                preserve_original=preserve,
                rate_limiter=self.rate_limiter,
                rate_limit_scope=target,
                progress_cb=progress_cb,
            )
            return ("file", res, [])

        def _on_prog(done: int, total: int) -> None:
            if total > 0:
                self.progress.setValue(int((done / total) * 100))

        def _on_done(payload) -> None:
            self._set_busy(False)
            self.progress.setValue(100)
            kind, data, errs = payload
            if kind == "file":
                self.status_lbl.setText(f"Decrypted -> {data.output_path.name}")
                QMessageBox.information(self, "Decryption Complete", f"Restored: {data.output_path}")
            elif kind == "legacy":
                self.status_lbl.setText(f"Legacy QS 1.x Restored -> {data.name}")
                QMessageBox.information(self, "Legacy Decryption Complete", f"Restored: {data}")
            else:
                self.status_lbl.setText(f"Decrypted {len(data)} file(s), {len(errs)} error(s).")
                QMessageBox.information(
                    self,
                    "Folder Decryption Complete",
                    f"Restored: {len(data)} file(s)\nErrors: {len(errs)}",
                )

        def _on_err(exc: Exception) -> None:
            self._set_busy(False)
            self.status_lbl.setText(f"Error: {exc}")
            QMessageBox.critical(self, "Decryption Failed", str(exc))

        self._worker = run_in_background(
            self, _work, on_progress=_on_prog, on_success=_on_done, on_error=_on_err
        )

    def _change_password(self) -> None:
        target = self.drop_card.path()
        if not target or not Path(target).is_file():
            QMessageBox.warning(self, "Select File", "Select a single .qspq file to rewrap its DEK password.")
            return
        old_pw = self.pw_row.text()
        if not old_pw:
            QMessageBox.warning(self, "Current Password", "Enter the current password in the File Password box first.")
            return
        new_pw, ok1 = QInputDialog.getText(
            self, "New Password", "Enter new strong password:", QLineEdit.EchoMode.Password
        )
        if not ok1 or not new_pw:
            return
        confirm, ok2 = QInputDialog.getText(
            self, "Confirm New Password", "Confirm new password:", QLineEdit.EchoMode.Password
        )
        if not ok2 or new_pw != confirm:
            QMessageBox.critical(self, "Mismatch", "New passwords do not match.")
            return
        try:
            rewrap_file_password(target, new_password=new_pw, old_password=old_pw)
            QMessageBox.information(
                self, "Password Updated", "DEK rewrapped cleanly without re-encrypting file data."
            )
        except Exception as exc:
            QMessageBox.critical(self, "Rewrap Failed", str(exc))
