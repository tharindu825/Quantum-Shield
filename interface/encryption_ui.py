"""PySide6 Encryption UI view supporting File & Folder encryption across Modes 1, 2, and 3."""

from typing import Callable, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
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

from config.algorithms import EncryptionMode, KEMAlgorithm, SecurityProfile
from config.settings import QuantumShieldSettings
from core.encryption import encrypt_file, encrypt_folder
from interface.theme import DropTargetCard, PasswordInputRow, run_in_background
from licensing.license_manager import LicenseManager
from pqc.pqc_manager import PQCKeyManager
from recovery.recovery_generator import generate_recovery_key
from security.password_security import estimate_password_strength

MODE_DESCRIPTIONS = {
    EncryptionMode.STANDARD_SECURE: (
        "Mode 1 — Standard Secure: Password + Argon2id + XChaCha20-Poly1305. "
        "Ideal for local password-based encryption."
    ),
    EncryptionMode.POST_QUANTUM: (
        "Mode 2 — Post-Quantum: ML-KEM (FIPS 203) + XChaCha20-Poly1305. "
        "Encrypts files for a recipient's post-quantum public key (.qspub)."
    ),
    EncryptionMode.MAXIMUM_PROTECTION: (
        "Mode 3 — Maximum Protection (Recommended): Password + ML-KEM + XChaCha20-Poly1305. "
        "Provides independent password and post-quantum key access."
    ),
}


class EncryptionFrame(QWidget):
    """PySide6 panel for encrypting files or folders into .qspq format."""

    def __init__(
        self,
        settings_getter: Callable[[], QuantumShieldSettings],
        folder_mode: bool = False,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.settings_getter = settings_getter
        self.folder_mode = folder_mode
        self._worker = None
        self._build_ui()
        self.reset()

    def set_folder_mode(self, folder_mode: bool) -> None:
        self.folder_mode = folder_mode
        self.title_lbl.setText("Encrypt Folder (.qspq)" if folder_mode else "Encrypt Files (.qspq)")
        self.sub_lbl.setText(
            "Recursively encrypt all eligible files inside a directory using DEK-based .qspq streaming."
            if folder_mode
            else "Protect individual files with Argon2id, ML-KEM (FIPS 203), and XChaCha20-Poly1305."
        )
        self.drop_card.set_folder_mode(folder_mode)

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 10, 12)
        layout.setSpacing(14)

        self.title_lbl = QLabel("Encrypt Files (.qspq)")
        self.title_lbl.setObjectName("PageTitle")
        self.sub_lbl = QLabel(
            "Protect individual files with Argon2id, ML-KEM (FIPS 203), and XChaCha20-Poly1305."
        )
        self.sub_lbl.setObjectName("PageSubtitle")
        self.sub_lbl.setWordWrap(True)
        layout.addWidget(self.title_lbl)
        layout.addWidget(self.sub_lbl)

        # Target drop zone
        self.drop_card = DropTargetCard(folder_mode=self.folder_mode)
        layout.addWidget(self.drop_card)

        # Mode & Profile card
        mode_card = QFrame()
        mode_card.setObjectName("Card")
        mode_layout = QVBoxLayout(mode_card)
        mode_layout.setContentsMargins(16, 14, 16, 14)
        mode_layout.setSpacing(8)

        sec1 = QLabel("Protection Mode & Security Profile")
        sec1.setObjectName("SectionTitle")
        mode_layout.addWidget(sec1)

        self.mode_group = QButtonGroup(self)
        self.mode_radios: dict[EncryptionMode, QRadioButton] = {}
        for m, text in [
            (EncryptionMode.STANDARD_SECURE, "Mode 1: Standard Secure (Password + Argon2id)"),
            (EncryptionMode.POST_QUANTUM, "Mode 2: Post-Quantum (ML-KEM Recipient Key)"),
            (EncryptionMode.MAXIMUM_PROTECTION, "Mode 3: Maximum Protection (Password + ML-KEM)"),
        ]:
            rb = QRadioButton(text)
            rb.toggled.connect(self._update_mode_fields)
            self.mode_group.addButton(rb, int(m))
            self.mode_radios[m] = rb
            mode_layout.addWidget(rb)

        self.mode_desc_lbl = QLabel("")
        self.mode_desc_lbl.setObjectName("MutedLabel")
        self.mode_desc_lbl.setWordWrap(True)
        mode_layout.addWidget(self.mode_desc_lbl)

        prof_row = QHBoxLayout()
        prof_row.addWidget(QLabel("Security Profile:"))
        self.profile_group = QButtonGroup(self)
        self.profile_radios: dict[SecurityProfile, QRadioButton] = {}
        for p, text in [
            (SecurityProfile.STANDARD, "Standard (ML-KEM-768)"),
            (SecurityProfile.HIGH, "High (ML-KEM-1024)"),
        ]:
            rb = QRadioButton(text)
            self.profile_group.addButton(rb, int(p))
            self.profile_radios[p] = rb
            prof_row.addWidget(rb)
        prof_row.addStretch()
        mode_layout.addLayout(prof_row)
        layout.addWidget(mode_card)

        # Credentials card
        cred_card = QFrame()
        cred_card.setObjectName("Card")
        grid = QGridLayout(cred_card)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        grid.setColumnStretch(1, 1)

        sec2 = QLabel("Credentials & Keys")
        sec2.setObjectName("SectionTitle")
        grid.addWidget(sec2, 0, 0, 1, 3)

        grid.addWidget(QLabel("Password:"), 1, 0)
        self.pw_row = PasswordInputRow("Enter strong password or passphrase...")
        self.pw_row.textChanged.connect(self._update_strength)
        grid.addWidget(self.pw_row, 1, 1)
        self.pw_strength_lbl = QLabel("")
        self.pw_strength_lbl.setObjectName("MutedLabel")
        self.pw_strength_lbl.setMinimumWidth(95)
        grid.addWidget(self.pw_strength_lbl, 1, 2)

        grid.addWidget(QLabel("Confirm Password:"), 2, 0)
        self.confirm_row = PasswordInputRow("Re-enter password...")
        grid.addWidget(self.confirm_row, 2, 1)

        grid.addWidget(QLabel("Recipient (.qspub):"), 3, 0)
        self.pub_edit = QLineEdit()
        self.pub_edit.setPlaceholderText("Select recipient ML-KEM public key (.qspub)...")
        grid.addWidget(self.pub_edit, 3, 1)
        self.pub_btn = QPushButton("Select Key...")
        self.pub_btn.setObjectName("SecondaryButton")
        self.pub_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.pub_btn.clicked.connect(self._browse_pub)
        grid.addWidget(self.pub_btn, 3, 2)

        self.chk_recovery = QCheckBox("Enable Recovery Protection (256-bit key)")
        self.chk_preserve = QCheckBox("Preserve Original File(s) (Recommended)")
        self.chk_dual = QCheckBox("Require Password + ML-KEM Key (Dual-Factor)")
        grid.addWidget(self.chk_recovery, 4, 1, 1, 2)
        grid.addWidget(self.chk_preserve, 5, 1, 1, 2)
        grid.addWidget(self.chk_dual, 6, 1, 1, 2)
        layout.addWidget(cred_card)

        # Progress & Action card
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

        self.encrypt_btn = QPushButton("Encrypt Now")
        self.encrypt_btn.setObjectName("PrimaryButton")
        self.encrypt_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.encrypt_btn.clicked.connect(self._start_encrypt)
        bottom_row.addWidget(self.encrypt_btn)

        act_layout.addLayout(bottom_row)
        layout.addWidget(act_card)
        layout.addStretch()

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def reset(self) -> None:
        """Clear all inputs, passwords, progress bar, and status from the previous operation."""
        settings = self.settings_getter()
        self.drop_card.clear()
        self.mode_radios[settings.default_mode].setChecked(True)
        self.profile_radios[settings.default_profile].setChecked(True)
        self.pw_row.setText("")
        self.confirm_row.setText("")
        self.pub_edit.setText("")
        self.chk_recovery.setChecked(True)
        self.chk_preserve.setChecked(settings.preserve_original)
        self.chk_dual.setChecked(settings.require_dual_factor_mode3)
        self.pw_strength_lbl.setText("")
        self.progress.setValue(0)
        self.status_lbl.setText("Ready.")
        self._update_mode_fields()

    def _current_mode(self) -> EncryptionMode:
        checked_id = self.mode_group.checkedId()
        return EncryptionMode(checked_id if checked_id > 0 else EncryptionMode.MAXIMUM_PROTECTION)

    def _current_profile(self) -> SecurityProfile:
        checked_id = self.profile_group.checkedId()
        return SecurityProfile(checked_id if checked_id > 0 else SecurityProfile.STANDARD)

    def _update_mode_fields(self) -> None:
        mode = self._current_mode()
        self.mode_desc_lbl.setText(MODE_DESCRIPTIONS[mode])
        needs_pw = mode in (EncryptionMode.STANDARD_SECURE, EncryptionMode.MAXIMUM_PROTECTION)
        needs_pqc = mode in (EncryptionMode.POST_QUANTUM, EncryptionMode.MAXIMUM_PROTECTION)
        self.pw_row.setEnabled(needs_pw)
        self.confirm_row.setEnabled(needs_pw)
        self.pub_edit.setEnabled(needs_pqc)
        self.pub_btn.setEnabled(needs_pqc)
        self.chk_dual.setEnabled(mode == EncryptionMode.MAXIMUM_PROTECTION)

    def _update_strength(self) -> None:
        pw = self.pw_row.text()
        if not pw:
            self.pw_strength_lbl.setText("")
            return
        res = estimate_password_strength(pw)
        color = "#34d399" if res.valid else ("#fbbf24" if res.score >= 40 else "#f87171")
        self.pw_strength_lbl.setText(f"{res.label} ({res.score}/100)")
        self.pw_strength_lbl.setStyleSheet(f"color: {color}; font-weight: 600;")

    def _browse_pub(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Recipient ML-KEM Public Key (.qspub)",
            "",
            "QuantumShield Public Key (*.qspub);;All Files (*.*)",
        )
        if path:
            self.pub_edit.setText(path)

    def _set_busy(self, busy: bool) -> None:
        self.encrypt_btn.setEnabled(not busy)
        self.reset_btn.setEnabled(not busy)

    def _start_encrypt(self) -> None:
        try:
            LicenseManager().get_active_license(required_features={"encryption"})
        except Exception as exc:
            QMessageBox.critical(self, "License Required", str(exc))
            return

        target = self.drop_card.path()
        if not target:
            QMessageBox.warning(self, "Missing Target", "Please drop or browse for a source file or folder.")
            return

        mode = self._current_mode()
        profile = self._current_profile()
        pw = self.pw_row.text()
        if mode in (EncryptionMode.STANDARD_SECURE, EncryptionMode.MAXIMUM_PROTECTION):
            if pw != self.confirm_row.text():
                QMessageBox.critical(self, "Password Mismatch", "Passwords do not match.")
                return
            check = estimate_password_strength(pw)
            if not check.valid:
                QMessageBox.critical(self, "Weak Password", " ".join(check.feedback))
                return

        recipients = None
        if mode in (EncryptionMode.POST_QUANTUM, EncryptionMode.MAXIMUM_PROTECTION):
            pub_file = self.pub_edit.text().strip()
            if not pub_file:
                QMessageBox.warning(self, "Missing Public Key", "Select a recipient .qspub ML-KEM key.")
                return
            try:
                bundle = PQCKeyManager.load_public_key(pub_file)
                if bundle.key_type != "KEM":
                    raise ValueError("Selected key is not an ML-KEM key.")
            except Exception as exc:
                QMessageBox.critical(self, "Key Error", str(exc))
                return
            kem_alg = KEMAlgorithm.ML_KEM_1024 if "1024" in bundle.algorithm else KEMAlgorithm.ML_KEM_768
            recipients = [(kem_alg, bundle.public_key)]

        rec_bundle = None
        rec_save_path = ""
        if self.chk_recovery.isChecked():
            rec_bundle = generate_recovery_key()
            rec_save_path, _ = QFileDialog.getSaveFileName(
                self,
                "Save Recovery Key (.qsrec) to a Separate Safe Location",
                f"recovery_{rec_bundle.key_id.hex()}.qsrec",
                "QuantumShield Recovery Key (*.qsrec)",
            )

        settings = self.settings_getter()
        argon2_params = settings.get_argon2_params()
        preserve = self.chk_preserve.isChecked()
        dual_factor = self.chk_dual.isChecked() and mode == EncryptionMode.MAXIMUM_PROTECTION
        folder_mode = self.folder_mode

        self._set_busy(True)
        self.progress.setValue(0)
        self.status_lbl.setText("Deriving keys and encrypting...")

        def _work(progress_cb):
            if folder_mode:
                res_list, errs = encrypt_folder(
                    folder_path=target,
                    mode=mode,
                    profile=profile,
                    password=pw if mode != EncryptionMode.POST_QUANTUM else None,
                    recipient_public_keys=recipients,
                    recovery_key=rec_bundle,
                    preserve_original=preserve,
                    require_dual_factor=dual_factor,
                    argon2_params=argon2_params,
                )
                return ("folder", res_list, errs)
            res = encrypt_file(
                input_path=target,
                mode=mode,
                profile=profile,
                password=pw if mode != EncryptionMode.POST_QUANTUM else None,
                recipient_public_keys=recipients,
                recovery_key=rec_bundle,
                preserve_original=preserve,
                require_dual_factor=dual_factor,
                argon2_params=argon2_params,
                progress_cb=progress_cb,
            )
            return ("file", res, [])

        def _on_prog(done: int, total: int) -> None:
            if total > 0:
                self.progress.setValue(int((done / total) * 100))

        def _on_done(payload) -> None:
            self._set_busy(False)
            self.progress.setValue(100)
            kind, res_data, errs = payload
            if rec_bundle is not None and rec_save_path:
                rec_bundle.save_qsrec(rec_save_path)

            rec_msg = ""
            if rec_bundle is not None:
                rec_msg = f"\n\nRecovery Key (store safely & separately):\n{rec_bundle.formatted_key}"
                if rec_save_path:
                    rec_msg += f"\nSaved to: {rec_save_path}"

            if kind == "file":
                self.status_lbl.setText(f"Encrypted -> {res_data.output_path.name}")
                QMessageBox.information(
                    self,
                    "Encryption Complete",
                    f"Output: {res_data.output_path}\nMode: {res_data.mode.name}{rec_msg}",
                )
            else:
                self.status_lbl.setText(f"Encrypted {len(res_data)} file(s), {len(errs)} error(s).")
                QMessageBox.information(
                    self,
                    "Folder Encryption Complete",
                    f"Encrypted: {len(res_data)} file(s)\nErrors: {len(errs)}{rec_msg}",
                )

        def _on_err(exc: Exception) -> None:
            self._set_busy(False)
            self.status_lbl.setText(f"Error: {exc}")
            QMessageBox.critical(self, "Encryption Failed", str(exc))

        self._worker = run_in_background(
            self, _work, on_progress=_on_prog, on_success=_on_done, on_error=_on_err
        )
