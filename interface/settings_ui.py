"""PySide6 Settings, PQC Key Management, Licensing, Security Audit, and About views."""

from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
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
    QListWidget,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from config.algorithms import EncryptionMode, KEMAlgorithm, SecurityProfile, SignatureAlgorithm
from config.settings import QuantumShieldSettings
from core.key_derivation import benchmark_argon2
from interface.theme import run_in_background, wrap_in_scroll_area
from licensing.license_manager import LicenseManager
from pqc.pqc_manager import PQCKeyManager
from security.audit import run_security_audit
from security.integrity import sign_file_detached, verify_file_detached


class SettingsFrame(QWidget):
    """Security Settings configuration and Argon2id benchmarking view."""

    def __init__(
        self,
        settings: QuantumShieldSettings,
        on_save: Callable[[QuantumShieldSettings], None],
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.settings = settings
        self.on_save = on_save
        self._worker = None
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 10, 12)
        layout.setSpacing(14)

        title = QLabel("Security Settings")
        title.setObjectName("PageTitle")
        sub = QLabel("Configure default encryption modes, NIST security profiles, and Argon2id memory-hardness.")
        sub.setObjectName("PageSubtitle")
        layout.addWidget(title)
        layout.addWidget(sub)

        card = QFrame()
        card.setObjectName("Card")
        c_layout = QVBoxLayout(card)
        c_layout.setContentsMargins(18, 16, 18, 16)
        c_layout.setSpacing(10)

        sec1 = QLabel("Default Encryption Mode")
        sec1.setObjectName("SectionTitle")
        c_layout.addWidget(sec1)

        self.mode_group = QButtonGroup(self)
        self.mode_radios: dict[EncryptionMode, QRadioButton] = {}
        for m, text in [
            (EncryptionMode.STANDARD_SECURE, "Mode 1: Standard Secure (Password + Argon2id)"),
            (EncryptionMode.POST_QUANTUM, "Mode 2: Post-Quantum (ML-KEM)"),
            (EncryptionMode.MAXIMUM_PROTECTION, "Mode 3: Maximum Protection (Recommended)"),
        ]:
            rb = QRadioButton(text)
            self.mode_group.addButton(rb, int(m))
            self.mode_radios[m] = rb
            c_layout.addWidget(rb)
        self.mode_radios[self.settings.default_mode].setChecked(True)

        sec2 = QLabel("Default Security Profile")
        sec2.setObjectName("SectionTitle")
        c_layout.addWidget(sec2)

        self.profile_group = QButtonGroup(self)
        self.profile_radios: dict[SecurityProfile, QRadioButton] = {}
        for p, text in [
            (SecurityProfile.STANDARD, "Standard (ML-KEM-768, ML-DSA-65, 256 MiB Argon2id)"),
            (SecurityProfile.HIGH, "High (ML-KEM-1024, ML-DSA-87, 512 MiB Argon2id)"),
        ]:
            rb = QRadioButton(text)
            self.profile_group.addButton(rb, int(p))
            self.profile_radios[p] = rb
            c_layout.addWidget(rb)
        self.profile_radios[self.settings.default_profile].setChecked(True)

        sec3 = QLabel("Argon2id KDF Parameters")
        sec3.setObjectName("SectionTitle")
        c_layout.addWidget(sec3)

        kdf_row = QHBoxLayout()
        self.mem_spin = QSpinBox()
        self.mem_spin.setRange(8, 2048)
        self.mem_spin.setValue(self.settings.argon2_memory_kib // 1024)
        self.mem_spin.setSuffix(" MiB")

        self.iter_spin = QSpinBox()
        self.iter_spin.setRange(1, 100)
        self.iter_spin.setValue(self.settings.argon2_iterations)

        self.par_spin = QSpinBox()
        self.par_spin.setRange(1, 64)
        self.par_spin.setValue(self.settings.argon2_parallelism)

        kdf_row.addWidget(QLabel("Memory:"))
        kdf_row.addWidget(self.mem_spin)
        kdf_row.addSpacing(12)
        kdf_row.addWidget(QLabel("Iterations:"))
        kdf_row.addWidget(self.iter_spin)
        kdf_row.addSpacing(12)
        kdf_row.addWidget(QLabel("Threads:"))
        kdf_row.addWidget(self.par_spin)
        kdf_row.addStretch()
        c_layout.addLayout(kdf_row)

        bench_row = QHBoxLayout()
        self.bench_btn = QPushButton("Benchmark Argon2id on This PC")
        self.bench_btn.setObjectName("SecondaryButton")
        self.bench_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.bench_btn.clicked.connect(self._benchmark)
        self.bench_lbl = QLabel("Not benchmarked yet in this session.")
        self.bench_lbl.setObjectName("MutedLabel")
        bench_row.addWidget(self.bench_btn)
        bench_row.addWidget(self.bench_lbl, stretch=1)
        c_layout.addLayout(bench_row)

        self.chk_preserve = QCheckBox("Preserve original files by default after encryption/decryption")
        self.chk_preserve.setChecked(self.settings.preserve_original)
        c_layout.addWidget(self.chk_preserve)

        save_row = QHBoxLayout()
        save_row.addStretch()
        save_btn = QPushButton("Save Settings")
        save_btn.setObjectName("PrimaryButton")
        save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        save_btn.clicked.connect(self._save)
        save_row.addWidget(save_btn)
        c_layout.addLayout(save_row)

        layout.addWidget(card)
        layout.addStretch()
        scroll.setWidget(container)
        outer.addWidget(scroll)

    def _benchmark(self) -> None:
        self.bench_btn.setEnabled(False)
        self.bench_lbl.setText("Running Argon2id benchmark...")

        def _work(_):
            return benchmark_argon2()

        def _done(res) -> None:
            self.bench_btn.setEnabled(True)
            params, elapsed = res
            self.mem_spin.setValue(params.memory_kib // 1024)
            self.iter_spin.setValue(params.iterations)
            self.par_spin.setValue(params.parallelism)
            self.bench_lbl.setText(
                f"Recommended: {params.memory_kib // 1024} MiB, t={params.iterations}, p={params.parallelism} ({elapsed:.0f} ms)"
            )

        def _err(exc: Exception) -> None:
            self.bench_btn.setEnabled(True)
            self.bench_lbl.setText(f"Error: {exc}")

        self._worker = run_in_background(self, _work, on_success=_done, on_error=_err)

    def _save(self) -> None:
        try:
            self.settings.default_mode = EncryptionMode(self.mode_group.checkedId())
            self.settings.default_profile = SecurityProfile(self.profile_group.checkedId())
            self.settings.argon2_memory_kib = self.mem_spin.value() * 1024
            self.settings.argon2_iterations = self.iter_spin.value()
            self.settings.argon2_parallelism = self.par_spin.value()
            self.settings.preserve_original = self.chk_preserve.isChecked()
            self.settings.get_argon2_params().validate()
            self.settings.save()
            self.on_save(self.settings)
            QMessageBox.information(self, "Saved", "Security settings saved.")
        except Exception as exc:
            QMessageBox.critical(self, "Invalid Settings", str(exc))


class PQCKeysFrame(QWidget):
    """PQC Key Management (ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA) and File Signing view."""

    def __init__(
        self,
        settings_getter: Callable[[], QuantumShieldSettings],
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.settings_getter = settings_getter
        self._build_ui()
        self.refresh_keys()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 10, 12)
        layout.setSpacing(12)

        title = QLabel("Post-Quantum Key Management")
        title.setObjectName("PageTitle")
        sub = QLabel("Generate ML-KEM recipient keys, ML-DSA / SLH-DSA signing keys, and detached .qssig signatures.")
        sub.setObjectName("PageSubtitle")
        sub.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(sub)

        card = QFrame()
        card.setObjectName("Card")
        c_layout = QVBoxLayout(card)
        c_layout.setContentsMargins(16, 14, 16, 14)
        c_layout.setSpacing(10)

        btn_grid = QGridLayout()
        btn_grid.setSpacing(8)
        key_btns = [
            ("+ ML-KEM-768", lambda: self._gen_kem(KEMAlgorithm.ML_KEM_768), True, 0, 0),
            ("+ ML-KEM-1024", lambda: self._gen_kem(KEMAlgorithm.ML_KEM_1024), False, 0, 1),
            ("+ ML-DSA-65", lambda: self._gen_sig(SignatureAlgorithm.ML_DSA_65), False, 0, 2),
            ("+ SLH-DSA", lambda: self._gen_sig(SignatureAlgorithm.SLH_DSA_SHAKE_128S), False, 1, 0),
        ]
        for label, cb, primary, r, c in key_btns:
            btn = QPushButton(label)
            btn.setObjectName("PrimaryButton" if primary else "SecondaryButton")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(cb)
            btn_grid.addWidget(btn, r, c)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.setObjectName("SecondaryButton")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.clicked.connect(self.refresh_keys)
        btn_grid.addWidget(refresh_btn, 1, 2)
        c_layout.addLayout(btn_grid)

        self.key_list = QListWidget()
        self.key_list.setMinimumHeight(180)
        c_layout.addWidget(self.key_list, stretch=1)

        sign_row = QHBoxLayout()
        sign_btn = QPushButton("Sign File (.qssig)")
        sign_btn.setObjectName("SecondaryButton")
        sign_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        sign_btn.clicked.connect(self._sign_file)

        verify_btn = QPushButton("Verify File (.qssig)")
        verify_btn.setObjectName("SecondaryButton")
        verify_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        verify_btn.clicked.connect(self._verify_file)

        sign_row.addWidget(sign_btn)
        sign_row.addWidget(verify_btn)
        sign_row.addStretch()
        c_layout.addLayout(sign_row)

        layout.addWidget(card, stretch=1)
        outer.addWidget(wrap_in_scroll_area(container))

    def refresh_keys(self) -> None:
        self.key_list.clear()
        mgr = PQCKeyManager(keystore_dir=self.settings_getter().keystore_dir)
        for item in mgr.list_keys():
            self.key_list.addItem(
                f"[{item['key_type']}] {item['algorithm']:20s} | id={item['key_id']} | {item['label']} -> {item['pub_path']}"
            )

    def _prompt_label_pw(self, title: str) -> Optional[tuple[str, str]]:
        label, ok1 = QInputDialog.getText(self, title, "Key label (e.g., alice-laptop):")
        if not ok1 or not label.strip():
            return None
        pw, ok2 = QInputDialog.getText(
            self, title, "Passphrase to encrypt private key (.qskey):", QLineEdit.EchoMode.Password
        )
        if not ok2 or not pw:
            return None
        return label.strip(), pw

    def _gen_kem(self, alg: KEMAlgorithm) -> None:
        res = self._prompt_label_pw(f"Generate {alg.label}")
        if not res:
            return
        label, pw = res
        settings = self.settings_getter()
        mgr = PQCKeyManager(keystore_dir=settings.keystore_dir, argon2_params=settings.get_argon2_params())
        pub_p, priv_p, _ = mgr.create_kem_keypair(label, pw, alg)
        self.refresh_keys()
        QMessageBox.information(self, "Keypair Created", f"Public: {pub_p}\nPrivate (encrypted): {priv_p}")

    def _gen_sig(self, alg: SignatureAlgorithm) -> None:
        res = self._prompt_label_pw(f"Generate {alg.value}")
        if not res:
            return
        label, pw = res
        settings = self.settings_getter()
        mgr = PQCKeyManager(keystore_dir=settings.keystore_dir, argon2_params=settings.get_argon2_params())
        pub_p, priv_p, _ = mgr.create_signing_keypair(label, pw, alg)
        self.refresh_keys()
        QMessageBox.information(self, "Signing Keypair Created", f"Public: {pub_p}\nPrivate (encrypted): {priv_p}")

    def _sign_file(self) -> None:
        target, _ = QFileDialog.getOpenFileName(self, "Select File to Sign")
        if not target:
            return
        priv_path, _ = QFileDialog.getOpenFileName(
            self, "Select Signing Private Key (.qskey)", "", "Key (*.qskey)"
        )
        if not priv_path:
            return
        pw, ok = QInputDialog.getText(self, "Unlock Key", "Enter keystore password:", QLineEdit.EchoMode.Password)
        if not ok or not pw:
            return
        try:
            ktype, alg_name, priv, _ = PQCKeyManager.load_private_key(priv_path, pw)
            if ktype != "SIG":
                raise ValueError("Selected key is not a signing key.")
            out = sign_file_detached(target, priv, SignatureAlgorithm(alg_name))
            QMessageBox.information(self, "Signed", f"Detached PQC signature created:\n{out}")
        except Exception as exc:
            QMessageBox.critical(self, "Signing Failed", str(exc))

    def _verify_file(self) -> None:
        target, _ = QFileDialog.getOpenFileName(self, "Select Original File")
        if not target:
            return
        sig_path, _ = QFileDialog.getOpenFileName(self, "Select Signature (.qssig)", "", "Signature (*.qssig)")
        if not sig_path:
            return
        pub_path, _ = QFileDialog.getOpenFileName(self, "Select Signer Public Key (.qspub)", "", "Public Key (*.qspub)")
        if not pub_path:
            return
        try:
            bundle = PQCKeyManager.load_public_key(pub_path)
            ok, msg = verify_file_detached(target, sig_path, bundle.public_key)
            if ok:
                QMessageBox.information(self, "Signature Valid", msg)
            else:
                QMessageBox.critical(self, "Signature Invalid", msg)
        except Exception as exc:
            QMessageBox.critical(self, "Verification Error", str(exc))


class LicenseFrame(QWidget):
    """ML-DSA License Management view."""

    def __init__(self, on_change: Callable[[], None], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.on_change = on_change
        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 10, 12)
        layout.setSpacing(12)

        title = QLabel("License Management (ML-DSA)")
        title.setObjectName("PageTitle")
        sub = QLabel("Post-quantum signed license verification using NIST FIPS 204 (ML-DSA).")
        sub.setObjectName("PageSubtitle")
        sub.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(sub)

        card = QFrame()
        card.setObjectName("Card")
        c_layout = QVBoxLayout(card)
        c_layout.setContentsMargins(18, 16, 18, 16)
        c_layout.setSpacing(14)

        self.info_lbl = QLabel("")
        self.info_lbl.setWordWrap(True)
        self.info_lbl.setStyleSheet("font-family: 'Consolas', monospace; font-size: 9.5pt; line-height: 1.5;")
        c_layout.addWidget(self.info_lbl)

        btn_row = QHBoxLayout()
        import_btn = QPushButton("Import License (.qslic)")
        import_btn.setObjectName("PrimaryButton")
        import_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        import_btn.clicked.connect(self._import_lic)
        btn_row.addWidget(import_btn)
        btn_row.addStretch()
        c_layout.addLayout(btn_row)

        layout.addWidget(card)
        layout.addStretch()
        outer.addWidget(wrap_in_scroll_area(container))

    def refresh(self) -> None:
        ok, lic, msg = LicenseManager().check_status()
        if ok and lic:
            self.info_lbl.setText(
                f"Status              : VALID\n"
                f"License ID          : {lic.license_id}\n"
                f"Issued To           : {lic.issued_to}\n"
                f"Edition             : {lic.software_edition}\n"
                f"Signature Algorithm : {lic.signature_algorithm.value}\n"
                f"Expires             : {lic.expiration_date.strftime('%Y-%m-%d %H:%M UTC')}\n"
                f"Max Devices         : {lic.max_devices}\n"
                f"Permitted Features  : {', '.join(sorted(lic.permitted_features))}\n"
                f"Source File         : {lic.source_path}"
            )
        else:
            self.info_lbl.setText(f"Status: INVALID / MISSING\n\n{msg}")

    def _import_lic(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select .qslic License", "", "QuantumShield License (*.qslic)"
        )
        if not path:
            return
        try:
            LicenseManager().install_license(path)
            self.refresh()
            self.on_change()
            QMessageBox.information(self, "License Installed", "ML-DSA license verified and installed.")
        except Exception as exc:
            QMessageBox.critical(self, "Invalid License", str(exc))


class AuditFrame(QWidget):
    """Security Audit runner view."""

    def __init__(
        self,
        settings_getter: Callable[[], QuantumShieldSettings],
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.settings_getter = settings_getter
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 10, 12)
        layout.setSpacing(12)

        title = QLabel("Security Audit")
        title.setObjectName("PageTitle")
        sub = QLabel("Verify PQC primitives, Argon2id strength, ML-DSA licensing, and scan folders for legacy files.")
        sub.setObjectName("PageSubtitle")
        sub.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(sub)

        card = QFrame()
        card.setObjectName("Card")
        c_layout = QVBoxLayout(card)
        c_layout.setContentsMargins(16, 14, 16, 14)
        c_layout.setSpacing(10)

        top = QHBoxLayout()
        top.addWidget(QLabel("Optional Folder:"))
        self.folder_edit = QLineEdit()
        self.folder_edit.setPlaceholderText("Leave empty for system audit, or select a folder to scan...")
        top.addWidget(self.folder_edit, stretch=1)

        browse_btn = QPushButton("Browse...")
        browse_btn.setObjectName("SecondaryButton")
        browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        browse_btn.clicked.connect(self._browse)
        top.addWidget(browse_btn)

        run_btn = QPushButton("Run Audit")
        run_btn.setObjectName("PrimaryButton")
        run_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        run_btn.clicked.connect(self._run)
        top.addWidget(run_btn)
        c_layout.addLayout(top)

        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.output.setMinimumHeight(200)
        c_layout.addWidget(self.output, stretch=1)

        layout.addWidget(card, stretch=1)
        outer.addWidget(wrap_in_scroll_area(container))

    def _browse(self) -> None:
        p = QFileDialog.getExistingDirectory(self, "Select Folder to Audit")
        if p:
            self.folder_edit.setText(p)

    def _run(self) -> None:
        folder = self.folder_edit.text().strip() or None
        report = run_security_audit(target_folder=folder, settings=self.settings_getter())
        self.output.setPlainText(report.format_text())


class AboutFrame(QWidget):
    """About QuantumShield 2.0 view."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 10, 12)
        layout.setSpacing(12)

        title = QLabel("About QuantumShield 2.0")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        card = QFrame()
        card.setObjectName("Card")
        c_layout = QVBoxLayout(card)
        c_layout.setContentsMargins(20, 18, 20, 18)
        c_layout.setSpacing(12)

        logo_path = (
            Path(__file__).resolve().parent.parent
            / "QuantumShieldS Icon"
            / "ChatGPT Image Jul 22, 2025, 02_04_18 PM - Copy.png"
        )
        if logo_path.is_file():
            logo_lbl = QLabel()
            pix = QPixmap(str(logo_path)).scaled(
                72, 72, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            logo_lbl.setPixmap(pix)
            c_layout.addWidget(logo_lbl)

        text = QLabel(
            "QuantumShield 2.0 — Post-Quantum File Encryption System\n\n"
            "Cryptographic Standards Implemented:\n"
            "  • NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024) — Post-quantum key encapsulation\n"
            "  • NIST FIPS 204 (ML-DSA-65 / ML-DSA-87) — Post-quantum digital signatures & licensing\n"
            "  • NIST FIPS 205 (SLH-DSA) — Stateless hash-based post-quantum signatures\n"
            "  • libsodium XChaCha20-Poly1305 SecretStream — Authenticated large-file streaming\n"
            "  • Argon2id + HKDF-SHA256 — Memory-hard key derivation & domain separation\n\n"
            "Architecture Highlights:\n"
            "  • Random 256-bit Data Encryption Key (DEK) per file (.qspq v2.2)\n"
            "  • Independent Password, ML-KEM Recipient, and 256-bit Recovery Key slots\n"
            "  • Password rotation without re-encrypting file payloads\n"
            "  • Atomic temp-file writes and original file preservation by default\n\n"
            "Note: No encryption software can guarantee unbreakability. Before commercial deployment,\n"
            "arrange an independent cryptographic and application-security assessment."
        )
        text.setWordWrap(True)
        c_layout.addWidget(text)
        layout.addWidget(card)
        layout.addStretch()
        outer.addWidget(wrap_in_scroll_area(container))
