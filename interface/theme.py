"""Dark Cyber / Slate & Cyan PySide6 theme, reusable widgets, and Qt background worker."""

from pathlib import Path
from typing import Any, Callable, Optional

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

_CHECK_ICON_URL = (Path(__file__).resolve().parent / "check.svg").as_posix()

DARK_CYBER_QSS = """
QMainWindow, QWidget#RootWindow {
    background-color: #080d1a;
    color: #f1f5f9;
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 10pt;
}
QFrame#Sidebar {
    background-color: #0d1424;
    border-right: 1px solid #1e2d4a;
}
QFrame#Card {
    background-color: #111a2e;
    border: 1px solid #1f3050;
    border-radius: 12px;
}
QFrame#DropZone {
    background-color: #0b1222;
    border: 1.5px dashed #2e4a75;
    border-radius: 10px;
}
QFrame#DropZone[dragActive="true"] {
    background-color: #0f223d;
    border: 1.5px dashed #38bdf8;
}
QLabel {
    color: #e2e8f0;
    background: transparent;
}
QLabel#PageTitle {
    color: #f8fafc;
    font-size: 17pt;
    font-weight: 700;
}
QLabel#PageSubtitle {
    color: #94a3b8;
    font-size: 9.5pt;
}
QLabel#SectionTitle {
    color: #38bdf8;
    font-size: 10.5pt;
    font-weight: 600;
}
QLabel#MutedLabel {
    color: #94a3b8;
    font-size: 9pt;
}
QLabel#BrandTitle {
    color: #38bdf8;
    font-size: 11.5pt;
    font-weight: 700;
}
QLabel#BrandSub {
    color: #64748b;
    font-size: 8.5pt;
}
QLabel#LicenseBadgeOk {
    background-color: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(16, 185, 129, 0.45);
    border-radius: 8px;
    color: #34d399;
    padding: 8px;
    font-size: 8.5pt;
}
QLabel#LicenseBadgeBad {
    background-color: rgba(239, 68, 68, 0.14);
    border: 1px solid rgba(239, 68, 68, 0.45);
    border-radius: 8px;
    color: #f87171;
    padding: 8px;
    font-size: 8.5pt;
}
QPushButton#NavButton {
    background-color: transparent;
    color: #cbd5e1;
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 9px 12px;
    text-align: left;
    font-size: 9.8pt;
}
QPushButton#NavButton:hover {
    background-color: #16233d;
    color: #f8fafc;
}
QPushButton#NavButton:checked {
    background-color: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.45);
    color: #38bdf8;
    font-weight: 600;
}
QPushButton#NavButton[collapsed="true"] {
    text-align: center;
    padding: 8px 2px;
    font-weight: 700;
    font-size: 9pt;
}
QPushButton#GroupHeaderBtn {
    background-color: transparent;
    color: #64748b;
    border: none;
    padding: 6px 6px 4px 6px;
    text-align: left;
    font-size: 8.2pt;
    font-weight: 700;
    letter-spacing: 0.6px;
}
QPushButton#GroupHeaderBtn:hover {
    color: #38bdf8;
}
QPushButton#SidebarToggleBtn {
    background-color: #16233d;
    color: #94a3b8;
    border: 1px solid #243656;
    border-radius: 7px;
    padding: 4px 8px;
    font-size: 10pt;
    font-weight: 700;
}
QPushButton#SidebarToggleBtn:hover {
    color: #38bdf8;
    border-color: #38bdf8;
}
QPushButton#PrimaryButton {
    background-color: #0ea5e9;
    color: #061325;
    border: none;
    border-radius: 8px;
    padding: 8px 18px;
    min-height: 20px;
    font-weight: 700;
    font-size: 9.8pt;
}
QPushButton#PrimaryButton:hover {
    background-color: #38bdf8;
}
QPushButton#PrimaryButton:disabled {
    background-color: #1e293b;
    color: #64748b;
}
QPushButton#SecondaryButton {
    background-color: #17233b;
    color: #e2e8f0;
    border: 1px solid #2a3f66;
    border-radius: 8px;
    padding: 7px 14px;
    min-height: 20px;
    font-size: 9.5pt;
}
QPushButton#SecondaryButton:hover {
    background-color: #1e2f4f;
    border-color: #38bdf8;
}
QPushButton#SecondaryButton:disabled {
    color: #64748b;
    border-color: #1e293b;
}
QLineEdit, QSpinBox {
    background-color: #09101f;
    color: #f8fafc;
    border: 1px solid #243656;
    border-radius: 7px;
    padding: 7px 10px;
    selection-background-color: #0284c7;
}
QLineEdit:focus, QSpinBox:focus {
    border: 1px solid #38bdf8;
}
QLineEdit:disabled {
    background-color: #0c1322;
    color: #475569;
    border-color: #182338;
}
QRadioButton, QCheckBox {
    color: #e2e8f0;
    spacing: 9px;
    padding: 4px 0px;
    background: transparent;
}
QRadioButton:checked {
    color: #38bdf8;
    font-weight: 600;
}
QRadioButton:disabled, QCheckBox:disabled {
    color: #64748b;
}
QRadioButton::indicator {
    width: 16px;
    height: 16px;
    border-radius: 9px;
    border: 2px solid #475569;
    background-color: #09101f;
}
QRadioButton::indicator:hover {
    border: 2px solid #38bdf8;
}
QRadioButton::indicator:checked {
    border: 2px solid #38bdf8;
    background-color: qradialgradient(
        cx: 0.5, cy: 0.5, radius: 0.45,
        fx: 0.5, fy: 0.5,
        stop: 0 #38bdf8,
        stop: 0.52 #38bdf8,
        stop: 0.60 #09101f,
        stop: 1 #09101f
    );
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 2px solid #475569;
    background-color: #09101f;
}
QCheckBox::indicator:hover {
    border: 2px solid #38bdf8;
}
QCheckBox::indicator:checked {
    border: 2px solid #38bdf8;
    background-color: #38bdf8;
    image: url("__CHECK_ICON__");
}
QCheckBox::indicator:disabled {
    border: 2px solid #243656;
    background-color: #0c1322;
}
QProgressBar {
    background-color: #09101f;
    border: 1px solid #1f3050;
    border-radius: 6px;
    height: 10px;
    text-align: center;
    color: transparent;
}
QProgressBar::chunk {
    background-color: #38bdf8;
    border-radius: 5px;
}
QListWidget, QTextEdit {
    background-color: #09101f;
    color: #e2e8f0;
    border: 1px solid #1f3050;
    border-radius: 8px;
    padding: 8px;
    font-family: "Consolas", "Cascadia Mono", monospace;
    font-size: 9pt;
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollBar:vertical {
    background: #09101f;
    width: 10px;
    border-radius: 5px;
}
QScrollBar::handle:vertical {
    background: #243656;
    border-radius: 5px;
    min-height: 24px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
""".replace("__CHECK_ICON__", _CHECK_ICON_URL)


def _format_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{num_bytes} B"


class DropTargetCard(QFrame):
    """Drag-and-drop file or folder selection card with live preview."""

    pathChanged = Signal(str)

    def __init__(
        self,
        parent: Optional[QWidget] = None,
        folder_mode: bool = False,
        file_filter: str = "All Files (*.*)",
    ) -> None:
        super().__init__(parent)
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.folder_mode = folder_mode
        self.file_filter = file_filter
        self._path = ""

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(12)

        text_col = QVBoxLayout()
        text_col.setSpacing(3)
        self.title_lbl = QLabel("Drag & drop a file here, or click Browse")
        self.title_lbl.setStyleSheet("font-weight: 600; color: #f8fafc;")
        self.title_lbl.setWordWrap(True)
        self.meta_lbl = QLabel("No target selected")
        self.meta_lbl.setObjectName("MutedLabel")
        self.meta_lbl.setWordWrap(True)
        text_col.addWidget(self.title_lbl)
        text_col.addWidget(self.meta_lbl)

        self.browse_btn = QPushButton("Browse...")
        self.browse_btn.setObjectName("SecondaryButton")
        self.browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.browse_btn.clicked.connect(self._browse)

        layout.addLayout(text_col, stretch=1)
        layout.addWidget(self.browse_btn)
        self._refresh_labels()

    def set_folder_mode(self, folder_mode: bool) -> None:
        self.folder_mode = folder_mode
        self._refresh_labels()

    def path(self) -> str:
        return self._path

    def set_path(self, path: str) -> None:
        self._path = path.strip()
        self._refresh_labels()
        self.pathChanged.emit(self._path)

    def clear(self) -> None:
        self.set_path("")

    def _refresh_labels(self) -> None:
        if not self._path:
            self.title_lbl.setText(
                "Drag & drop a folder here, or click Browse"
                if self.folder_mode
                else "Drag & drop a file here, or click Browse"
            )
            self.meta_lbl.setText("No target selected")
            return

        p = Path(self._path)
        if p.is_file():
            self.title_lbl.setText(p.name)
            self.meta_lbl.setText(f"{p.parent}  •  {_format_size(p.stat().st_size)}")
        elif p.is_dir():
            self.title_lbl.setText(p.name or str(p))
            self.meta_lbl.setText(f"Folder: {p}")
        else:
            self.title_lbl.setText(str(p))
            self.meta_lbl.setText("Selected path")

    def _browse(self) -> None:
        if self.folder_mode:
            chosen = QFileDialog.getExistingDirectory(self, "Select Folder")
        else:
            chosen, _ = QFileDialog.getOpenFileName(self, "Select File", "", self.file_filter)
        if chosen:
            self.set_path(chosen)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            self.setProperty("dragActive", True)
            self.style().polish(self)
            event.acceptProposedAction()

    def dragLeaveEvent(self, event) -> None:
        self.setProperty("dragActive", False)
        self.style().polish(self)

    def dropEvent(self, event: QDropEvent) -> None:
        self.setProperty("dragActive", False)
        self.style().polish(self)
        urls = event.mimeData().urls()
        if not urls:
            return
        local = urls[0].toLocalFile()
        if local:
            p = Path(local)
            if self.folder_mode and p.is_file():
                p = p.parent
            self.set_path(str(p))


class PasswordInputRow(QWidget):
    """Password line edit with inline Show/Hide visibility toggle."""

    textChanged = Signal(str)

    def __init__(self, placeholder: str = "", parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)

        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        if placeholder:
            self.edit.setPlaceholderText(placeholder)
        self.edit.textChanged.connect(self.textChanged.emit)

        self.toggle_btn = QPushButton("Show")
        self.toggle_btn.setObjectName("SecondaryButton")
        self.toggle_btn.setCheckable(True)
        self.toggle_btn.setFixedWidth(68)
        self.toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_btn.toggled.connect(self._on_toggle)

        row.addWidget(self.edit, stretch=1)
        row.addWidget(self.toggle_btn)

    def _on_toggle(self, visible: bool) -> None:
        self.edit.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)
        self.toggle_btn.setText("Hide" if visible else "Show")

    def text(self) -> str:
        return self.edit.text()

    def setText(self, val: str) -> None:
        self.edit.setText(val)

    def setEnabled(self, enabled: bool) -> None:
        super().setEnabled(enabled)
        self.edit.setEnabled(enabled)
        self.toggle_btn.setEnabled(enabled)


class CryptoWorker(QThread):
    """Background QThread worker for non-blocking cryptographic operations."""

    progress = Signal(int, int)
    finished_ok = Signal(object)
    failed = Signal(object)

    def __init__(
        self,
        work_fn: Callable[[Callable[[int, int], None]], Any],
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.work_fn = work_fn

    def run(self) -> None:
        try:
            res = self.work_fn(lambda done, total: self.progress.emit(done, total))
            self.finished_ok.emit(res)
        except Exception as exc:
            self.failed.emit(exc)


def wrap_in_scroll_area(inner: QWidget) -> "QScrollArea":
    """Wrap a page widget inside a smooth vertical scroll area for any screen size."""
    from PySide6.QtWidgets import QScrollArea

    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
    scroll.setWidget(inner)
    return scroll


def run_in_background(
    parent: QWidget,
    work_fn: Callable[[Callable[[int, int], None]], Any],
    on_progress: Optional[Callable[[int, int], None]] = None,
    on_success: Optional[Callable[[Any], None]] = None,
    on_error: Optional[Callable[[Exception], None]] = None,
) -> CryptoWorker:
    """Launch work_fn on a QThread and connect progress/completion callbacks safely."""
    worker = CryptoWorker(work_fn, parent=parent)
    if on_progress:
        worker.progress.connect(on_progress)
    if on_success:
        worker.finished_ok.connect(on_success)
    if on_error:
        worker.failed.connect(on_error)
    worker.finished.connect(worker.deleteLater)
    worker.start()
    return worker
