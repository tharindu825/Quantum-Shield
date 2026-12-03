"""User interfaces (CLI and PySide6 desktop GUI) for QuantumShield 2.0."""

from interface.cli import build_parser, run_cli
from interface.dashboard import QuantumShieldApp, ensure_qapp, launch_gui

__all__ = ["QuantumShieldApp", "build_parser", "ensure_qapp", "launch_gui", "run_cli"]
