"""QuantumShield 2.0 application entry point."""

import sys
from interface.cli import run_cli


def main() -> int:
    return run_cli(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
