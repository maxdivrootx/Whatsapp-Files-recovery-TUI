"""Package entrypoint: launches GUI with no arguments, TUI with --tui, or CLI otherwise."""

from __future__ import annotations

import sys

from .cli import main as cli_main
from .gui import main as gui_main
from .tui import main as tui_main


def main() -> int:
    if len(sys.argv) > 1:
        if sys.argv[1] == "--tui":
            tui_main(sys.argv[2:])
            return 0
        return cli_main(sys.argv[1:])
    gui_main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
