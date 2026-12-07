"""Windows desktop launcher for PhishDFA.

Starts the Flask app on a private loopback port, then opens the same UI in a
native pywebview window.  This is the entry point frozen into PhishDFA.exe by
``build_exe.ps1``.

Run from source:
    python desktop.py

Debugging:
    The chosen port is written to %TEMP%\\PhishDFA-port.txt.
    A startup failure is written to %TEMP%\\PhishDFA-error.log and shown in a
    message box.
"""

from __future__ import annotations

import ctypes
import tempfile
import threading
import traceback
from pathlib import Path

from werkzeug.serving import make_server

from app import app

APP_TITLE = "PhishDFA"
WINDOW_WIDTH = 1120
WINDOW_HEIGHT = 860
MIN_SIZE = (900, 640)

TEMP = Path(tempfile.gettempdir())
PORT_FILE = TEMP / "PhishDFA-port.txt"
ERROR_LOG = TEMP / "PhishDFA-error.log"


def _show_error(message: str) -> None:
    """Show a native error box when there is no console (windowed exe)."""
    try:
        ctypes.windll.user32.MessageBoxW(0, message, APP_TITLE, 0x10)
    except Exception:
        pass


def _fail(message: str) -> int:
    ERROR_LOG.write_text(message, encoding="utf-8")
    _show_error(f"{message}\n\nLog: {ERROR_LOG}")
    return 1


def main() -> int:
    try:
        import webview
    except Exception:
        return _fail(f"pywebview could not be loaded.\n\n{traceback.format_exc()}")

    # Port 0 lets the OS pick a free loopback port, so the desktop app can run
    # even if `python app.py` is already using 5000.
    server = make_server("127.0.0.1", 0, app, threaded=True)
    port = server.server_port
    thread = threading.Thread(
        target=server.serve_forever,
        name="phishdfa-http",
        daemon=True,
    )
    thread.start()
    PORT_FILE.write_text(str(port), encoding="utf-8")

    try:
        webview.create_window(
            APP_TITLE,
            f"http://127.0.0.1:{port}",
            width=WINDOW_WIDTH,
            height=WINDOW_HEIGHT,
            min_size=MIN_SIZE,
        )
        webview.start()
    except Exception:
        return _fail(f"PhishDFA could not start.\n\n{traceback.format_exc()}")
    finally:
        server.shutdown()
        thread.join(timeout=3)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
