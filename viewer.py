#!/usr/bin/env python3
"""Serve the RDPWEAVER writeup and evidence from a local-only web server."""

from __future__ import annotations

import argparse
import functools
import http.server
import pathlib
import threading
import webbrowser


BANNER = r"""
 ____  ____  ______        _______    ___     _______ ____
|  _ \|  _ \|  _ \ \      / / ____|  / \   / / ____|  _ \
| |_) | | | | |_) \ \ /\ / /|  _|   / _ \ / /|  _| | |_) |
|  _ <| |_| |  __/ \ V  V / | |___ / ___ V / | |___|  _ <
|_| \_\____/|_|     \_/\_/  |_____/_/   \_/_/  |_____|_| \_\
             AraizCorp Security Research · Viewer
"""


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[HTTP] {self.address_string()} - {fmt % args}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Local viewer for RDPWEAVER documentation")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: local only)")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--no-browser", action="store_true", help="do not open the default browser")
    args = parser.parse_args()

    root = pathlib.Path(__file__).resolve().parent
    writeup = root / "docs" / "HTB_TrustFall_Writeup.html"
    if not writeup.is_file():
        raise SystemExit(f"[-] Missing writeup: {writeup}")

    handler = functools.partial(QuietHandler, directory=str(root))
    server = http.server.ThreadingHTTPServer((args.host, args.port), handler)
    url = f"http://{args.host}:{args.port}/docs/HTB_TrustFall_Writeup.html"

    print(BANNER)
    print(f"[+] Repository root: {root}")
    print(f"[+] Writeup viewer : {url}")
    print("[*] Press Ctrl-C to stop.")
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Viewer stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
