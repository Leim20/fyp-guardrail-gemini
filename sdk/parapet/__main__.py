"""Is a Parapet guard running? From any terminal:

    python -m parapet status                         # http://localhost:8000, or GUARD_URL
    python -m parapet status --url http://10.0.0.5:8000
    python -m parapet status --watch                 # refresh every 2 seconds; Ctrl+C to stop

Exit code 0 when the guard answers, 1 when it does not (usable in scripts).
"""

from __future__ import annotations

import argparse
import os
import sys
import time

from parapet import Parapet, ParapetError, use_colour


def _dot() -> str:
    """The status light, or * where the terminal cannot show it (a cp1252 pipe on Windows)."""
    try:
        "●".encode(sys.stdout.encoding or "ascii")
        return "●"
    except (UnicodeEncodeError, LookupError):
        return "*"


GREEN, RED, DIM, BOLD, RESET = "\033[92m", "\033[91m", "\033[2m", "\033[1m", "\033[0m"


def _plain() -> None:
    """No colour codes where the output cannot show them (a pipe, a file, NO_COLOR, an old console)."""
    global GREEN, RED, DIM, BOLD, RESET
    GREEN = RED = DIM = BOLD = RESET = ""


def _uptime(seconds: int | None) -> str:
    if seconds is None:
        return "-"
    minutes, s = divmod(int(seconds), 60)
    h, m = divmod(minutes, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def status(url: str, api_key: str | None = None) -> bool:
    try:
        health = Parapet(url, timeout=5, api_key=api_key).health()
    except ParapetError as error:
        print(f"{RED}{BOLD}{_dot()} NOT RUNNING{RESET}  no Parapet guard at {url}")
        print(f"  {DIM}{error}{RESET}")
        print(f"  {DIM}start it with:  parapet   (or, in the server folder: uv run parapet){RESET}")
        return False
    print(f"{GREEN}{BOLD}{_dot()} RUNNING{RESET}  Parapet {health.get('version', '')} at {url}")
    domains = ", ".join(health.get("domains") or [health.get("domain") or "-"])
    print(f"  domain   {domains}      guard  {health.get('guard')}")
    if "checks" in health:
        print(f"  up       {_uptime(health.get('running_s'))}    checks {health['checks']}    "
              f"blocked {health.get('blocked', 0)}    removed {health.get('sanitized', 0)}")
        last = health.get("last_alert")
        if last:
            print(f"  last     {last['time']}  {last['title'].lower()}")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m parapet", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["status"])
    parser.add_argument("--url", default=os.environ.get("GUARD_URL", "http://localhost:8000"))
    parser.add_argument("--watch", action="store_true", help="keep refreshing")
    args = parser.parse_args(argv)
    key = os.environ.get("PARAPET_API_KEY")
    colour = use_colour(sys.stdout)
    if not colour:
        _plain()
    if not args.watch:
        return 0 if status(args.url, key) else 1
    try:
        while True:
            if colour:
                print("\033[2J\033[H", end="")
            elif sys.stdout.isatty():
                os.system("cls" if os.name == "nt" else "clear")
            status(args.url, key)
            print(f"\n  {DIM}{time.strftime('%H:%M:%S')}  refreshing every 2 s, Ctrl+C to stop{RESET}")
            time.sleep(2)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
