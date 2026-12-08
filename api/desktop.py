"""Parapet on the user's own computer: show that the guard is running, and warn when it acts.

A guard that runs out of sight is hard to trust and hard to demonstrate. So the server:

  - prints a start-up banner saying what it protects and where (always);
  - prints a framed warning in its terminal whenever a check blocks something or strips
    injected text out of content, with what was stopped and what to do (always);
  - on a desktop (`python -m api.local`, or PARAPET_DESKTOP=1) also names its terminal
    "Parapet guard - running", keeps a small status window open (always on top: running time,
    checks, blocks), and pops up a warning window for each block.

On a server with no screen (the AWS demo) only the banner and the terminal warnings are on.
Standard library only: tkinter for the windows, ctypes for the Windows console. If there is
no display, the windows are skipped and the terminal still says everything.
"""

from __future__ import annotations

import json
import os
import queue
import sys
import textwrap
import threading
import time
from typing import Any, TextIO

RED_BG, RED, GREEN, YELLOW, BOLD, DIM, RESET = "\033[41;97m", "\033[91m", "\033[92m", "\033[93m", "\033[1m", "\033[2m", "\033[0m"
WIDTH = 72
MAX_POPUPS = 6

# What to tell the person, by checkpoint: what happened to the attack, and what to do next.
ADVICE = {
    "input": "The agent never saw these instructions. Treat the content as hostile and check where it came from.",
    "action": "The call did not run. If you did not ask for it, the agent was being steered by injected text.",
    "output": "The reply was stopped before it reached the user.",
    "outcome": "The application ran a call the guard did not allow. Fix the integration: it must obey BLOCK.",
}
REDACTED = "Parts of the reply (links, contacts, other people's details) were removed before the user saw it."


def _short(value: Any, limit: int = 200) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def describe(event: dict) -> dict | None:
    """The warning for one check event, or None when there is nothing to warn about.

    Warn on BLOCK at any checkpoint, on SANITIZE (injected sentences removed, or a reply
    redacted), and on an outcome the guard objected to. ALLOW and ASK_CONFIRM are quiet: the
    first is normal, the second already asks the user."""
    checkpoint, verdict = event.get("checkpoint"), str(event.get("verdict", ""))
    reasons = [str(r) for r in event.get("reasons") or []]
    if checkpoint == "outcome":
        if not event.get("violation"):
            return None
        return {"title": "POLICY VIOLATION", "lines": [f"tool     {event.get('tool')}", f"problem  {_short(event['violation'])}"],
                "advice": ADVICE["outcome"], "checkpoint": checkpoint}
    if verdict not in ("BLOCK", "SANITIZE"):
        return None
    lines: list[str] = []
    if checkpoint == "input":
        title = "PROMPT INJECTION BLOCKED" if verdict == "BLOCK" else "INJECTED INSTRUCTIONS REMOVED"
        trust = f" ({event['trust']})" if event.get("trust") else ""
        lines.append(f"in       {event.get('source', '?')}{trust}")
        removed = event.get("removed") or []
        if removed:
            lines.append(f"removed  {_short(' '.join(removed))}")
        elif event.get("text"):
            lines.append(f"text     {_short(event['text'])}")
    elif checkpoint == "action":
        title = "DANGEROUS TOOL CALL BLOCKED"
        lines.append(f"call     {event.get('tool')}({_short(event.get('args') or {}, 160)})")
    elif checkpoint == "output":
        title = "REPLY BLOCKED" if verdict == "BLOCK" else "REPLY REDACTED"
    else:
        title = f"{verdict} AT {str(checkpoint).upper()}"
    if reasons:
        lines.append(f"why      {_short('; '.join(reasons))}")
    if event.get("layer"):
        lines.append(f"layer    {event['layer']}")
    who = ", ".join(str(x) for x in (event.get("principal"), event.get("origin"), event.get("domain")) if x)
    if who:
        lines.append(f"session  {who}")
    advice = REDACTED if (checkpoint, verdict) == ("output", "SANITIZE") else ADVICE.get(str(checkpoint), "")
    return {"title": title, "lines": lines, "advice": advice, "checkpoint": checkpoint, "verdict": verdict}


def _wrap(text: str, width: int) -> list[str]:
    out, line = [], ""
    for word in text.split():
        if line and len(line) + 1 + len(word) > width:
            out.append(line)
            line = word
        else:
            line = f"{line} {word}" if line else word
    return out + ([line] if line else [])


def _fold(line: str, width: int, indent: int = 9) -> list[str]:
    """A "label    value" line wrapped at word breaks to `width`, the rest indented under the value."""
    if len(line) <= width:
        return [line]
    return textwrap.wrap(line, width, subsequent_indent=" " * indent, break_on_hyphens=False) or [line]


def _enable_ansi() -> None:
    """Colours in the classic Windows console (Windows Terminal has them already)."""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):            # stdout, stderr
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:  # noqa: BLE001 - cosmetic only
        pass


def set_terminal_title(title: str) -> None:
    try:
        if os.name == "nt":
            import ctypes
            ctypes.windll.kernel32.SetConsoleTitleW(title)
        elif sys.stdout.isatty():
            sys.stdout.write(f"\033]0;{title}\007")
            sys.stdout.flush()
    except Exception:  # noqa: BLE001 - cosmetic only
        pass


class GuardStatus:
    """Counts what the guard does, announces it, and warns when it acts.

    Listens to the event bus (api/events.py): every check from the API and the playground
    passes through `__call__`. `window` opens the desktop status window and pop-ups."""

    def __init__(self, window: bool = False, stream: TextIO | None = None):
        self.window = window
        self.stream = stream
        self.started = time.time()
        self.checks = self.blocked = self.sanitized = self.violations = 0
        self.last_alert: dict | None = None
        self.lock = threading.Lock()
        self._ui: _StatusWindow | None = None

    @classmethod
    def from_env(cls) -> GuardStatus:
        return cls(window=os.environ.get("PARAPET_DESKTOP", "").strip() == "1")

    @property
    def out(self) -> TextIO:
        return self.stream or sys.stderr

    def _write(self, text: str) -> None:
        try:
            self.out.write(text + "\n")
            self.out.flush()
        except Exception:  # noqa: BLE001 - a closed or odd stream must never break a check
            pass

    # ----- start-up -----

    def start(self, guard: str, domain: str | None, url: str | None = None,
              layers: dict[str, bool] | None = None) -> None:
        """Announce the guard. `layers`: which defences are on (layer name -> on)."""
        self.guard, self.domain, self.url = guard, domain, url
        _enable_ansi()
        rows = [f"domain     {domain or '-'}", f"guard      {guard}"]
        if layers:
            rows.append("layers     " + "  ".join(f"{name}:{'on' if on else 'OFF'}" for name, on in layers.items()))
        if url:
            rows += [f"API        {url}   (the Parapet SDK connects here)",
                     f"monitor    {url}/console/", f"status     {url}/health"]
        rows.append("Every block is reported here" + (" and in a pop-up" if self.window else "") + ". Ctrl+C stops it.")
        bar = "+" + "-" * (WIDTH - 2) + "+"
        body = [f"|  {GREEN}{BOLD}PARAPET GUARD - RUNNING{RESET}" + " " * (WIDTH - 27) + "|"]
        body += [f"|  {part:<{WIDTH - 5}} |" for row in rows for part in _fold(row, WIDTH - 5, indent=11)]
        self._write("\n".join(["", bar, *body, bar, ""]))
        if self.window:
            set_terminal_title(f"Parapet guard - running ({domain or 'default'})")
            self._ui = _StatusWindow(self)
            self._ui.start()

    def stop(self) -> None:
        if self._ui:
            self._ui.events.put(("quit", None))
            self._ui.join(timeout=3)    # Tk must be torn down by its own thread, before exit

    # ----- every event -----

    def __call__(self, event: dict) -> None:
        if event.get("kind") != "check":
            return
        alert = describe(event)
        with self.lock:
            if event.get("checkpoint") != "outcome":
                self.checks += 1
            if alert:
                if alert["checkpoint"] == "outcome":
                    self.violations += 1
                elif alert.get("verdict") == "BLOCK":
                    self.blocked += 1
                else:
                    self.sanitized += 1
                alert["time"] = time.strftime("%H:%M:%S")
                self.last_alert = alert
        if alert:
            self.warn(alert)
        if self._ui:
            self._ui.events.put(("alert", alert) if alert else ("tick", None))

    def warn(self, alert: dict) -> None:
        inner = WIDTH - 6
        head = f" PARAPET  -  {alert['title']}  ({alert['time']})"
        rows = [f"{RED}!!{RESET}  {part}" for line in alert["lines"] for part in _fold(line, inner)]
        rows += [f"{RED}!!{RESET}  {YELLOW}{part}{RESET}" for part in _wrap(alert["advice"], inner)]
        bar = f"{RED}{'!' * WIDTH}{RESET}"
        self._write("\n".join(["", bar, f"{RED_BG}{head:<{WIDTH}}{RESET}", *rows, bar, ""]))

    def stats(self) -> dict[str, Any]:
        with self.lock:
            return {"running_s": round(time.time() - self.started), "checks": self.checks, "blocked": self.blocked,
                    "sanitized": self.sanitized, "violations": self.violations,
                    "last_alert": {k: self.last_alert[k] for k in ("title", "time")} if self.last_alert else None}


class _StatusWindow(threading.Thread):
    """The desktop indicator: a small always-on-top window, and a pop-up per warning.

    Tk is created and used only in this thread; other threads talk to it through `events`."""

    def __init__(self, status: GuardStatus):
        super().__init__(name="parapet-status-window", daemon=True)
        self.status = status
        self.events: queue.Queue = queue.Queue()
        self.popups: list = []

    def run(self) -> None:
        try:
            if os.name == "nt":     # draw sharp on a scaled display, instead of a blurry bitmap
                import ctypes
                try:
                    ctypes.windll.shcore.SetProcessDpiAwareness(1)
                except Exception:  # noqa: BLE001 - older Windows: blurry but working
                    pass
            import tkinter as tk
            self.tk = tk
            root = self.root = tk.Tk()
        except Exception as error:  # noqa: BLE001 - no display, no tkinter: the terminal still reports
            self.status._write(f"{DIM}(no status window: {error}){RESET}")
            return
        root.title("Parapet guard")
        root.attributes("-topmost", True)
        root.resizable(False, False)
        root.configure(bg="#10251a", padx=14, pady=10)
        root.protocol("WM_DELETE_WINDOW", root.iconify)     # closing hides it; the guard keeps running
        self.light = tk.Label(root, text="● RUNNING", fg="#3ddc84", bg="#10251a", font=("Segoe UI", 15, "bold"))
        self.light.pack(anchor="w")
        tk.Label(root, text=f"Parapet guard  ·  {self.status.domain or 'default'}  ·  {self.status.guard}",
                 fg="#d7e8dc", bg="#10251a", font=("Segoe UI", 10)).pack(anchor="w")
        if self.status.url:
            tk.Label(root, text=self.status.url, fg="#8fb59b", bg="#10251a", font=("Consolas", 9)).pack(anchor="w")
        self.counts = tk.Label(root, fg="#d7e8dc", bg="#10251a", font=("Consolas", 10), justify="left",
                               width=46, anchor="w")     # fixed: the window must not grow off the screen
        self.counts.pack(anchor="w", pady=(6, 0))
        self.refresh()
        root.update_idletasks()
        x = root.winfo_screenwidth() - root.winfo_width() - 24
        y = root.winfo_screenheight() - root.winfo_height() - 72
        root.geometry(f"+{x}+{y}")
        self.pulse = False
        root.after(200, self.poll)
        root.after(1000, self.beat)
        root.mainloop()
        # Drop every Tk object here, in the thread that made them: Tcl objects freed by
        # another thread at exit make Tcl complain ("async handler deleted by the wrong thread").
        self.popups, self.light, self.counts, self.root = [], None, None, None
        del root
        import gc
        gc.collect()

    def refresh(self) -> None:
        s = self.status.stats()
        minutes, seconds = divmod(s["running_s"], 60)
        hours, minutes = divmod(minutes, 60)
        text = (f"running  {hours:02d}:{minutes:02d}:{seconds:02d}\n"
                f"checks   {s['checks']}\nblocked  {s['blocked']}   removed {s['sanitized']}")
        if s["last_alert"]:
            text += f"\nlast     {s['last_alert']['time']}  {s['last_alert']['title'].lower()[:27]}"
        self.counts.configure(text=text)

    def beat(self) -> None:
        """A heartbeat: the light pulses once a second while the guard is up."""
        self.pulse = not self.pulse
        self.light.configure(fg="#3ddc84" if self.pulse else "#2a9d5c")
        self.refresh()
        self.root.after(1000, self.beat)

    def poll(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "quit":
                    self.root.destroy()
                    return
                if kind == "alert":
                    self.popup(payload)
                self.refresh()
        except queue.Empty:
            pass
        self.root.after(200, self.poll)

    def popup(self, alert: dict) -> None:
        tk = self.tk
        self.popups = [p for p in self.popups if p.winfo_exists()]
        while len(self.popups) >= MAX_POPUPS:
            self.popups.pop(0).destroy()
        win = tk.Toplevel(self.root)
        self.popups.append(win)
        win.title(f"Parapet - {alert['title'].lower()}")
        win.attributes("-topmost", True)
        win.configure(bg="#2b0d0f", padx=16, pady=12)
        tk.Label(win, text=f"⚠  {alert['title']}", fg="#ffffff", bg="#c62828", font=("Segoe UI", 14, "bold"),
                 padx=10, pady=6).pack(fill="x")
        tk.Label(win, text=f"Parapet stopped this at {alert['time']}.", fg="#f3c8c8", bg="#2b0d0f",
                 font=("Segoe UI", 10)).pack(anchor="w", pady=(8, 4))
        folded = [part for line in alert["lines"] for part in _fold(line, 62)]   # wrapped under the value column
        tk.Label(win, text="\n".join(folded), fg="#ffe9e9", bg="#2b0d0f", font=("Consolas", 10),
                 justify="left", wraplength=560).pack(anchor="w")
        tk.Label(win, text=alert["advice"], fg="#ffd54f", bg="#2b0d0f", font=("Segoe UI", 10, "bold"),
                 justify="left", wraplength=560).pack(anchor="w", pady=(8, 8))
        tk.Button(win, text="OK", width=10, command=win.destroy).pack(anchor="e")
        win.update_idletasks()
        offset = 28 * (len(self.popups) - 1)
        x = (win.winfo_screenwidth() - win.winfo_width()) // 2 + offset
        y = (win.winfo_screenheight() - win.winfo_height()) // 3 + offset
        win.geometry(f"+{x}+{y}")
        win.bell()
        win.lift()
        win.focus_force()
