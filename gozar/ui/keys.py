"""One owner of interactive-session keys (2.9.7).

Until now the only raw-mode key reader lived in connect/swap.py and spoke
raw bytes ("\\x0e", "n", ...). Every interactive session now reads keys
through here, normalised once to NAMES:

    ctrl+n / ctrl+p   next / previous node (swap sessions)
    ctrl+t            hop: take the best-so-far carrier, stop searching
    ctrl+d            delete the current node from the pool and move on
    ctrl+c            quit (usually arrives as SIGINT — ISIG stays on)
    enter / esc / tab / space / backspace
    up / down / left / right        (arrow keys)
    any other printable character   (letters lower-cased)

KeyReader puts the tty in cbreak mode (ISIG kept, so Ctrl+C still
interrupts and line editing elsewhere is untouched) and feeds the asyncio
loop via add_reader. It is the swap session's old reader, generalised —
swap.KeyReader is this class (re-exported there for compatibility).

The curses picker does NOT use this (curses has its own input); this is
for async sessions that run alongside sing-box (swap, connect, hop hunts).
"""
from __future__ import annotations

import asyncio
import os
import sys


def parse_keys(data: bytes) -> list[str]:
    """Decode one read chunk into key names (handles ESC sequences)."""
    names: list[str] = []
    i = 0
    arrows = {0x41: "up", 0x42: "down", 0x43: "right", 0x44: "left"}
    while i < len(data):
        b = data[i]
        if b == 0x1B:                                    # ESC / arrow keys
            if (i + 2 < len(data) and data[i + 1] in (0x5B, 0x4F)
                    and data[i + 2] in arrows):
                names.append(arrows[data[i + 2]])
                i += 3
            else:
                names.append("esc")
                i += 1
            continue
        if b in (10, 13):
            names.append("enter")
        elif b == 9:
            names.append("tab")
        elif b in (8, 127):
            names.append("backspace")
        elif 1 <= b <= 26:
            names.append("ctrl+" + chr(b + 96))
        elif b < 32:
            pass                                         # other controls: ignore
        else:
            n = 4 if b >= 0xF0 else 3 if b >= 0xE0 else 2 if b >= 0xC0 else 1
            try:
                ch = data[i:i + n].decode("utf-8")
            except Exception:                            # noqa: BLE001
                ch = ""
            if ch:
                names.append(ch.lower() if len(ch) == 1 and ch.isalpha() else ch)
            i += n
            continue
        i += 1
    return names


def key_name(data) -> str | None:
    """First key name in a chunk (or None) — for one-shot consumers."""
    if isinstance(data, str):
        data = data.encode("utf-8", "ignore")
    names = parse_keys(data or b"")
    return names[0] if names else None


class KeyReader:
    """Read single keys (incl. Ctrl+N/T/D) without an Enter press, TTY only.

    on_key(name) is called once per key with a canonical name from
    parse_keys. start() returns False when no tty/keyboard is available
    (scripts, pipes, Windows) — callers then run keyless, as before.
    """

    def __init__(self, loop: asyncio.AbstractEventLoop, on_key):
        self.loop = loop
        self.on_key = on_key
        self._fd = None
        self._saved = None

    def start(self) -> bool:
        if not (sys.stdin.isatty() and sys.platform != "win32"):
            return False
        import termios
        import tty
        self._fd = sys.stdin.fileno()
        self._saved = termios.tcgetattr(self._fd)
        tty.setcbreak(self._fd)           # keep ISIG: Ctrl+C still interrupts
        self.loop.add_reader(self._fd, self._readable)
        return True

    def _readable(self):
        try:
            data = os.read(self._fd, 8)
        except OSError:
            data = b""
        if not data:                       # EOF (terminal closed)
            self.loop.remove_reader(self._fd)
            return
        for name in parse_keys(data):
            try:
                self.on_key(name)
            except Exception:              # noqa: BLE001
                pass

    def stop(self):
        if self._fd is None:
            return
        try:
            if self.loop:                  # noqa: BLE001
                self.loop.remove_reader(self._fd)
        except Exception:
            pass
        if self._saved is not None:
            import termios
            try:
                termios.tcsetattr(self._fd, termios.TCSADRAIN, self._saved)
            except Exception:              # noqa: BLE001
                pass
        self._fd = None
