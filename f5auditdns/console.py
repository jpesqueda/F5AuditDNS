"""Terminal helpers: colours, a progress bar and prompts. Plain ANSI, no extra packages.

Colours and the bar are used only on an interactive terminal; output redirected to a
file stays plain text. Set NO_COLOR=1 to turn colours off.
"""
from __future__ import annotations

import os
import sys
import time
from typing import TextIO

GREEN, RED, YELLOW, CYAN, DIM, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[2m", "\033[0m"


def _is_tty(stream: TextIO) -> bool:
    return bool(getattr(stream, "isatty", lambda: False)())


def colour_enabled(stream: TextIO | None = None) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    stream = stream or sys.stdout
    if os.name == "nt":
        os.system("")  # switches the Windows console to ANSI sequences
    return _is_tty(stream)


def paint(text: str, colour: str, stream: TextIO | None = None) -> str:
    return f"{colour}{text}{RESET}" if colour_enabled(stream) else text


def ok(text: str) -> str:
    return paint(text, GREEN)


def bad(text: str) -> str:
    return paint(text, RED)


def warn(text: str) -> str:
    return paint(text, YELLOW)


def _bar_chars(stream: TextIO) -> tuple[str, str]:
    try:
        "━─".encode(stream.encoding or "ascii")
        return "━", "─"
    except (UnicodeEncodeError, LookupError):
        return "#", "-"


class ProgressBar:
    """rich-style bar: ``Collecting ━━━━━━━━──────  45%  0:00:03  wideip/pool a``.

    On a terminal the bar is redrawn in place. Elsewhere nothing is drawn, so logs stay clean.
    """

    def __init__(self, total: int, description: str = "Collecting", width: int = 32,
                 stream: TextIO | None = None) -> None:
        self.total = max(int(total), 1)
        self.done = 0
        self.description = description
        self.width = width
        self.stream = stream or sys.stdout
        self.live = _is_tty(self.stream)
        self.started = time.monotonic()
        self.fill, self.empty = _bar_chars(self.stream)

    def advance(self, label: str = "") -> None:
        self.done = min(self.done + 1, self.total)
        if self.live:
            self._draw(label)

    def _draw(self, label: str) -> None:
        fraction = self.done / self.total
        filled = int(self.width * fraction)
        bar = paint(self.fill * filled, CYAN, self.stream) + paint(self.empty * (self.width - filled), DIM, self.stream)
        elapsed = int(time.monotonic() - self.started)
        line = f"{self.description} {bar} {fraction:>4.0%}  {elapsed // 3600}:{elapsed % 3600 // 60:02d}:{elapsed % 60:02d}  {label}"
        self.stream.write("\r" + line + "\033[K")
        self.stream.flush()

    def finish(self) -> None:
        if self.live:
            self.done = self.total
            self._draw("done")
            self.stream.write("\n")
            self.stream.flush()


def ask(prompt: str, default: str) -> str:
    """Ask for a value; Enter keeps the default. Without a terminal the default is used."""
    if not _is_tty(sys.stdin):
        return default
    answer = input(f"{prompt} [{default}]: ").strip()
    return answer or default
