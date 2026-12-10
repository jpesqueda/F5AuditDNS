"""Interactive mode: a menu when no command is given, and prompts for missing required options.

Prompts appear only on a terminal. Values given on the command line are never asked again.
Enter on the last prompt runs the command at once.
"""
from __future__ import annotations

import getpass
import sys
from typing import NamedTuple

from . import __version__
from .console import _is_tty

COMMANDS = [
    ("validate", "Check REST access and read permissions"),
    ("collect", "Save a read-only RAW snapshot of the BIG-IP DNS"),
    ("analyze", "Audit workbook (Excel/CSV) from a RAW snapshot"),
    ("decom", "Decommission retired IPs: Excel + MOP + diagram"),
    ("diagram", "Topology or decommission-impact diagram (HTML)"),
]
COMMAND_NAMES = {name for name, _ in COMMANDS}


class Field(NamedTuple):
    aliases: tuple[str, ...]      # the first alias is the one passed on
    label: str
    required: bool = True
    kind: str = "text"            # text | password | choice
    default: str = ""             # used by choice fields when Enter is pressed
    choices: tuple[str, ...] = ()


HOST = Field(("-ho", "--host"), "hostname")
USER = Field(("-u", "--user"), "user")
PASSWORD = Field(("-p", "--password"), "password", kind="password")
RAW = Field(("-r", "--raw", "--from-raw"), "DNS RAW folder from collect")
MODE = Field(("--scope",), "mode (core = GSLB only, all = with auxiliaries; Enter = all)",
             required=False, kind="choice", default="all", choices=("core", "all"))

# Order matters: the prompts appear in this order.
FIELDS = {
    "validate": [HOST, USER, PASSWORD],
    "collect": [HOST, USER, PASSWORD, MODE],   # collect asks for its output folder itself
    "analyze": [RAW,
                Field(("-i", "--ip-file", "--ips", "--cleanup-ips"), "IP file (optional)", required=False),
                Field(("-o", "--output", "--out"), "output file or folder (Enter = ANALYZE_<date>)", required=False)],
    "decom": [RAW,
              Field(("-i", "--ips", "--ip-file"), "retired IPs file"),
              Field(("-o", "--output", "--out"), "output folder (Enter = DECOM_<date>)", required=False)],
    "diagram": [RAW,
                Field(("-i", "--ips"), "retired IPs file (optional)", required=False),
                Field(("-o", "--output", "--out"), "output folder (Enter = GSLB_Topology)", required=False)],
}
HELP_FLAGS = ("-h", "--help", "--version")


def is_interactive() -> bool:
    return _is_tty(sys.stdin) and _is_tty(sys.stdout)


def _present(argv: list[str], aliases: tuple[str, ...]) -> bool:
    return any(tok == a or tok.startswith(a + "=") for tok in argv for a in aliases)


def choose_command() -> str | None:
    """Show the menu and return the chosen command name, or None to quit."""
    width = max(len(name) for name, _ in COMMANDS)
    print(f"F5AuditDNS {__version__} - interactive mode\n")
    for number, (name, text) in enumerate(COMMANDS, 1):
        print(f"  {number}  {name:<{width}}  {text}")
    print("  q  quit\n")
    while True:
        try:
            choice = input("Choose a command: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if choice in ("q", "quit", "exit"):
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(COMMANDS):
            return COMMANDS[int(choice) - 1][0]
        if choice in COMMAND_NAMES:
            return choice
        if choice:
            print(f"Pick a number from 1 to {len(COMMANDS)}, a command name, or q.")


def _read(field: Field) -> str:
    while True:
        if field.kind == "password":
            value = getpass.getpass(f"{field.label}: ").strip()
        else:
            value = input(f"{field.label}: ").strip()
        if field.kind == "choice":
            if not value:
                return field.default
            if value in field.choices:
                return value
            print(f"Pick one of: {', '.join(field.choices)}.")
            continue
        if value or not field.required:
            return value
        print("This value is required.")


def complete(command: str, argv: list[str]) -> list[str]:
    """Return argv plus the options that are missing, asked on the terminal."""
    if any(tok in HELP_FLAGS for tok in argv):
        return argv
    fields = [f for f in FIELDS.get(command, [])
              if not (command == "diagram" and f.aliases[0] == RAW.aliases[0] and "--mock" in argv)]
    extra: list[str] = []
    for field in fields:
        if _present(argv, field.aliases):
            continue
        value = _read(field)
        if value:
            extra += [field.aliases[0], value]
    return argv + extra
