"""Interactive mode: a menu when no command is given, and prompts for missing required options.

Prompts appear only on a terminal. Values given on the command line are never asked again.
Enter on the last prompt runs the command at once.
"""
from __future__ import annotations

import sys

from . import __version__
from .console import _is_tty

COMMANDS = [
    ("validate", "Check REST access and read permissions"),
    ("collect", "Save a read-only RAW snapshot of the BIG-IP DNS"),
    ("analyze", "Audit workbook (Excel/CSV) from a RAW snapshot"),
    ("decom", "Decommission retired IPs: Excel + MOP + diagram"),
    ("diagram", "Topology or decommission-impact diagram (HTML)"),
]

# command -> [(option aliases, prompt label, required)]; the first alias is the one passed on.
# Output folders are not asked when left empty: the command then uses its dated default.
HOST = (("-ho", "--host"), "BIG-IP management IP or FQDN", True)
USER = (("-u", "--user"), "BIG-IP username", True)
RAW = (("-r", "--raw", "--from-raw"), "DNS RAW folder from collect", True)
FIELDS = {
    "validate": [HOST, USER],
    "collect": [HOST, USER],   # collect asks for its output folder itself
    "analyze": [RAW, (("-i", "--ip-file", "--ips", "--cleanup-ips"), "IP file (optional)", False),
                (("-o", "--output", "--out"), "Output file or folder (Enter = ANALYZE_<date>)", False)],
    "decom": [RAW, (("-i", "--ips", "--ip-file"), "Retired IPs file", True),
              (("-o", "--output", "--out"), "Output folder (Enter = DECOM_<date>)", False)],
    "diagram": [RAW, (("-i", "--ips"), "Retired IPs file (optional)", False),
                (("-o", "--output", "--out"), "Output folder (Enter = GSLB_Topology)", False)],
}
def dict_commands() -> dict[str, str]:
    return dict(COMMANDS)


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
        if choice in dict(COMMANDS):
            return choice
        if choice:
            print(f"Pick a number from 1 to {len(COMMANDS)}, a command name, or q.")


def _read(label: str, required: bool, width: int) -> str:
    while True:
        value = input(f"  {(label + ':').ljust(width)}").strip()
        if value or not required:
            return value
        print("  This value is required.")


def complete(command: str, argv: list[str]) -> list[str]:
    """Return argv plus the options that are missing, asked on the terminal."""
    if any(tok in HELP_FLAGS for tok in argv):
        return argv
    fields = [f for f in FIELDS.get(command, [])
              if not (command == "diagram" and f[0] == RAW[0] and "--mock" in argv)]
    if not fields:
        return argv
    width = max(len(label) for _, label, _ in fields) + 3
    extra: list[str] = []
    for aliases, label, required in fields:
        if _present(argv, aliases):
            continue
        value = _read(label, required, width)
        if value:
            extra += [aliases[0], value]
    return argv + extra
