"""Persistent Rich menu; direct argparse commands remain separate."""
from __future__ import annotations

import getpass
import os
import subprocess
import sys
import time
import warnings
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TaskProgressColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from . import __version__
from .analyzer import analyze
from .client import F5ClientError, F5ReadOnlyClient
from .collector import Collector, Snapshot, SnapshotError, collection_phases, validate
from .decom import build_plan
from .diagram_simple import (build_groups, decom_actions, decom_groups, decom_summary_html,
                             findings_groups, health_index, render_simple_html)
from .freedip import load_freed_ips
from .model import build_model
from .mop import write_mop
from .report import as_excel
from .search import load_search_terms


MENU = (
    ("validate", "Validate REST API access"),
    ("collect", "Collect RAW snapshot"),
    ("analyze", "Generate audit workbook"),
    ("decom", "Decommission, MOP and rollback"),
    ("diagram", "Generate GSLB topology"),
)
HEADINGS = {
    "validate": ("VALIDATE", "REST API Connectivity & Permissions"),
    "collect": ("COLLECT", "BIG-IP DNS RAW Snapshot"),
    "analyze": ("ANALYZE", "Infrastructure Audit & Reference Mapping"),
    "decom": ("DECOMMISSION", "Impact Analysis · MOP · Rollback"),
    "diagram": ("DIAGRAM", "Interactive GSLB Topology"),
}


@dataclass
class Result:
    files: list[tuple[str, Path]] = field(default_factory=list)
    folder: Path | None = None
    raw: Path | None = None
    complete: bool = True


def _open(path: Path) -> None:
    """Open an existing local artifact without invoking a shell."""
    path = path.resolve(strict=True)
    if os.name == "nt":
        os.startfile(str(path))
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)])


def _elapsed(start: float) -> str:
    sec = int(time.monotonic() - start)
    return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"


class Session:
    def __init__(self, insecure: bool = False, console: Console | None = None):
        self.console = console if console is not None else Console()
        self.insecure = insecure
        self.raw: Path | None = None

    def line(self, value: str, style: str = "") -> None:
        self.console.print(Text(str(value), style=style))

    def ask(self, label: str, default: str = "", required: bool = True) -> str:
        prompt = f"{label} [{default}]: " if default else f"{label}: "
        while True:
            value = input(prompt).strip() or default
            if value or not required:
                return value
            self.line("This value is required.", "yellow")

    def header(self, command: str) -> None:
        name, subtitle = HEADINGS[command]
        body = Text(name, style="bold cyan")
        body.append("\n" + subtitle, style="dim")
        self.console.print(Panel(body, box=box.ROUNDED, border_style="cyan"))

    def menu(self) -> str:
        body = Text("F5AuditDNS ", style="bold cyan")
        body.append(f"v{__version__}\n", style="dim")
        body.append("BIG-IP DNS Automation Toolkit\n")
        body.append("Audit · Dependency Mapping · Decommission\n", style="dim")
        body.append("READ ONLY", style="green")
        body.append("   by jpesqueda", style="dim")
        self.console.print(Panel(body, box=box.ROUNDED, border_style="cyan"))
        table = Table.grid(padding=(0, 2))
        table.add_column(style="cyan", no_wrap=True)
        table.add_column(no_wrap=True)
        table.add_column(style="dim")
        for i, (name, description) in enumerate(MENU, 1):
            if i in (1, 3):
                table.add_row("", Text("ONLINE OPERATIONS" if i == 1 else "OFFLINE OPERATIONS",
                                       style="bold cyan"), "")
            table.add_row(f"[{i}]", name.capitalize(), description)
        table.add_row(Text("[Q]", style="red"), "Exit", "")
        self.console.print(Panel(table, box=box.ROUNDED, border_style="bright_black"))
        while True:
            choice = input("Select an option [1-5/Q]: ").strip().lower()
            if choice == "q":
                return "q"
            if choice in {str(i) for i in range(1, 6)}:
                return MENU[int(choice) - 1][0]
            if choice in dict(MENU):
                return choice
            self.line("Select 1-5 or Q.", "yellow")

    def connection(self):
        host = self.ask("Hostname")
        user = self.ask("Username")
        password = os.environ.get("F5AUDITDNS_PASSWORD")
        while not password:
            password = getpass.getpass("Password: ")
            if not password:
                self.line("This value is required.", "yellow")
        while True:
            answer = input("Verify TLS [y/N]: " if self.insecure else "Verify TLS [Y/n]: ").strip().lower()
            if answer in ("", "y", "yes", "n", "no"):
                verify = answer in ("y", "yes") or (not answer and not self.insecure)
                break
            self.line("Enter y or n.", "yellow")
        if not verify:
            self.line("WARNING: TLS certificate verification disabled.", "yellow")
        return host, F5ReadOnlyClient(host, user, password, verify_tls=verify), verify

    def progress(self) -> Progress:
        return Progress(TextColumn("{task.description}"),
                        BarColumn(complete_style="cyan", finished_style="green"),
                        TaskProgressColumn(), TimeElapsedColumn(),
                        console=self.console)

    def status(self, complete: bool) -> None:
        self.line("Status: COMPLETED" if complete else "Status: INCOMPLETE — review collection warnings",
                  "bold green" if complete else "bold yellow")

    def generated(self, result: Result, started: float) -> None:
        body = Text()
        for label, path in result.files:
            body.append(f"{path.name}\n")
        if result.folder:
            body.append(f"Output Folder  : {result.folder}\n", style="dim")
        body.append(f"Execution Time : {_elapsed(started)}", style="dim")
        self.console.print(Panel(body, title="GENERATED FILES", title_align="left",
                                 box=box.ROUNDED, border_style="bright_black"))

    def validate(self) -> Result:
        _, client, verify = self.connection()
        with warnings.catch_warnings():
            if not verify:
                from urllib3.exceptions import InsecureRequestWarning
                warnings.simplefilter("ignore", InsecureRequestWarning)
            self.line("Connecting to BIG-IP DNS", "cyan")
            client.login()
            self.line("Authentication successful", "green")
            rows = validate(client)
        table = Table("Resource", "HTTP", "Status", box=box.ROUNDED, header_style="bold cyan")
        for endpoint, state, code in rows:
            table.add_row(endpoint, str(code), Text("PASS" if state == "OK" else "FAIL",
                                                    style="green" if state == "OK" else "red"))
        self.console.print(table)
        good = all(state == "OK" for _, state, _ in rows)
        self.line("Result: PASS" if good else "Result: INCOMPLETE", "bold green" if good else "bold yellow")
        return Result(complete=good)

    def collect(self) -> Result:
        from .cli import default_snapshot_name, resolve_device_hostname
        host, client, verify = self.connection()
        with warnings.catch_warnings():
            if not verify:
                from urllib3.exceptions import InsecureRequestWarning
                warnings.simplefilter("ignore", InsecureRequestWarning)
            hostname, _ = resolve_device_hostname(client, host)
            out = Path(self.ask("Output folder", default_snapshot_name(hostname)))
            if out.exists() and (not out.is_dir() or any(out.iterdir())):
                raise ValueError(f"{out} is not an empty folder. Choose a new snapshot folder.")
            phases = collection_phases("all", True)
            with self.progress() as progress:
                overall = progress.add_task("Overall", total=len(phases) + 1)
                names = {p: progress.add_task(p.capitalize(), total=1) for p in phases}
                def phase_done(label):
                    if label in names:
                        progress.update(names[label], completed=1)
                        progress.advance(overall)
                snapshot = Collector(client, host, "all", collect_stats=True, on_phase=phase_done).collect()
                snapshot.meta["device_hostname"] = hostname
                snapshot.write(out)
                progress.advance(overall)
        good = not snapshot.meta.get("warning_count", 0) and not snapshot.meta.get("aborted")
        self.status(good)
        self.line(f"Output: {out}", "cyan")
        # An incomplete collection must not silently become the default for a change.
        if good:
            self.raw = out
        return Result(folder=out, raw=out if good else None, complete=good)

    def offline_inputs(self, command: str):
        raw = Path(self.ask("RAW folder", str(self.raw) if self.raw is not None else ""))
        label = "Retired IPs file" if command == "decom" else "IP file (optional)"
        ips = self.ask(label, required=command == "decom")
        defaults = {"analyze": f"ANALYZE_{datetime.now():%Y_%m_%d}",
                    "decom": f"DECOM_{datetime.now():%Y_%m_%d}", "diagram": "GSLB_Topology"}
        out = Path(self.ask("Output folder", defaults[command]))
        return raw, ips, out

    def offline(self, command: str) -> Result:
        from .cli import host_slug
        from .rollback_snapshot import enrich_rollback_from_snapshot
        raw, ips, out = self.offline_inputs(command)
        start = time.monotonic()
        total = 4 if command == "analyze" else 5
        label = {"analyze": "Analyzing", "decom": "Processing", "diagram": "Generating"}[command]
        with self.progress() as progress:
            task = progress.add_task(label, total=total)
            snapshot = Snapshot.read(raw)
            records = load_freed_ips(ips) if ips else []
            if ips and not records:
                raise ValueError(f"No valid IP addresses found in {ips}")
            progress.advance(task)
            model = build_model(snapshot)
            plan = build_plan(model, records) if command == "decom" or (command == "diagram" and ips) else None
            progress.advance(task)
            audit = analyze(snapshot, [], 48, ltm_scan=None, ltm_coverage_complete=False,
                            freed_ips=records if command != "diagram" else [])
            if command != "diagram":
                enrich_rollback_from_snapshot(audit, model)
            progress.advance(task)
            host = host_slug(snapshot)
            files = []
            if command in ("analyze", "decom"):
                xlsx = out if command == "analyze" and out.suffix.lower() == ".xlsx" else out / f"{host}_F5auditdns.xlsx"
                xlsx = as_excel(audit, xlsx, search_terms=load_search_terms(files=[ips] if ips else []))
                files.append(("Open Excel report", Path(xlsx)))
                if command == "analyze":
                    progress.advance(task)
                else:
                    mop = write_mop(plan, out / "MOP_F5DNS.txt")
                    files.append(("Open MOP", Path(mop)))
                    progress.advance(task)
            if command in ("diagram", "decom"):
                groups = decom_groups(model, plan) if plan is not None else build_groups(model)
                all_groups = groups + findings_groups(model, groups)
                if command == "diagram":
                    progress.advance(task)
                path = out / f"{host}_F5DNS_diagram.html" if command == "decom" else (
                    out if out.suffix.lower() == ".html" else out / "f5_dns_topology.html")
                options = {}
                if plan is not None:
                    options = dict(actions=decom_actions(plan), summary_html=decom_summary_html(plan),
                                   plan=plan, records=records, note=f"{len(records)} IP(s)")
                html = render_simple_html(model, all_groups, path,
                                          title=f"DNS decommission - {model.host}" if plan is not None else f"GSLB - {model.host}",
                                          health=health_index(audit), **options)
                files.append(("Open interactive diagram", Path(html)))
                progress.advance(task)
        self.status(True)
        if command == "diagram":
            counts = [
                ("Wide IP Groups", sum(g.wideip is not None for g in groups)),
                ("Pools (snapshot)", len(model.pools)),
                ("Pool Members (snapshot)", len(model.members())),
                ("Virtual Servers (snapshot)", len(model.virtuals)),
                ("GTM Servers (snapshot)", len(model.servers)),
                ("Data Centers (snapshot)", len(snapshot.datasets.get("gtm_datacenter") or [])),
            ]
            body = Text("\n".join(f"{name}: {count}" for name, count in counts))
            self.console.print(Panel(body, title="DIAGRAM SUMMARY", title_align="left",
                                     box=box.ROUNDED, border_style="bright_black"))
        folder = files[0][1].parent
        result = Result(files=files, folder=folder)
        self.generated(result, start)
        if command == "decom":
            self.line("READ ONLY: No configuration was modified. Review the MOP before execution.", "yellow")
        if snapshot.meta.get("warning_count") or snapshot.meta.get("aborted") or model.missing:
            self.line("WARNING: Snapshot contains incomplete collection data; review the reports.", "yellow")
        return result

    def next_action(self, command: str, result: Result) -> str | None:
        actions = []
        if command == "collect" and result.raw is not None:
            actions.extend([("Analyze collected snapshot", "analyze"),
                            ("Decommission planning", "decom"),
                            ("Generate diagram", "diagram")])
        actions.extend(result.files)
        if result.folder is not None:
            actions.append(("Open output folder", result.folder))
        if actions:
            self.line("NEXT ACTION", "bold cyan")
            for i, (label, _) in enumerate(actions, 1):
                self.line(f"[{i}] {label}")
        self.line("[Enter/0] Main Menu    [Q] Exit", "cyan")
        while True:
            choice = input("Select an option: ").strip().lower()
            if choice in ("", "0"):
                return None
            if choice == "q":
                return "q"
            if choice == "o" and command == "analyze" and result.files:
                choice = "1"
            if choice in {str(i) for i in range(1, len(actions) + 1)}:
                target = actions[int(choice) - 1][1]
                if isinstance(target, str):
                    return target
                try:
                    _open(target)
                except OSError as exc:
                    self.line(f"ERROR: {exc}", "red")
                continue
            self.line("Select a listed action, Enter/0, or Q.", "yellow")

    def run(self) -> int:
        command = None
        while True:
            try:
                command = command or self.menu()
                if command == "q":
                    return 0
                self.header(command)
                if command == "validate":
                    result = self.validate()
                elif command == "collect":
                    result = self.collect()
                else:
                    result = self.offline(command)
                command = self.next_action(command, result)
            except KeyboardInterrupt:
                self.line("\nOperation cancelled. Press Q in the main menu to exit.", "yellow")
                command = None
            except EOFError:
                # A disconnected terminal cannot receive Q.
                return 0
            except (F5ClientError, SnapshotError, OSError, ValueError) as exc:
                self.line(f"ERROR: {exc}", "red")
                command = None
            except Exception as exc:
                # Keep the session usable even after an unexpected operation failure.
                # Do not expose arbitrary exception payloads (they can contain credentials).
                self.line(f"ERROR: {type(exc).__name__}. Operation failed.", "red")
                command = None


def run_session(insecure: bool = False) -> int:
    return Session(insecure=insecure).run()
