"""Command line interface: validate, collect, analyze and diagram BIG-IP DNS."""
from __future__ import annotations

import argparse
import getpass
import logging
import os
import re
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .analyzer import analyze
from .ltm_compare import parse_ltm_mappings, discover_ltm_snapshots, LtmSnapshotError
from .client import F5ClientError, F5ReadOnlyClient
from .collector import Collector, Snapshot, SnapshotError, collection_phases, validate
from .report import as_csv, as_excel
from .freedip import load_freed_ips
from .search import load_search_terms
from .diagram import build_diagram, write_diagram_json
from .diagram_html import render_diagram_html
from .diagram_mock import mock_snapshot
from .console import ProgressBar, ask, bad, ok, warn
from .diagram_simple import load_filter_terms


# Keep the default folder naming independent from the F5Audit LTM project.
DEFAULT_FOLDER_PREFIX = "f5auditDNS_raw"


def safe_hostname(value: str) -> str:
    """Sanitize a BIG-IP hostname or management address for Windows/macOS/Linux.

    A device may report a FQDN. Keep its dots, but replace separators, spaces,
    colons (including IPv6), and other unsupported filename characters.
    """
    value = re.sub(r"[^A-Za-z0-9._-]", "_", str(value).strip())
    return value.strip("._-")[:80] or "unknown_host"


def default_snapshot_name(hostname: str) -> str:
    """Default RAW folder name, for example f5auditDNS_raw_dns01.example.com."""
    return f"{DEFAULT_FOLDER_PREFIX}_{safe_hostname(hostname)}"

def resolve_device_hostname(client: F5ReadOnlyClient, fallback: str) -> tuple[str, bool]:
    """Read actual BIG-IP hostname. Fallback safely if API access is denied.

    Do not save the complete /sys/global-settings JSON, which may contain
    unrelated/sensitive system properties. Only the hostname is retained.
    """
    try:
        response = client.get("/mgmt/tm/sys/global-settings", params={"$select": "hostname"})
        hostname = response.get("hostname") if isinstance(response, dict) else None
        if isinstance(hostname, str) and hostname.strip():
            return hostname.strip(), True
    except F5ClientError as exc:
        logging.warning("Could not discover device hostname: %s", exc)
    return fallback, False


def shell_path(path: Path) -> str:
    """Format a path suitable for pasting from the same working directory."""
    try:
        relative = os.path.relpath(path.resolve(), Path.cwd().resolve())
    except ValueError:  # Windows: different drive letters
        return str(path.resolve())
    if relative != "." and not relative.startswith("." + os.sep):
        if relative.startswith(".." + os.sep):
            return relative
        return "." + os.sep + relative
    return relative


def parser() -> argparse.ArgumentParser:
    examples = r"""Typical workflow (every command is read-only; nothing is executed on the BIG-IP):

  1. validate  check REST access          f5auditdns validate -ho dns01.example.com -u auditor
  2. collect   save a RAW snapshot        f5auditdns collect  -ho dns01.example.com -u auditor -o .\DNS_RAW
  3. decom     Excel + MOP + diagram      f5auditdns decom    -r .\DNS_RAW -i .\IPs_Deco.txt
     or analyze  general audit workbook   f5auditdns analyze  -r .\DNS_RAW -o .\DNS_Audit.xlsx
     or diagram  topology / impact view   f5auditdns diagram  -r .\DNS_RAW -i .\IPs_Deco.txt -o .\Impact --open

Common options (same letters in every command):
  -ho, --host        BIG-IP DNS management IP or FQDN       (validate, collect)
  -u,  --user        username                               (validate, collect)
  -p,  --password    password; prefer the prompt or the F5AUDITDNS_PASSWORD variable (validate, collect)
  -o,  --output      output file or folder                  (collect, analyze, decom, diagram)
  -r,  --raw         DNS RAW folder from collect, also --from-raw (analyze, decom, diagram)
  -i,  --ips         TXT/CSV/XLSX with IPs (IP, IP:port, IP%RD:port) (decom, diagram, analyze)
  -v,  --verbose     progress messages
Run "f5auditdns <command> --help" for all options and more examples of each command.

validate
  f5auditdns validate -ho 192.0.2.20 -u auditor
  f5auditdns validate --host dns01.example.com --user auditor --insecure

collect
  f5auditdns collect -ho dns01.example.com -u auditor -o .\DNS_RAW
  f5auditdns collect -ho 192.0.2.20 -u auditor --insecure --output .\DNS_RAW
  f5auditdns collect -ho dns01.example.com -u auditor --scope core --no-stats -o .\DNS_RAW_core
  (without -o: asks for the folder name, default .\f5auditDNS_raw_<hostname>)

decom (decommission of IPs already retired on the LTMs)
  f5auditdns decom -r .\DNS_RAW -i .\IPs_Deco.txt
  f5auditdns decom -r .\DNS_RAW -i .\IPs_Deco.txt -o .\Change
  f5auditdns decom --raw .\DNS_RAW --ips .\IPs_Deco.xlsx --output .\DECOM
  (without -o: .\DECOM_YYYY_MM_DD)

analyze (general audit, no decommission list required)
  f5auditdns analyze -r .\DNS_RAW
  f5auditdns analyze -r .\DNS_RAW --ltm-raw-dir .\LTM_RAW -o .\DNS_Audit.xlsx
  f5auditdns analyze -r .\DNS_RAW --file .\search.txt --search-only
  f5auditdns analyze -r .\DNS_RAW -i .\IPs_Deco.txt -o .\DNS_Audit.xlsx
  f5auditdns analyze -r .\DNS_RAW --format csv -o .\reports_csv

diagram
  f5auditdns diagram -r .\DNS_RAW -o .\Map --open
  f5auditdns diagram -r .\DNS_RAW -i .\IPs_Deco.txt -o .\Impact
  f5auditdns diagram -r .\DNS_RAW -f app.example.com -f pool_web -o .\App
  f5auditdns diagram -r .\DNS_RAW --filter-file .\wideips.txt -o .\Subset
  f5auditdns diagram --mock -o .\Demo


Try it without a BIG-IP (simulated data shipped in the repository):
  f5auditdns decom -r examples\raw_decom_simulated -i examples\retired_ips_SIMULATED.txt -o .\DECOM_demo

In the Excel, the IPs of -i/--ips and the names/IPs of --file are highlighted in yellow.

Safety: configuration is read with GET (one POST only to obtain the auth token). Delete and rollback
commands in the Excel and the MOP are proposals to review; F5AuditDNS never runs them.
"""
    validate_examples = r"""Examples:
  f5auditdns validate -ho 192.0.2.20 -u auditor
  f5auditdns validate --host dns01.example.com --user auditor
  f5auditdns validate -ho dns01.example.com -u auditor --insecure      (self-signed certificate, if authorized)

Password: prompted. Alternatives: the F5AUDITDNS_PASSWORD environment variable or -p/--password
(not recommended: it stays in the shell history).
"""
    collect_examples = r"""Examples:
  f5auditdns collect -ho dns01.example.com -u auditor -o .\DNS_RAW
  f5auditdns collect --host 192.0.2.20 --user auditor --output .\DNS_RAW --insecure
  f5auditdns collect -ho dns01.example.com -u auditor --scope core --no-stats -o .\DNS_RAW_core
  f5auditdns collect -ho dns01.example.com -u auditor -v

Without -o you are asked for the folder name (default .\f5auditDNS_raw_<device-hostname>) and the
next commands to run are printed at the end. The output folder must be new. --scope all (default) also collects iRule names,
topology, distributed apps and listeners, which decom uses for its checks.
"""
    analyze_examples = r"""Examples (offline, no BIG-IP connection):
  f5auditdns analyze -r .\DNS_RAW                                     (writes .\ANALYZE_YYYY_MM_DD\<hostname>_F5auditdns.xlsx)
  f5auditdns analyze -r .\DNS_RAW -o .\DNS_Audit.xlsx
  f5auditdns analyze -r .\DNS_RAW --ltm-raw-dir .\LTM_RAW -o .\DNS_Audit.xlsx
  f5auditdns analyze -r .\DNS_RAW --ltm-raw "/Common/BIGIP-DC1=.\ltm_dc1_raw" --ltm-raw "BIGIP-DC2=.\ltm_dc2_raw"
  f5auditdns analyze -r .\DNS_RAW --ltm-raw-dir .\LTM_RAW --ltm-coverage-complete
  f5auditdns analyze -r .\DNS_RAW -i .\IPs_Deco.txt -o .\DNS_Audit.xlsx
  f5auditdns analyze -r .\DNS_RAW --file .\search.txt --search-only
  f5auditdns analyze -r .\DNS_RAW --virtual-server vs_app --object pool_web
  f5auditdns analyze -r .\DNS_RAW --format csv -o .\reports_csv

--file: highlight names and IPs in yellow; IPs also feed the FreedIP simulation and Pool Impact.
--search-only: with --file, highlight only (no simulation). -i/--ip-file: IPs to plan for cleanup.
For a decommission prefer "decom": same workbook plus MOP and diagram.
No option changes the Verdict. No tmsh command is ever executed.
"""
    decom_examples = r"""Examples:
  f5auditdns decom -r .\DNS_RAW -i .\IPs_Deco.txt
  f5auditdns decom --raw .\DNS_RAW --ips .\IPs_Deco.xlsx --output .\Change
  f5auditdns decom -r examples\raw_decom_simulated -i examples\retired_ips_SIMULATED.txt -o .\DECOM_demo

Generates:
  <hostname>_F5auditdns.xlsx       full audit workbook, IPs in yellow, rollback commands filled
  MOP_F5DNS.txt                    procedure: backups, checks, delete, save, rollback 13.A / 13.B
  <hostname>_F5DNS_diagram.html    what is deleted / detached / kept; select Wide IPs and export a MOP
Rules: members of listed IPs removed; empty pool -> delete; Wide IP with no pools left -> delete,
otherwise the pool is removed from it; GSLB virtual servers no pool uses -> removed from the GTM server.
Nothing is executed on the BIG-IP.
"""
    diagram_examples = r"""Examples:
  f5auditdns diagram -r .\DNS_RAW -o .\Map --open
  f5auditdns diagram -r .\DNS_RAW -i .\IPs_Deco.txt -o .\Impact            (decommission impact + Export MOP)
  f5auditdns diagram -r .\DNS_RAW -f app.example.com -f pool_web -o .\App
  f5auditdns diagram --raw .\DNS_RAW --filter-file .\wideips.txt --output .\Subset
  f5auditdns diagram -r .\DNS_RAW -o .\Map --format mermaid
  f5auditdns diagram -r .\DNS_RAW -o .\Map --no-raw-inspector                (safer to share)
  f5auditdns diagram -r .\DNS_RAW --style explorer -o .\Explorer
  f5auditdns diagram --mock -o .\Demo

-f/--filter and --filter-file accept Wide IPs, pools, GSLB servers, virtual servers, data centers or IPs;
every Wide IP touching a match is drawn complete. Click any object for details; tick Wide IPs and use
Export report (and Export MOP with -i). Generates f5_dns_topology.html, .json and .mmd.
Health states come from the snapshot, not real time.
"""
    p = argparse.ArgumentParser(
        prog="f5auditdns",
        description="Read-only F5 BIG-IP DNS / GSLB audit, decommission planning and diagrams.\nRun with no arguments for interactive mode.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=examples,
    )
    p.add_argument("--version", action="version", version=f"F5AuditDNS {__version__}")
    subs = p.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for name in ("validate", "collect", "analyze", "decom", "diagram"):
        sub = subs.add_parser(name, help={
            "validate": "Check REST access and read permissions",
            "collect": "Save a read-only RAW snapshot of the BIG-IP DNS",
            "analyze": "Audit workbook (Excel/CSV) from a RAW snapshot",
            "decom": "Decommission retired IPs: Excel + MOP + diagram",
            "diagram": "Topology or decommission-impact diagram (HTML)",
        }[name], formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog={"validate": validate_examples, "collect": collect_examples, "analyze": analyze_examples,
                    "decom": decom_examples, "diagram": diagram_examples}[name])
        if name in ("validate", "collect"):
            sub.add_argument("-ho", "--host", required=True,
                             help="BIG-IP management IP or FQDN")
            sub.add_argument("-u", "--user", required=True, help="BIG-IP username")
            sub.add_argument("-p", "--password", help="Not recommended (shell history): prompt or F5AUDITDNS_PASSWORD")
            sub.add_argument("--insecure", action="store_true", help="Disable TLS verification (authorized cases)")
            sub.add_argument("--timeout", type=int, default=30, help="REST timeout (default 30s)")
            sub.add_argument("--page-size", type=int, default=100, help="Objects per REST page (100)")
            sub.add_argument("--provider", default="tmos", help="Authentication provider (tmos)")
        if name == "collect":
            sub.add_argument("-o", "--output", "--save-raw", dest="save_raw", default=None,
                             help="Snapshot folder (default: asked; f5auditDNS_raw_<hostname>)")
            sub.add_argument("--no-stats", action="store_true", help="Skip operational /stats")
            sub.add_argument("--scope", choices=("core", "all"), default="all",
                             help="core: GSLB only; all: auxiliaries")
        if name == "analyze":
            sub.add_argument("-r", "--raw", "--from-raw", dest="from_raw", required=True, metavar="DIR",
                             help="DNS RAW folder from collect")
            sub.add_argument("--ltm-raw", action="append", default=[], metavar="GSLB_SERVER=PATH",
                             help="Explicit GSLB Server=LTM RAW mapping")
            sub.add_argument("--ltm-raw-dir", action="append", default=[], metavar="DIR",
                             help="Find LTM RAWs recursively (repeatable)")
            sub.add_argument("--ltm-coverage-complete", action="store_true",
                             help="Operator asserts complete relevant LTM coverage; no automatic approval")
            sub.add_argument("--virtual-server", "--vs", action="append", default=[], metavar="NAME",
                             help="Highlight VS name or SERVER:VS (repeatable)")
            sub.add_argument("--object", "--search", action="append", default=[], metavar="NAME",
                             help="Highlight object name or endpoint")
            sub.add_argument("--file", action="append", default=[], metavar="FILE",
                             help="TXT/CSV/XLSX: highlight names and IPs; IP values ALSO simulate "
                                  "unapproved FreedIP cleanup")
            sub.add_argument("--search-only", action="store_true",
                             help="With --file, highlight only (skip automatic FreedIP simulation)")
            sub.add_argument("--freed-ip-file", metavar="FILE",
                             help="Additional explicit FreedIP evidence; merges with --file IPs")
            sub.add_argument("-i", "--ip-file", "--ips", "--cleanup-ips", dest="ip_file", metavar="FILE",
                             help="TXT/CSV/XLSX with IPs: highlighted in yellow and simulated as FreedIP evidence")
            sub.add_argument("--max-snapshot-gap-hours", type=float, default=48, metavar="HOURS",
                             help="Max DNS/LTM age gap (48h)")
            sub.add_argument("-o", "--output", "--out", dest="out", default=None,
                             help="Output XLSX or CSV path (default folder ANALYZE_YYYY_MM_DD)")
            sub.add_argument("--format", choices=("excel", "csv"), default="excel")
        if name == "decom":
            sub.add_argument("-r", "--raw", "--from-raw", dest="from_raw", required=True, metavar="DIR",
                             help="DNS RAW folder from collect")
            sub.add_argument("-i", "--ips", "--ip-file", dest="ips", required=True, metavar="FILE",
                             help="TXT/CSV/XLSX with retired IPs (IP, IP:port, IP%%RD:port)")
            sub.add_argument("-o", "--output", "--out", dest="out", default=None, metavar="DIR",
                             help="Output folder (default DECOM_YYYY_MM_DD, for example DECOM_2026_12_10)")
            sub.add_argument("--no-diagram", action="store_true", help="Skip the diagram")
        if name == "diagram":
            sub.add_argument("--style", choices=("simple", "explorer"), default="simple",
                             help="simple: static, filterable view (default); explorer: previous full explorer")
            sub.add_argument("-f", "--filter", action="append", default=[], metavar="NAME_OR_IP",
                             help="Wide IP, pool, server, VS, DC or IP (repeatable)")
            sub.add_argument("--filter-file", action="append", default=[], metavar="FILE",
                             help="TXT/CSV/XLSX list of filter values")
            sub.add_argument("-i", "--ips", metavar="FILE",
                             help="Retired IPs: draw what would be deleted")
            sub.add_argument("-r", "--raw", "--from-raw", dest="from_raw", default=None, metavar="DIR",
                             help="Existing F5AuditDNS RAW directory")
            sub.add_argument("--device-label", default=None, metavar="NAME",
                             help="Override displayed device label, preserving raw source")
            sub.add_argument("--mock", action="store_true",
                             help="Generate synthetic multi-partition example; no BIG-IP")
            sub.add_argument("--ltm-raw-dir", action="append", default=[], metavar="DIR",
                             help="Optional LTM evidence snapshots (repeatable)")
            sub.add_argument("-o", "--output", "--out", dest="out", default="GSLB_Topology",
                             help="Output folder or HTML/JSON file path")
            sub.add_argument("--format", choices=("both", "html", "json", "mermaid"), default="html",
                             help="html (default); json, mermaid, or both = HTML + JSON (+ Mermaid with --style simple)")
            sub.add_argument("--d3-js", metavar="PATH",
                             help="Embed local D3.js v7 minified bundle for fully offline D3")
            sub.add_argument("--no-raw-inspector", action="store_true",
                             help="Omit per-object JSON from HTML (safer to share)")
            sub.add_argument("--open", action="store_true", dest="open_browser",
                             help="Open the generated HTML in local browser")
        sub.add_argument("-v", "--verbose", action="store_true", help="Show collection progress")
    return p


def make_client(args: argparse.Namespace) -> F5ReadOnlyClient:
    password = args.password
    if password is None:
        password = os.environ.get("F5AUDITDNS_PASSWORD")
    if password is None:
        password = getpass.getpass("BIG-IP password: ")
    if args.insecure:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return F5ReadOnlyClient(
        host=args.host, username=args.user, password=password,
        verify_tls=not args.insecure, timeout=args.timeout,
        login_provider=args.provider, page_size=args.page_size,
    )


def _diagram_paths(out: str, simple: bool) -> tuple[Path, Path, Path]:
    output = Path(out)
    stem = "f5_dns_topology"
    if output.suffix.lower() in (".html", ".json", ".mmd"):
        folder, stem = output.parent, output.stem
    else:
        folder = output
    json_name = f"{stem}.json" if simple else "gtm_topology.json"
    return folder / f"{stem}.html", folder / json_name, folder / f"{stem}.mmd"


def _simple_diagram(args: argparse.Namespace, snapshot: Snapshot, audit, terms: list[str]) -> int:
    from .diagram_simple import (build_groups, findings_groups, health_index, render_mermaid,
                                 render_simple_html, write_json)
    from .model import build_model
    model = build_model(snapshot)
    if args.device_label:
        model.host = args.device_label
    groups = build_groups(model, terms or None)
    if terms and not groups:
        print("WARNING: no Wide IP, pool, server or IP matched the filter.", file=sys.stderr)
    html_path, json_path, mmd_path = _diagram_paths(args.out, simple=True)
    note = f"filter: {len(terms)} value(s)" if terms else ""
    if args.format in ("both", "html"):
        render_simple_html(model, groups + findings_groups(model, groups), html_path, title=f"GSLB - {model.host}",
                           health=health_index(audit), note=note)
        print(_kv("Diagram HTML", str(html_path)))
    if args.format in ("both", "json"):
        print(_kv("Diagram JSON", str(write_json(model, groups, json_path))))
    if args.format in ("both", "mermaid"):
        print(_kv("Mermaid", str(render_mermaid(model, groups, mmd_path))))
    print(_kv("Wide IP groups", f"{len(groups)}" + (f" (filter: {len(terms)} term(s))" if terms else "")))
    if args.open_browser and args.format in ("both", "html"):
        import webbrowser
        webbrowser.open(html_path.resolve().as_uri())
    return 0


def host_slug(snapshot: Snapshot) -> str:
    host = str(snapshot.meta.get("device_hostname") or snapshot.meta.get("host") or "F5DNS")
    return re.sub(r"[^A-Za-z0-9_.-]", "_", host).strip("._") or "F5DNS"


def _kv(label: str, value: str) -> str:
    """One summary row: the label column is fixed so every value starts at the same column."""
    return f"{label:<26}: {value}"


def _load_ltm(args: argparse.Namespace):
    if args.max_snapshot_gap_hours <= 0:
        raise ValueError("--max-snapshot-gap-hours must be positive")
    ltm_snapshots = parse_ltm_mappings(args.ltm_raw)
    if args.ltm_coverage_complete and not args.ltm_raw_dir:
        raise ValueError("--ltm-coverage-complete requires --ltm-raw-dir")
    ltm_scan = discover_ltm_snapshots(args.ltm_raw_dir) if args.ltm_raw_dir else None
    if ltm_scan and not ltm_scan.inventories:
        raise LtmSnapshotError("No valid F5Audit LTM raw snapshots found under --ltm-raw-dir")
    if ltm_scan:
        print(_kv("LTM auto-discovery", f"{len(ltm_scan.inventories)} valid snapshot(s) "
                  f"| warnings: {len(ltm_scan.warnings)} | coverage confirmed: "
                  f"{'YES' if args.ltm_coverage_complete else 'NO'}"))
        for warning in ltm_scan.warnings:
            print(f"  WARNING: {warning}")
    return ltm_snapshots, ltm_scan


def _fill_rollback(audit, snapshot: Snapshot) -> None:
    """Rebuild the rollback commands from the REST snapshot."""
    from .model import build_model
    from .rollback_snapshot import enrich_rollback_from_snapshot
    enrich_rollback_from_snapshot(audit, build_model(snapshot))


def _impact_diagram(args: argparse.Namespace, snapshot: Snapshot, audit) -> int:
    from .decom import build_plan
    from .diagram_simple import (decom_actions, decom_groups, decom_summary_html, findings_groups, health_index,
                                 render_simple_html)
    from .model import build_model
    records = load_freed_ips(args.ips)
    if not records:
        raise ValueError(f"No valid IP addresses found in {args.ips}")
    model = build_model(snapshot)
    plan = build_plan(model, records)
    html_path, _, _ = _diagram_paths(args.out, simple=True)
    groups = decom_groups(model, plan)
    render_simple_html(model, groups + findings_groups(model, groups), html_path,
                       title=f"DNS decommission - {model.host}", health=health_index(audit),
                       actions=decom_actions(plan), summary_html=decom_summary_html(plan), plan=plan,
                       records=records, note=f"{len(records)} IP(s)")
    print(_kv("Impact diagram", str(html_path)))
    if args.open_browser:
        import webbrowser
        webbrowser.open(html_path.resolve().as_uri())
    return 0


def _decom(args: argparse.Namespace) -> int:
    from .decom import build_plan
    from .diagram_simple import (decom_actions, decom_groups, decom_summary_html, findings_groups, health_index,
                                 render_simple_html)
    from .model import build_model
    from .mop import write_mop
    snapshot = Snapshot.read(args.from_raw)
    records = load_freed_ips(args.ips)
    if not records:
        raise ValueError(f"No valid IP addresses found in {args.ips}")
    model = build_model(snapshot)
    plan = build_plan(model, records)
    bar = ProgressBar(4 if args.no_diagram else 5, description="Decommission")
    bar.advance("plan")
    host = host_slug(snapshot)
    out = Path(args.out or f"DECOM_{datetime.now():%Y_%m_%d}")
    out.mkdir(parents=True, exist_ok=True)

    # 1) Excel: same workbook as `analyze -i`, IPs in yellow, rollback filled.
    audit = analyze(snapshot, [], 48, ltm_scan=None, ltm_coverage_complete=False, freed_ips=records)
    _fill_rollback(audit, snapshot)
    xlsx = as_excel(audit, out / f"{host}_F5auditdns.xlsx", search_terms=load_search_terms(files=[args.ips]))
    bar.advance("Excel")
    # 2) MOP
    mop = write_mop(plan, out / "MOP_F5DNS.txt")
    bar.advance("MOP")
    # 3) Diagram
    diagram = None
    if not args.no_diagram:
        groups = decom_groups(model, plan)
        diagram = render_simple_html(model, groups + findings_groups(model, groups), out / f"{host}_F5DNS_diagram.html",
                                     title=f"DNS decommission - {model.host}", health=health_index(audit),
                                     actions=decom_actions(plan), summary_html=decom_summary_html(plan), plan=plan,
                                     records=records, change_id="", note=f"{len(records)} IP(s)")
        bar.advance("diagram")
    bar.finish()
    print()
    print(_kv("Excel", str(xlsx)))
    print(_kv("MOP", str(mop)))
    if diagram:
        print(_kv("Diagram", str(diagram)))
    print(warn("READ ONLY: nothing was executed on the BIG-IP."))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Backwards-friendly convenience alias requested by operators:
    # f5auditdns --diagram --raw DIR  ==  f5auditdns diagram --from-raw DIR
    if argv and argv[0] == "--diagram":
        argv[0] = "diagram"
    # --insecure is accepted before the command too (f5auditdns --insecure); it is passed on to the command
    from . import interactive
    insecure = "--insecure" in argv
    argv = [t for t in argv if t != "--insecure"]
    if interactive.is_interactive():
        if not argv:
            command = interactive.choose_command()
            if command is None:
                return 0
            argv = [command]
        if argv[0] in interactive.COMMAND_NAMES:
            argv = interactive.complete(argv[0], argv)
    if insecure and argv and argv[0] in interactive.COMMAND_NAMES:
        argv.append("--insecure")
    p = parser()
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s: %(message)s")
    try:
        if args.command == "validate":
            client = make_client(args)
            results = validate(client)
            print("\nF5AuditDNS | API Access Validation")
            for path, state, status in results:
                line = f"  {state:<5} HTTP {status:<3} {path}"
                print(ok(line) if state == "OK" else bad(line))
            good = all(r[1] == "OK" for r in results)
            print(ok("Result: PASS") if good else bad("Result: INCOMPLETE"))
            return 0 if good else 2
        if args.command == "collect":
            if args.save_raw is not None:
                path = Path(args.save_raw)
                if path.exists() and (not path.is_dir() or any(path.iterdir())):
                    print(bad(f"ERROR: {path} is not an empty folder. Choose a new snapshot folder."), file=sys.stderr)
                    return 2
            print(f"Collecting BIG-IP DNS: {args.host} | scope={args.scope}")
            print("The audit is read-only; no configuration will be modified.")
            print()
            client = make_client(args)
            hostname = None
            if args.save_raw is None:
                hostname, discovered = resolve_device_hostname(client, args.host)
                if not discovered:
                    print("WARNING: BIG-IP hostname unavailable; using -ho value for the folder name.")
                path = Path(ask("Output folder name", default_snapshot_name(hostname)))
                if path.exists() and (not path.is_dir() or any(path.iterdir())):
                    print(bad(f"ERROR: {path} is not an empty folder. Choose a new snapshot folder."), file=sys.stderr)
                    return 2
            phases = collection_phases(args.scope, not args.no_stats)
            bar = ProgressBar(len(phases))
            collector = Collector(client, args.host, args.scope, collect_stats=not args.no_stats,
                                  on_phase=lambda label: bar.advance(label))
            snapshot = collector.collect()
            bar.finish()
            print()
            if hostname is not None:
                snapshot.meta["device_hostname"] = hostname
            snapshot.write(path)
            ok_count = snapshot.meta.get("success_count", 0)
            warnings = snapshot.meta.get("warning_count", 0)
            print(_kv("Raw snapshot saved", shell_path(path)))
            print(f"OK datasets: {ok_count}  |  warnings: {warnings}")
            print("\nNext steps (run in the SAME directory):")
            print("analyze this snapshot:")
            print(ok(f'  f5auditdns analyze --from-raw "{shell_path(path)}" -o ".{os.sep}DNS_Audit.xlsx"'))
            print()
            print("Or create an interactive GSLB topology diagram:")
            print(ok(f'  f5auditdns diagram --from-raw "{shell_path(path)}" -o ".{os.sep}Diagram"'))
            return 0 if warnings == 0 else 2
        if args.command == "diagram":
            if args.mock and args.from_raw:
                raise ValueError("--mock and --from-raw/--raw cannot be combined")
            if not args.mock and not args.from_raw:
                raise ValueError("diagram requires --from-raw DIR (or --mock)")
            snapshot = mock_snapshot() if args.mock else Snapshot.read(args.from_raw)
            ltm_scan = discover_ltm_snapshots(args.ltm_raw_dir) if args.ltm_raw_dir else None
            if ltm_scan and not ltm_scan.inventories:
                raise LtmSnapshotError("No valid LTM RAWs found under --ltm-raw-dir")
            audit = analyze(snapshot, ltm_scan=ltm_scan)
            terms = load_filter_terms(args.filter, args.filter_file)
            if args.ips:
                if args.style != "simple" or args.format not in ("both", "html"):
                    raise ValueError("--ips draws the simple HTML diagram; remove --style explorer/--format")
                return _impact_diagram(args, snapshot, audit)
            if args.style == "simple":
                return _simple_diagram(args, snapshot, audit, terms)
            if terms:
                raise ValueError("--filter/--filter-file need --style simple")
            if args.format == "mermaid":
                raise ValueError("--format mermaid needs --style simple")
            graph = build_diagram(snapshot, audit)
            if args.device_label:
                graph["metadata"]["device"] = args.device_label
                graph["tree"]["label"] = args.device_label
            output = Path(args.out)
            if output.suffix.lower() in (".html", ".json"):
                folder = output.parent
                json_path = output if output.suffix.lower() == ".json" else folder / "gtm_topology.json"
                html_path = output if output.suffix.lower() == ".html" else folder / "f5_dns_topology.html"
            else:
                folder = output
                json_path = folder / "gtm_topology.json"
                html_path = folder / "f5_dns_topology.html"
            if args.no_raw_inspector:
                for node in graph["nodes"]:
                    node["raw"] = {"_note": "Object JSON omitted with --no-raw-inspector"}
            if args.format in ("json", "both"):
                write_diagram_json(graph, json_path)
                print(_kv("Topology JSON", str(json_path)))
            if args.format in ("html", "both"):
                render_diagram_html(graph, html_path, d3_js=args.d3_js)
                print(_kv("Interactive topology HTML", str(html_path)))
            info = graph["summary"]
            print(_kv("Objects", f"{info['nodes']} | relationships: {info['edges']} | "
                        f"partitions: {info['partitions']} | review items: {info['reviewObjects']}"))
            print("READ ONLY: no BIG-IP operation executed. All delete references are NOT RUN.")
            if args.open_browser:
                if args.format == "json":
                    raise ValueError("--open requires HTML output; remove --format json")
                import webbrowser
                webbrowser.open(html_path.resolve().as_uri())
            return 0
        if args.command == "decom":
            return _decom(args)
        snapshot = Snapshot.read(args.from_raw)
        if args.out is None:
            # Default: a dated folder holding <hostname>_F5auditdns.xlsx (or the CSV files)
            folder = Path(f"ANALYZE_{datetime.now():%Y_%m_%d}")
            args.out = str(folder / (f"{host_slug(snapshot)}_F5auditdns" if args.format == "csv"
                                     else f"{host_slug(snapshot)}_F5auditdns.xlsx"))
        ltm_snapshots, ltm_scan = _load_ltm(args)
        search_terms = load_search_terms(args.virtual_server, args.object,
                                         args.file + ([args.ip_file] if args.ip_file else []))
        if args.file and not search_terms:
            raise ValueError("No valid search values found in --file; use IP addresses or object names")
        # A --file list may mix names and IP addresses. Names are search terms
        # only; valid IP or IP:port[%RD] entries also feed the existing FreedIP
        # impact simulator. All results are REVIEW/PENDING, never approvals.
        # --search-only restores the previous highlight-only --file behavior.
        if args.search_only and args.ip_file:
            raise ValueError("--search-only is incompatible with --ip-file")
        evidence_files = ([args.freed_ip_file] if args.freed_ip_file else [])
        if args.ip_file:
            evidence_files.append(args.ip_file)
        if not args.search_only:
            evidence_files += args.file
        found_ip_evidence = {}
        for filename in evidence_files:
            for record in load_freed_ips(filename):
                found_ip_evidence.setdefault((record.ip, record.port, record.route_domain), record)
        freed_ips = list(found_ip_evidence.values())
        if freed_ips:
            print(_kv("FreedIP simulation", f"{len(freed_ips)} distinct IP/endpoint(s) from file(s)"))
        elif args.file:
            print("No IP endpoints in --file for FreedIP simulation; search/highlighting only")
        audit = analyze(snapshot, ltm_snapshots, args.max_snapshot_gap_hours,
                        ltm_scan=ltm_scan, ltm_coverage_complete=args.ltm_coverage_complete,
                        freed_ips=freed_ips)
        _fill_rollback(audit, snapshot)
        if args.ip_file and not freed_ips:
            raise ValueError("No valid IPs in --ip-file")
        if args.format == "csv":
            paths = as_csv(audit, args.out, search_terms=search_terms)
            print(_kv("CSV files", f"{len(paths)} in {args.out}"))
        else:
            filename = as_excel(audit, args.out, search_terms=search_terms)
            print(_kv("Excel report", str(filename)))
        print(_kv("Wide IPs", f"{len(audit.wideips)} | Pools: {len(audit.pools)} "
                  f"| Members: {len(audit.members)} | Review items: {len(audit.manual_review)} "
                  f"| Cleanup candidates: {len(audit.candidates)}"))
        return 0
    except (F5ClientError, SnapshotError, LtmSnapshotError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
