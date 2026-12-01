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
from .collector import Collector, Snapshot, SnapshotError, validate
from .report import as_csv, as_excel
from .freedip import load_freed_ips
from .search import load_search_terms
from .diagram import build_diagram, write_diagram_json
from .diagram_html import render_diagram_html
from .diagram_mock import mock_snapshot


# Keep the default folder naming independent from the F5Audit LTM project.
DEFAULT_FOLDER_PREFIX = "f5auditDNS_raw"


def safe_hostname(value: str) -> str:
    """Sanitize a BIG-IP hostname or management address for Windows/macOS/Linux.

    A device may report a FQDN. Keep its dots, but replace separators, spaces,
    colons (including IPv6), and other unsupported filename characters.
    """
    value = re.sub(r"[^A-Za-z0-9._-]", "_", str(value).strip())
    return value.strip("._-")[:80] or "unknown_host"


def auto_snapshot_directory(hostname: str, started_at: datetime | None = None) -> Path:
    """Create a name in the *current directory*, without replacing a prior run.

    The timestamp refers to the beginning of collection, in local system time.
    If multiple runs start in the same minute, append _02, _03, etc.
    """
    started_at = started_at or datetime.now().astimezone()
    stem = f"{DEFAULT_FOLDER_PREFIX}_{safe_hostname(hostname)}_{started_at:%Y%m%d_%H%M}"
    path = Path(stem)
    number = 2
    while path.exists():
        path = Path(f"{stem}_{number:02d}")
        number += 1
    return path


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
    examples = r"""Examples (IP address):
  f5auditdns validate -ho 192.0.2.20 -u auditor
  f5auditdns validate -ho 192.0.2.20 -u auditor --insecure
  f5auditdns collect -ho 192.0.2.20 -u auditor --insecure
  f5auditdns collect -ho 192.0.2.20 -u auditor --insecure -o .\raw_dns
  f5auditdns collect -ho 192.0.2.20 -u auditor --scope core -o .\raw_dns_core

Examples (DNS hostname / FQDN):
  f5auditdns validate -ho f5auditdns.com -u auditor
  f5auditdns validate -ho f5auditdns.com -u auditor --insecure
  f5auditdns collect -ho f5auditdns.com -u auditor
  f5auditdns collect -ho f5auditdns.com -u auditor --insecure -o .\raw_dns

Analyze the snapshot (offline):
  f5auditdns analyze --from-raw .\raw_dns -o DNS_Audit.xlsx
  f5auditdns analyze --from-raw .\raw_dns -o DNS_Audit.xlsx --ltm-raw "/Common/GDL-F5=.\raw_ltm_gdl"
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\LTMAudits -o DNS_Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\LTMAudits --ltm-coverage-complete -o DNS_Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\LTMAudits --file .\freed_ips.txt -o Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ip-file .\IPs_To_Delete.txt --candidates-txt .\Candidates.txt --procedure-txt .\Plan.txt -o Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --virtual-server vs_app -o Highlighted.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\LTMAudits --file .\freed_ips.txt -o Highlighted_And_Simulated.xlsx
  f5auditdns analyze --from-raw .\examples\raw_simulado -o DNS_Audit.xlsx
  f5auditdns analyze --from-raw .\raw_dns --format csv -o .\reports_csv
  f5auditdns diagram --from-raw .\raw_dns -o .\topology
  f5auditdns --diagram --raw .\raw_dns --ltm-raw-dir .\LTMAudits
  f5auditdns diagram --mock -o .\mock_topology

Default output: if -o is omitted for collect, a new directory named
  f5auditDNS_raw_<device-hostname>_<YYYYMMDD_HHMM>
is created in the current working directory. After collection, the exact
analyze command is displayed, relative to that same directory.

Safety: BIG-IP configuration is read via GET. A POST is used only to obtain
an authentication token. No changes are made. Delete/Rollback columns are informational change proposals.
"""
    validate_examples = r"""Examples:
  f5auditdns validate -ho 192.0.2.20 -u auditor
  f5auditdns validate -ho 192.0.2.20 -u auditor --insecure
  f5auditdns validate -ho f5auditdns.com -u auditor
  f5auditdns validate -ho f5auditdns.com -u auditor --insecure
"""
    collect_examples = r"""Examples:
  f5auditdns collect -ho 192.0.2.20 -u auditor
  f5auditdns collect -ho 192.0.2.20 -u auditor --insecure
  f5auditdns collect -ho 192.0.2.20 -u auditor --insecure -o .\raw_dns
  f5auditdns collect -ho f5auditdns.com -u auditor
  f5auditdns collect -ho f5auditdns.com -u auditor --insecure -o .\raw_dns

Without -o, the output folder uses the BIG-IP device hostname and timestamp,
and the final output prints an analyze command you can copy and paste.
"""
    analyze_examples = r"""Examples (no BIG-IP connection needed):
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw "/Common/GDL-F5=.\raw_ltm_gdl" -o DNS_Audit.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw "GDL-F5=.\ltm_gdl_raw" --ltm-raw "QRO-F5=.\ltm_qro_raw"
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\AllLTM_RAW -o .\DNS_Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\AllLTM_RAW --ltm-coverage-complete
  f5auditdns analyze --from-raw .\raw_dns -o DNS_Audit.xlsx
  f5auditdns analyze --from-raw .\raw_dns -o DNS_Audit.xlsx --ltm-raw "/Common/GDL-F5=.\raw_ltm_gdl"
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\LTMAudits -o DNS_Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\LTMAudits --ltm-coverage-complete -o DNS_Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\LTMAudits --file .\freed_ips.txt -o Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ip-file .\IPs_To_Delete.txt --candidates-txt .\Candidates.txt --procedure-txt .\Plan.txt -o Cleanup.xlsx
  f5auditdns analyze --from-raw .\raw_dns --virtual-server vs_app -o Highlighted.xlsx
  f5auditdns analyze --from-raw .\raw_dns --ltm-raw-dir .\LTMAudits --file .\freed_ips.txt -o Highlighted_And_Simulated.xlsx
  f5auditdns analyze --from-raw .\examples\raw_simulado -o DNS_Audit.xlsx
  f5auditdns analyze --from-raw .\raw_dns --format csv -o .\reports_csv
  f5auditdns diagram --from-raw .\raw_dns -o .\topology
  f5auditdns --diagram --raw .\raw_dns --ltm-raw-dir .\LTMAudits
  f5auditdns diagram --mock -o .\mock_topology
"""
    examples += """

Ejemplos (español):
  f5auditdns collect -ho dns01.example.test -u auditor -o .\\DNS_RAW
  f5auditdns analyze --from-raw .\\DNS_RAW --virtual-server vs_app -o VS_Resaltado.xlsx
  f5auditdns analyze --from-raw .\\DNS_RAW --ltm-raw-dir .\\LTM_RAW --file .\\lista.xlsx -o Reporte.xlsx

Importante: --file busca/resalta y, si contiene IPs, TAMBIEN simula
su retirada en Pool Impact (Approval Status=PENDING). Nombres de VS solo buscan.
Use --search-only si solo quiere amarillo sin simular cambios.
--freed-ip-file agrega evidencia opcional. Nunca se ejecutan comandos tmsh.
"""
    validate_examples += """

Ejemplos (español): comprobar acceso de lectura a API REST.
  f5auditdns validate -ho 192.0.2.20 -u auditor
"""
    collect_examples += """

Ejemplos (español): capturar RAW sin modificar BIG-IP.
  f5auditdns collect -ho dns01.example.test -u auditor -o .\\DNS_RAW
"""
    analyze_examples += """

Ejemplos (español): analizar RAW existentes sin conexión al BIG-IP.
  f5auditdns analyze --from-raw .\\DNS_RAW --virtual-server vs_app -o VS_Resaltado.xlsx
  f5auditdns analyze --from-raw .\\DNS_RAW --ltm-raw-dir .\\LTM_RAW --file .\\lista.xlsx -o Reporte.xlsx
  f5auditdns analyze --from-raw .\\DNS_RAW --freed-ip-file .\\freed_ips.xlsx -o Cleanup.xlsx

--file: buscar/resaltar; las IPs válidas también alimentan FreedIP y Pool Impact.
--search-only: --file solo resalta, sin simulación FreedIP.
--freed-ip-file: evidencia adicional para simulación, nunca autorización.
Ninguna opción cambia Verdict ni Approval Status (PENDING).
"""
    p = argparse.ArgumentParser(
        prog="f5auditdns",
        description="Read-only F5 BIG-IP DNS / GSLB audit / Auditoría DNS/GSLB de solo lectura (independiente de F5Audit LTM).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=examples,
    )
    p.add_argument("--version", action="version", version=f"F5AuditDNS {__version__}")
    subs = p.add_subparsers(dest="command", required=True)
    for name in ("validate", "collect", "analyze", "diagram", "backup-tmsh"):
        sub = subs.add_parser(name, help={
            "validate": "Check DNS API read permissions / Comprobar permisos API DNS",
            "collect": "Collect a read-only JSON snapshot / Recopilar RAW JSON sin modificar BIG-IP",
            "analyze": "Analyze saved snapshot, export Excel/CSV / Analizar RAW y exportar Excel/CSV",
            "diagram": "Map GSLB topology as offline HTML/JSON / Mapa GSLB interactivo desde RAW",
            "backup-tmsh": "Capture read-only TMSH list output by SSH / Respaldar TMSH sin cambios",
        }[name], formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog={"validate": validate_examples, "collect": collect_examples,
                    "analyze": analyze_examples, "backup-tmsh": r"""Examples / Ejemplos:
  f5auditdns backup-tmsh -ho dns01.example.test -u auditor --insecure-ssh -o .\DNS_TMSH_Backup

By default uses Netmiko (Windows friendly, no ssh.exe). SSH password is hidden
at prompt or read from F5AUDITDNS_SSH_PASSWORD; host-key verification is strict
unless --insecure-ssh is provided. Backups may contain secrets: NO subir a GitHub.
""", "diagram": r"""Examples / Ejemplos:
  f5auditdns diagram --from-raw .\DNS_RAW -o .\GSLB_Map
  f5auditdns --diagram --raw .\DNS_RAW --ltm-raw-dir .\LTM_RAW
  f5auditdns diagram --mock -o .\GSLB_Demo
  f5auditdns diagram --from-raw .\DNS_RAW -o .\GSLB_Map --format json

Generates gtm_topology.json and f5_dns_topology.html by default.
Genera JSON y HTML interactivo sin realizar cambios. Los estados son snapshots, no son tiempo real.
"""}[name])
        if name in ("validate", "collect"):
            sub.add_argument("-ho", "--host", required=True,
                             help="BIG-IP management IP or FQDN / IP de administración o nombre DNS")
            sub.add_argument("-u", "--user", required=True, help="BIG-IP username / Usuario BIG-IP")
            sub.add_argument("-p", "--password", help="Not recommended: use prompt/env var / Preferir prompt o variable F5AUDITDNS_PASSWORD")
            sub.add_argument("--insecure", action="store_true", help="Disable TLS verification (authorized cases) / Desactivar TLS (casos autorizados)")
            sub.add_argument("--timeout", type=int, default=30, help="REST timeout (default 30s) / Timeout REST (30s)")
            sub.add_argument("--page-size", type=int, default=100, help="Objects per REST page (100) / Objetos por página REST (100)")
            sub.add_argument("--provider", default="tmos", help="Authentication provider (tmos) / Proveedor de autenticación (tmos)")
        if name == "backup-tmsh":
            sub.add_argument("-ho", "--host", required=True, help="F5 DNS management address / Host DNS")
            sub.add_argument("-u", "--user", required=True, help="SSH username / Usuario SSH")
            sub.add_argument("-o", "--out", required=True, help="New confidential backup directory / Carpeta nueva de respaldo")
            sub.add_argument("--ssh-timeout", type=int, default=120, help="Per-command SSH timeout in seconds / Timeout SSH")
            sub.add_argument("--ssh-port", type=int, default=22, help="SSH TCP port (default 22) / Puerto SSH")
            sub.add_argument("--ssh-backend", choices=("netmiko", "paramiko", "openssh"), default="netmiko",
                             help="Netmiko (default, Windows), Paramiko or OpenSSH / Backend SSH")
            sub.add_argument("--ssh-shell", choices=("auto", "bash", "tmsh"), default="auto",
                             help="Remote BIG-IP login shell detection (default: auto) / Prompt de ingreso")
            sub.add_argument("--insecure-ssh", action="store_true",
                             help="Accept SSH host key WITHOUT verification (risk of impersonation) / No validar host key")
            sub.add_argument("--core-only", action="store_true", help="Skip optional GTM references / Omitir inventarios opcionales")
        if name == "collect":
            sub.add_argument("-o", "--save-raw", default=None,
                             help="Snapshot directory / Directorio RAW (default: ./f5auditDNS_raw_HOSTNAME_YYYYMMDD_HHMM)")
            sub.add_argument("--no-stats", action="store_true", help="Skip operational /stats / Omitir estadísticas operativas")
            sub.add_argument("--scope", choices=("core", "all"), default="all",
                             help="core: GSLB only; all: auxiliaries / core: GSLB; all: monitores, reglas y topología")
        if name == "analyze":
            sub.add_argument("--from-raw", required=True, help="Saved DNS RAW directory / Directorio RAW DNS existente")
            sub.add_argument("--ltm-raw", action="append", default=[], metavar="GSLB_SERVER=PATH",
                             help="Explicit GSLB Server=LTM RAW mapping / Mapeo explícito GSLB Server=RAW LTM (repetible)")
            sub.add_argument("--ltm-raw-dir", action="append", default=[], metavar="DIR",
                             help="Find LTM RAWs recursively (repeatable) / Buscar RAW LTM recursivamente (repetible)")
            sub.add_argument("--ltm-coverage-complete", action="store_true",
                             help="Operator asserts complete relevant LTM coverage; no automatic approval / "
                                  "Operador confirma cobertura LTM; no autoriza eliminación")
            sub.add_argument("--virtual-server", "--vs", action="append", default=[], metavar="NAME",
                             help="Highlight VS name or SERVER:VS (repeatable) / Resaltar VS o SERVER:VS (repetible)")
            sub.add_argument("--object", "--search", action="append", default=[], metavar="NAME",
                             help="Highlight object name or endpoint / Resaltar nombre de objeto, pool, Wide IP o IP")
            sub.add_argument("--file", action="append", default=[], metavar="FILE",
                             help="TXT/CSV/XLSX: highlight names and IPs; IP values ALSO simulate "
                                  "unapproved FreedIP cleanup / Resaltar y simular IPs como evidencia NO aprobada")
            sub.add_argument("--search-only", action="store_true",
                             help="With --file, highlight only (skip automatic FreedIP simulation) / "
                                  "Solo resaltar, sin simulación automática")
            sub.add_argument("--freed-ip-file", metavar="FILE",
                             help="Additional explicit FreedIP evidence; merges with --file IPs / "
                                  "Evidencia adicional de IPs decomisionadas, sin aprobación automática")
            sub.add_argument("--tmsh-backup-dir", metavar="DIR",
                             help="Secure TMSH all-properties backup used for rollback references / Respaldo TMSH original")
            sub.add_argument("--approval-file", metavar="TXT",
                             help="Explicit approved MEMBER/POOL rows with ticket; no execution / Lista de aprobaciones")
            sub.add_argument("--procedure-txt", metavar="TXT",
                             help="Write non-executable cleanup procedure TXT / Procedimiento TXT con prechecks y rollback")
            sub.add_argument("--ip-file", "--cleanup-ips", metavar="TXT",
                             help="Explicit TXT/CSV/XLSX list of candidate IP endpoints / Lista de IPs a evaluar")
            sub.add_argument("--candidates-txt", metavar="TXT",
                             help="Write a PENDING, operator-editable approval manifest from IP matches / Candidatos PENDING")
            sub.add_argument("--compact-procedure", action="store_true",
                             help="Group approved member removals by pool, show empty-pool gates and compact rollback / TXT compacto")
            sub.add_argument("--change-id", default="CHG-REPLACE", metavar="ID",
                             help="Draft change ID (never grants approval) / Ticket de referencia")
            sub.add_argument("--max-snapshot-gap-hours", type=float, default=48, metavar="HOURS",
                             help="Max DNS/LTM age gap (48h) / Diferencia máxima RAW DNS/LTM (48h)")
            sub.add_argument("-o", "--out", default="F5_DNS_Audit.xlsx", help="Output XLSX or CSV directory / Excel o directorio CSV de salida")
            sub.add_argument("--format", choices=("excel", "csv"), default="excel")
        if name == "diagram":
            sub.add_argument("--from-raw", "--raw", default=None, metavar="DIR",
                             help="Existing F5AuditDNS RAW directory / Directorio RAW DNS existente")
            sub.add_argument("--device-label", default=None, metavar="NAME",
                             help="Override displayed device label, preserving raw source / Nombre visible del appliance")
            sub.add_argument("--mock", action="store_true",
                             help="Generate synthetic multi-partition example; no BIG-IP / Datos ficticios")
            sub.add_argument("--ltm-raw-dir", action="append", default=[], metavar="DIR",
                             help="Optional LTM evidence snapshots (repeatable) / RAW LTM opcional")
            sub.add_argument("-o", "--out", default="GSLB_Topology",
                             help="Output folder or HTML/JSON file path / Carpeta o ruta HTML/JSON")
            sub.add_argument("--format", choices=("both", "html", "json"), default="both",
                             help="Export both HTML and JSON by default / HTML, JSON o ambos")
            sub.add_argument("--d3-js", metavar="PATH",
                             help="Embed local D3.js v7 minified bundle for fully offline D3 / Insertar D3 v7 local")
            sub.add_argument("--no-raw-inspector", action="store_true",
                             help="Omit per-object JSON from HTML (safer to share) / Ocultar JSON de objetos")
            sub.add_argument("--open", action="store_true", dest="open_browser",
                             help="Open the generated HTML in local browser / Abrir navegador local")
        sub.add_argument("-v", "--verbose", action="store_true", help="Show collection progress / Mostrar progreso de la recolección")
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


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Backwards-friendly convenience alias requested by operators:
    # f5auditdns --diagram --raw DIR  ==  f5auditdns diagram --from-raw DIR
    if argv and argv[0] == "--diagram":
        argv[0] = "diagram"
    p = parser()
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s: %(message)s")
    try:
        if args.command == "backup-tmsh":
            from .tmsh_backup import capture_tmsh_ssh
            if args.ssh_timeout <= 0:
                raise ValueError("--ssh-timeout must be positive")
            if args.insecure_ssh:
                print("WARNING: SSH HOST KEY VERIFICATION DISABLED; server identity cannot be authenticated.", file=sys.stderr)
            ssh_password = None
            if args.ssh_backend in ("netmiko", "paramiko"):
                ssh_password = os.environ.get("F5AUDITDNS_SSH_PASSWORD") or getpass.getpass("BIG-IP SSH password: ")
            dest = capture_tmsh_ssh(args.host, args.user, args.out, timeout=args.ssh_timeout,
                                    include_optional=not args.core_only,
                                    backend=args.ssh_backend, password=ssh_password,
                                    insecure_ssh=args.insecure_ssh, port=args.ssh_port,
                                    ssh_shell=args.ssh_shell)
            print(f"Confidential read-only TMSH backup: {dest}")
            print("WARNING: all-properties may contain secrets. Never commit or share this directory.")
            return 0
        if args.command == "validate":
            client = make_client(args)
            results = validate(client)
            print("\nF5AuditDNS | API Access Validation")
            for path, state, status in results:
                print(f"  {state:<5} HTTP {status:<3} {path}")
            good = all(r[1] == "OK" for r in results)
            print("Result:", "PASS" if good else "INCOMPLETE")
            return 0 if good else 2
        if args.command == "collect":
            started_at = datetime.now().astimezone()
            # Keep the explicit-folder no-overwrite check before making any
            # network connection. The default folder is chosen after fetching
            # the device hostname (with a safe fallback to the -ho value).
            if args.save_raw is not None:
                path = Path(args.save_raw)
                if path.exists() and (not path.is_dir() or any(path.iterdir())):
                    print(f"ERROR: {path} is not an empty folder. Choose a new snapshot folder.", file=sys.stderr)
                    return 2
            print(f"Collecting BIG-IP DNS/GSLB: {args.host} | scope={args.scope}")
            client = make_client(args)
            hostname = None
            if args.save_raw is None:
                hostname, discovered = resolve_device_hostname(client, args.host)
                if not discovered:
                    print("WARNING: BIG-IP hostname unavailable; using -ho value for folder name.")
                path = auto_snapshot_directory(hostname, started_at)
            snapshot = Collector(client, args.host, args.scope, collect_stats=not args.no_stats).collect()
            if hostname is not None:
                snapshot.meta["device_hostname"] = hostname
            snapshot.write(path)
            ok = snapshot.meta.get("success_count", 0)
            bad = snapshot.meta.get("warning_count", 0)
            print(f"Raw snapshot saved: {shell_path(path)} | OK datasets: {ok} | warnings: {bad}")
            if args.no_stats:
                print("Operational stats: skipped (--no-stats).")
            else:
                requests = [v for k, v in snapshot.meta["endpoint_results"].items() if k.startswith("stats_")]
                print(f"Operational stats: {requests.count('OK')}/{len(requests)} endpoints returned a stats response. "
                      "See Collection Health and Health Source in the report.")
            print("The audit is read-only; no configuration was modified.")
            print("\nNext step: analyze this snapshot (run in the SAME directory):")
            print(f'  f5auditdns analyze --from-raw "{shell_path(path)}" -o ".{os.sep}DNS_Audit.xlsx"')
            print("\nOr create an interactive GSLB topology (offline / sin volver a conectar):")
            print(f'  f5auditdns diagram --from-raw "{shell_path(path)}" -o ".{os.sep}GSLB_Topology"')
            return 0 if bad == 0 else 2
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
                print(f"Topology JSON: {json_path}")
            if args.format in ("html", "both"):
                render_diagram_html(graph, html_path, d3_js=args.d3_js)
                print(f"Interactive topology HTML: {html_path}")
            info = graph["summary"]
            print(f"Objects: {info['nodes']} | relationships: {info['edges']} | "
                  f"partitions: {info['partitions']} | review items: {info['reviewObjects']}")
            print("READ ONLY: no BIG-IP operation executed. All delete references are NOT RUN.")
            if args.open_browser:
                if args.format == "json":
                    raise ValueError("--open requires HTML output; remove --format json")
                import webbrowser
                webbrowser.open(html_path.resolve().as_uri())
            return 0
        snapshot = Snapshot.read(args.from_raw)
        if args.max_snapshot_gap_hours <= 0:
            raise ValueError("--max-snapshot-gap-hours must be positive")
        ltm_snapshots = parse_ltm_mappings(args.ltm_raw)
        if args.ltm_coverage_complete and not args.ltm_raw_dir:
            raise ValueError("--ltm-coverage-complete requires --ltm-raw-dir")
        ltm_scan = discover_ltm_snapshots(args.ltm_raw_dir) if args.ltm_raw_dir else None
        if ltm_scan and not ltm_scan.inventories:
            raise LtmSnapshotError("No valid F5Audit LTM raw snapshots found under --ltm-raw-dir")
        if ltm_scan:
            print(f"LTM auto-discovery: {len(ltm_scan.inventories)} valid snapshot(s) "
                  f"| warnings: {len(ltm_scan.warnings)} | coverage confirmed: "
                  f"{'YES' if args.ltm_coverage_complete else 'NO'}")
            for inv in ltm_scan.inventories:
                print(f"  LTM {inv.host} | {len(inv.virtuals)} VS | {inv.directory}")
            for warning in ltm_scan.warnings:
                print(f"  WARNING: {warning}")
        # A DECO IP list is also a visual search list. Keep its impact simulation
        # and its yellow highlights synchronized, including approved runs.
        search_files = list(args.file)
        if args.ip_file:
            search_files.append(args.ip_file)
        if args.freed_ip_file:
            search_files.append(args.freed_ip_file)
        search_terms = load_search_terms(args.virtual_server, args.object, search_files)
        if args.file and not search_terms:
            raise ValueError("No valid search values found in --file; use IP addresses or object names")
        if search_terms:
            print(f"Offline search: {len(search_terms)} unique term(s); yellow highlights do not change Verdict or approval")
        # A --file list may mix names and IP addresses. Names are search terms
        # only; valid IP or IP:port[%RD] entries also feed the existing FreedIP
        # impact simulator. All results are REVIEW/PENDING, never approvals.
        # --search-only restores the previous highlight-only --file behavior.
        if args.search_only and (args.ip_file or args.candidates_txt):
            raise ValueError("--search-only is incompatible with --ip-file/--candidates-txt")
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
            print(f"FreedIP simulation: {len(freed_ips)} distinct IP/endpoint(s) from file(s); "
                  "evidence only, Approval Status=PENDING")
        elif args.file:
            print("No IP endpoints in --file for FreedIP simulation; search/highlighting only")
        audit = analyze(snapshot, ltm_snapshots, args.max_snapshot_gap_hours,
                        ltm_scan=ltm_scan, ltm_coverage_complete=args.ltm_coverage_complete,
                        freed_ips=freed_ips)
        if args.tmsh_backup_dir:
            from .tmsh_backup import TmshBackup
            from .rollback_engine import enrich_rollback
            backup = TmshBackup(args.tmsh_backup_dir)
            enrich_rollback(audit, backup)
            print(f"TMSH backup indexed: {len(backup.blocks)} objects. Rollback requires manual TMOS validation.")
        if args.approval_file and not args.procedure_txt:
            raise ValueError("--approval-file requires --procedure-txt")
        if args.compact_procedure and not args.procedure_txt:
            raise ValueError("--compact-procedure requires --procedure-txt")
        if args.ip_file and not freed_ips:
            raise ValueError("No valid IPs in --ip-file")
        if args.candidates_txt and args.procedure_txt and (
                Path(args.candidates_txt).resolve() == Path(args.procedure_txt).resolve()):
            raise ValueError("--candidates-txt and --procedure-txt must use different paths")
        compact = args.compact_procedure or bool(args.candidates_txt or args.ip_file)
        if args.candidates_txt or compact:
            from .ip_cleanup_plan import build_ip_candidates, write_candidate_manifest, write_compact_change_plan
            candidates = build_ip_candidates(audit, freed_ips)
            if args.candidates_txt:
                pending = write_candidate_manifest(candidates, args.candidates_txt,
                                                   ticket=args.change_id,
                                                   hostname=str(snapshot.meta.get('host') or ''))
                print(f"PENDING IP-based approval candidates TXT: {pending}")
            if compact and args.procedure_txt:
                from .change_plan import parse_approvals
                selections = parse_approvals(args.approval_file) if args.approval_file else None
                procedure = write_compact_change_plan(
                    audit, args.procedure_txt, candidates, selections,
                    hostname=str(snapshot.meta.get('host') or ''),
                    collected_at=str(snapshot.meta.get('collected_at') or ''))
                print(f"COMPACT READ-ONLY procedure: {procedure} (all commands NOT RUN)")
        if args.procedure_txt and not compact:
            from .change_plan import parse_approvals, write_change_plan
            selections = parse_approvals(args.approval_file) if args.approval_file else None
            out_txt = write_change_plan(audit, args.procedure_txt, selections,
                                        hostname=str(snapshot.meta.get('host') or ''),
                                        collected_at=str(snapshot.meta.get('collected_at') or ''))
            print(f"Non-executable cleanup procedure TXT: {out_txt}")
        if args.format == "csv":
            paths = as_csv(audit, args.out, search_terms=search_terms)
            print(f"Generated {len(paths)} CSV files in {args.out}")
        else:
            filename = as_excel(audit, args.out, search_terms=search_terms)
            print(f"Excel report: {filename}")
        print(f"Wide IPs: {len(audit.wideips)} | Pools: {len(audit.pools)} "
              f"| Members: {len(audit.members)} | Review items: {len(audit.manual_review)} "
              f"| Cleanup candidates: {len(audit.candidates)}")
        print("Delete/Rollback are NOT RUN reference commands only; no changes made to BIG-IP.")
        return 0
    except (F5ClientError, SnapshotError, LtmSnapshotError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
