# F5AuditDNS

Read-only audit, decommission planning and diagrams for **F5 BIG-IP DNS (GTM/GSLB)**.

`v0.7.7` · Python 3.9+ · Windows / Linux / macOS

F5AuditDNS collects the GSLB configuration through iControl REST (GET only) into an
offline RAW snapshot. Everything after that runs offline, with no connection to the BIG-IP:

| Command | What it does |
|---------|--------------|
| `collect` / `validate` | Read-only REST snapshot of Wide IPs, pools, members, servers, virtual servers and stats |
| `analyze` | Full Excel/CSV audit, with optional LTM cross-check and yellow search highlights |
| `decom` | **New in 0.7.0.** From the retired IPs: Excel, MOP (with rollback) and impact diagram |
| `diagram` | Topology diagram. **New in 0.7.0:** simple layered view, filters, Mermaid export |

No command changes the BIG-IP. Every `tmsh` change command is written for human review only.

![Decommission diagram: what is deleted, what loses a pool, what stays, with the details panel open](https://raw.githubusercontent.com/jpesqueda/F5AuditDNS/v0.7.3/docs/images/decom_diagram.png)

*Simulated data. Click any object for details; tick Wide IPs and export a MOP or a report for that selection.*

## Install

```powershell
py -m pip install f5auditdns          # or, from a clone:  py -m pip install .
f5auditdns --version
```

## Interactive mode

Run `f5auditdns` in a terminal to open the Rich menu. Select a number for validate,
collect, analyze, decom or diagram. Collect always uses full scope in the menu
and remembers the RAW folder for subsequent operations. TLS verification defaults
to enabled. Enter or 0 returns to the main menu; Q exits. No screen clearing,
Textual or full-screen UI is used. Direct commands remain suitable for automation.

## Quick start

```powershell
# 1. Snapshot (password is prompted)
f5auditdns collect -ho dns01.example.com -u auditor -o .\DNS_RAW

# 2. Decommission the IPs already retired on the LTMs
f5auditdns decom -r .\DNS_RAW -i .\IPs_Deco.txt            # writes .\DECOM_YYYY_MM_DD

# 3. Diagram: impact of the retired IPs, or only some Wide IPs / pools / servers / IPs
f5auditdns diagram -r .\DNS_RAW -i .\IPs_Deco.txt -o .\Impact
f5auditdns diagram -r .\DNS_RAW -f app.example.com -f pool_web -o .\Map
f5auditdns diagram -r .\DNS_RAW --filter-file .\wideips.txt -o .\Map

# Full audit workbook only (IPs from -i in yellow, rollback filled)
f5auditdns analyze -r .\DNS_RAW --ltm-raw-dir .\LTM_RAW -i .\IPs_Deco.txt
```

`f5auditdns --help` shows the workflow and examples for every mode; `f5auditdns <mode> --help` shows all options.
Common short options:

| Option | Meaning | Modes |
|--------|---------|-------|
| `-ho`, `--host` | BIG-IP DNS host name or IP | validate, collect |
| `-u`, `--user` | User name (read-only role is enough) | validate, collect |
| `-p`, `--password` | Password (omit it to be prompted) | validate, collect |
| `-o`, `--output` | Output folder or file | collect, analyze, decom, diagram |
| `-r`, `--raw` | RAW snapshot folder from `collect` | analyze, decom, diagram |
| `-i`, `--ips` | File with the retired IPs (TXT/CSV/XLSX) | analyze, decom, diagram |
| `-f`, `--filter` | Wide IP, pool, server or IP to draw (repeatable) | diagram |

## Try it without a BIG-IP

The repository ships a simulated snapshot (fictitious names, RFC 5737 IPs) that covers every decommission case:

```powershell
git clone https://github.com/jpesqueda/F5AuditDNS.git && cd F5AuditDNS
py -m pip install .
f5auditdns decom --from-raw examples/raw_decom_simulated --ips examples/retired_ips_SIMULATED.txt -o DECOM_demo-0001
```

Open `DECOM_demo/dns01.example.com_F5DNS_diagram.html`, then read `MOP_F5DNS.txt` and the Excel.
`examples/create_decom_demo.py` rebuilds the demo data.

## `decom` — DNS decommission by IP

Rules:

- Remove every pool member whose GSLB virtual server points to a listed IP (`IP`, `IP:port`, `IP%RD:port`).
- Delete a pool left empty.
- Delete a Wide IP left without any pool. A Wide IP that keeps other pools only has the dead pool removed.
- Remove the GSLB virtual servers of those IPs from their GTM server once no pool uses them. GTM servers left empty are listed, not deleted.

Pools mentioned by iRules or topology, and Wide IPs in a distributed-app, go to **REVIEW** instead of being deleted.

Outputs (exactly three files):

| File | Content |
|------|---------|
| `<hostname>_F5auditdns.xlsx` | The full `analyze` workbook: retired IPs in yellow, and every rollback column filled with commands |
| `MOP_F5DNS.txt` | Procedure: 1 backups, 2–3 checks, 4 delete Wide IP, 5 remove pool from Wide IP, 6 members, 7–9 pools, 10–11 virtual servers / GTM servers, 12 save, 13.A/13.B rollback |
| `<hostname>_F5DNS_diagram.html` | What is deleted, what loses a pool, and what stays, built from the IP list alone |

Rollback commands are rebuilt from the REST snapshot (order, ratio, state, LB mode, monitor, TTL, rules…).
`analyze` also fills the rollback columns and now defaults to `<hostname>_F5auditdns.xlsx`.
See the [decommission guide](docs/DECOM_GUIDE_EN.md).

## `diagram`

- `--style simple` (default) draws one block per Wide IP: **Wide IP → Pool → Member (IP:port · VS) → GSLB Server → Data Center**. It is static and readable, with health dots and a text filter.
- `--filter NAME_OR_IP` (repeatable) and `--filter-file FILE` (TXT/CSV/XLSX) accept Wide IPs, pools, servers, virtual servers, data centers or IPs. Every Wide IP that touches a match is drawn complete.
- Outputs `f5_dns_topology.html`, `.json` and `.mmd` (Mermaid, for Confluence/GitHub/Markdown). Use `--format html|json|mermaid` to write only one of them.
- `--ips FILE` draws the decommission impact: summary cards and DELETE / REMOVE POOL / KEEP labels.
- Click any object to see its details (settings, health, plan action, REST properties) in a side panel.
- Tick Wide IPs and use **Export report (.txt)**; in decommission mode **Export MOP (.txt)** writes a MOP for the
  selection only. Each box selects only its Wide IP; when a deleted pool is shared, the MOP also removes it from the other Wide IPs.
- **Mark for deletion** adds objects the IP list does not touch (empty pools, whole Wide IPs, pool members,
  virtual servers, GTM servers); **Cleanup findings** shows empty pools, Wide IPs without pools, unused pools and
  GTM servers without virtual servers. **Export Excel (.xlsx)** writes a copy of the decom workbook with only the
  selection. The MOP, report and Excel are rebuilt in the browser, no new run needed
  ([guide](docs/DECOM_GUIDE_EN.md#deleting-extra-objects-empty-pools-whole-wide-ips-gtm-servers)).
- `--style explorer` keeps the previous full interactive explorer. See the [Diagram guide](docs/DIAGRAM_GUIDE_EN.md).

## Safety

- REST collection is read-only (`GET`; one `POST` only to get the auth token). TLS verification is on by default.
- iRule text and credential-like fields are not written to the RAW snapshot.
- A matched IP, a yellow cell or a `DELETE` action is a proposal for review, not an approval.
- Rollback is only exact with the phase-0 backup / UCS; the rebuilt commands are a fallback.

## Contributing

Issues and pull requests are welcome: bug reports, TMOS version differences, new checks or report ideas.

- Never attach real RAW snapshots, Excel files, MOPs or diagrams to an issue: they contain your object names and IPs.
  Reproduce with the simulated examples, or replace names with `example.com` and IPs with RFC 5737 ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Run `python -m pytest -q` before opening a pull request; CI runs on Windows and Linux with Python 3.9 and 3.12.

## Docs

[User guide](docs/USER_GUIDE_EN.md) · [Decommission guide](docs/DECOM_GUIDE_EN.md) · [Diagram guide](docs/DIAGRAM_GUIDE_EN.md) ·
[Reference engine](docs/REFERENCE_ENGINE_EN.md) · [Publishing](docs/PUBLISHING_GITHUB_ACTIONS_EN.md) · [Changelog](CHANGELOG.md)

MIT License.
