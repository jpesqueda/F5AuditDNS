# F5AuditDNS

Read-only audit, decommission planning and diagrams for **F5 BIG-IP DNS (GTM/GSLB)**.

`v0.7.0` · Python 3.9+ · Windows / Linux / macOS

F5AuditDNS collects the GSLB configuration through iControl REST (GET only) into an
offline RAW snapshot. Everything after that runs offline, with no connection to the BIG-IP:

| Command | What it does |
|---------|--------------|
| `collect` / `validate` | Read-only REST snapshot of Wide IPs, pools, members, servers, virtual servers and stats |
| `analyze` | Full Excel/CSV audit, with optional LTM cross-check and yellow search highlights |
| `decom` | **New in 0.7.0.** From the retired IPs: Excel, MOP (with rollback) and impact diagram |
| `diagram` | Topology diagram. **New in 0.7.0:** simple layered view, filters, Mermaid export |
| `backup-tmsh` | Read-only `tmsh list` backup over SSH, used for rollback references |

No command changes the BIG-IP. Every `tmsh` change command is written for human review only.

## Install

```powershell
py -m pip install f5auditdns          # or, from a clone:  py -m pip install .
f5auditdns --version
```

## Quick start

```powershell
# 1. Snapshot (password is prompted)
f5auditdns collect -ho dns01.example.com -u auditor -o .\DNS_RAW

# 2. Decommission the IPs already retired on the LTMs
f5auditdns decom --from-raw .\DNS_RAW --ips .\IPs_Deco.txt -o .\DECOM_CHG123 --change-id CHG123

# 3. Diagram: impact of the retired IPs, or only some Wide IPs / pools / servers / IPs
f5auditdns diagram --from-raw .\DNS_RAW --ips .\IPs_Deco.txt -o .\Impact
f5auditdns diagram --from-raw .\DNS_RAW --filter app.example.com --filter pool_web -o .\Map
f5auditdns diagram --from-raw .\DNS_RAW --filter-file .\wideips.txt -o .\Map

# Full audit workbook only (IPs from --ip-file / --file in yellow, rollback filled)
f5auditdns analyze --from-raw .\DNS_RAW --ltm-raw-dir .\LTM_RAW --ip-file .\IPs_Deco.txt
```

## `decom` — DNS decommission by IP

Rules:

- Remove every pool member whose GSLB virtual server points to a listed IP (`IP`, `IP:port`, `IP%RD:port`).
- Delete a pool left empty.
- Delete a Wide IP left without any pool. A Wide IP that keeps other pools only has the dead pool removed.

Pools mentioned by iRules or topology, and Wide IPs in a distributed-app, go to **REVIEW** instead of being deleted.

Outputs (exactly three files):

| File | Content |
|------|---------|
| `<hostname>_F5auditdns.xlsx` | The full `analyze` workbook: retired IPs in yellow, and every rollback column filled with commands |
| `MOP_F5DNS.txt` | Procedure: 1 backups, 2–3 checks, 4 delete Wide IP, 5 remove pool from Wide IP, 6 members, 7–8 pools, 9 save, 10.A/10.B rollback |
| `<hostname>_F5DNS_diagram.html` | What is deleted, what loses a pool, and what stays, built from the IP list alone |

Rollback commands are rebuilt from the REST snapshot (order, ratio, state, LB mode, monitor, TTL, rules…).
Add `--tmsh-backup-dir` (from `backup-tmsh`) to use exact `tmsh list` text instead.
`analyze` also fills the rollback columns and now defaults to `<hostname>_F5auditdns.xlsx`.
See the [decommission guide](docs/DECOM_GUIDE_EN.md).

## `diagram`

- `--style simple` (default) draws one block per Wide IP: **Wide IP → Pool → Member (IP:port · VS) → GSLB Server → Data Center**. It is static and readable, with health dots and a text filter.
- `--filter NAME_OR_IP` (repeatable) and `--filter-file FILE` (TXT/CSV/XLSX) accept Wide IPs, pools, servers, virtual servers, data centers or IPs. Every Wide IP that touches a match is drawn complete.
- Outputs `f5_dns_topology.html`, `.json` and `.mmd` (Mermaid, for Confluence/GitHub/Markdown). Use `--format html|json|mermaid` to write only one of them.
- `--ips FILE` draws the decommission impact: summary cards and DELETE / REMOVE POOL / KEEP labels.
- `--style explorer` keeps the previous full interactive explorer. See the [Diagram guide](docs/DIAGRAM_GUIDE_EN.md).

## Safety

- REST collection is read-only (`GET`; one `POST` only to get the auth token). TLS verification is on by default.
- iRule text and credential-like fields are not written to the RAW snapshot.
- A matched IP, a yellow cell or a `DELETE` action is a proposal for review, not an approval.
- Rollback is only exact with the phase-0 backup / UCS; the rebuilt commands are a fallback.

## Docs

[User guide](docs/USER_GUIDE_EN.md) · [Decommission guide](docs/DECOM_GUIDE_EN.md) · [Diagram guide](docs/DIAGRAM_GUIDE_EN.md) ·
[Reference engine](docs/REFERENCE_ENGINE_EN.md) · [Publishing](docs/PUBLISHING_GITHUB_ACTIONS_EN.md) · [Changelog](CHANGELOG.md)

MIT License.
