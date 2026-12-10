## [0.7.7] — 2026-12-10

- Rich terminal menu (no Textual): online/offline sections, compact command panels and progress.
- Running without arguments starts a persistent session: Q exits; Enter or 0 returns to the menu. Recoverable errors and Ctrl+C during an operation return to the menu; EOF closes a disconnected terminal.
- Collect always uses all scope in the menu, asks for TLS and then the output folder, and remembers the RAW folder for subsequent offline operations. No collection summary.
- Validate shows the endpoint table and result; analyze and decom show one progress bar and generated files; diagram retains its inventory summary.
- Next actions open generated local files/folders or continue using the collected snapshot. Direct CLI arguments and report/MOP contents are unchanged.

## [0.7.6] — 2026-12-10

- `--insecure` works before the command too (`f5auditdns --insecure`) and is passed on to validate and collect.
- Fixed: `--insecure` was ignored when `REQUESTS_CA_BUNDLE` or `CURL_CA_BUNDLE` is set. Every REST call now passes its TLS setting explicitly.
- Interactive `collect` and `validate` ask in this order: hostname, user, password, then mode (`collect` only: core or all).
- Interactive prompts are no longer padded or aligned.

## [0.7.5] — 2026-12-10

- Running `f5auditdns` with no arguments in a terminal shows a menu: validate, collect, analyze, decom, diagram, q.
- Missing required options are asked for, one prompt per option, with the labels aligned. Values given on the command line are not asked again.
- Enter on the last prompt runs the command at once. Output folders are optional and use the dated defaults.
- Outside a terminal, running with no arguments still prints the usage error.

## [0.7.4] — 2026-12-10

- Diagram: double-click an object to mark it for deletion; double-click again to unmark it. Objects that come from the IP list stay blocked and open their details panel instead.
- Diagram: the details panel waits briefly after a click, so a double-click does not open it and shift the layout.
- Diagram: the summary cards at the top are collapsible (click "Summary").
- Diagram: new "Export diagram (.html)" button writes a copy with only the selected Wide IP groups and the marks inside them. The copy does not write to the browser's stored marks.
- Diagram: the default output is HTML only (`--format html`); the console summary is shorter.
- Console: progress bar for `collect` and `decom`, aligned summary rows, and colored next-step commands and results. `NO_COLOR` is respected and colors appear only on a terminal.
- Removed unused code and imports; `console.py` is the single place for console output helpers.

- Removed `backup-tmsh` (SSH capture with Netmiko, Paramiko and OpenSSH) and every TMSH backup reference:
  `--tmsh-backup-dir`, the TMSH reader, the TMSH rollback engine and their tests and examples.
- Removed the v0.6.0 approval and procedure options: `--approval-file`, `--procedure-txt`, `--candidates-txt`,
  `--compact-procedure`, and the IP-based compact cleanup plan. `decom` and its MOP cover the same case.
- `decom` takes only `-r`, `-i` and `-o`. `-c/--change-id` and `--ltm-raw-dir` are removed from `decom`;
  `analyze` no longer takes `-c`. The MOP shows `Change: -` when no change number is given.
- `decom` default output folder is `DECOM_YYYY_MM_DD` (for example `DECOM_2026_12_10`); `-o` overrides it.
- Rollback commands always come from the REST snapshot.

## Unreleased — v0.6.1 Windows TMSH SSH support (Netmiko default)

- `backup-tmsh` now defaults to Netmiko, with a generic SSH session that does not alter TMOS CLI preferences; compatible with Windows without `ssh.exe`. Password prompt is hidden; optional `F5AUDITDNS_SSH_PASSWORD` environment variable.
- `--insecure-ssh` explicitly disables host-key checking (warning displayed); secure host verification remains the default.
- `--ssh-port`, `--ssh-shell {auto,bash,tmsh}`, and `--ssh-backend {netmiko,paramiko,openssh}`. One SSH session per backup; Netmiko supports Bash and TMSH login prompts. Paramiko and OpenSSH remain optional alternatives. Local tests use mocked SSH; real F5 login must be validated.
- Backups and rollback commands remain READ ONLY; no sensitive SSH command output written to console.

# Changelog

## [0.7.3] — 2026-12-04

- **Mark extra objects for deletion in the diagram.** Click a Wide IP, pool, pool member, GSLB virtual server or
  GTM server and use **Mark for deletion**, or the buttons in each group header (**Delete Wide IP**,
  **Delete empty pool**, **Delete GTM server**). The **Delete list** panel shows what is marked, can mark all
  empty pools at once and previews the effect. Marks are kept in the browser per device and snapshot.
- **Export MOP is computed in the browser** for the selected Wide IPs plus the marked objects, with no new run:
  `static/diagram_planner.js` is a line-by-line port of the Python planner; tests run it in Node and compare the
  MOP with Python byte for byte. Dependencies are expanded automatically:
  - a deleted Wide IP takes its pools only when no other Wide IP uses them;
  - a deleted pool removes its members first and is detached from its Wide IPs (a Wide IP left without pools is
    deleted);
  - a deleted GTM server removes its virtual servers (and the pool members that use them) and is deleted last;
  - topology records and distributed applications block a deletion (manual review); iRule mentions are listed
    for step 3.
- Objects that the plan already deletes cannot be marked again (the button is disabled and says why), and a mark
  that a newer one makes redundant (for example a pool of a Wide IP marked later) is dropped from the list.
- A Wide IP that keeps other pools is green **KEEP** (its removed pool stays red). The filter option is now "Wide IP stays".
- The summary cards follow the selection: with nothing ticked or marked they show the IP-list totals; once you tick or
  mark something they show what that selection changes (Wide IPs, pools, members, virtual servers, GTM servers).
- Every object is marked on its own: a Wide IP, a pool, a virtual server or a member, in any combination. Marking or
  unmarking one never changes another mark, and the group checkbox only sets the MOP scope.
- Only the objects you mark by hand turn **purple** (labelled DELETE): a pool, Wide IP, member or virtual server
  (a marked virtual server is shown on its member). Everything else keeps the colours of the IP-list plan, so a pool
  that keeps members stays green. The side panel explains what the mark implies ("its virtual server ... is deleted").
- Every mark is individual: marking a pool, member or virtual server never ticks a group and never deletes its parent.
  A pool or Wide IP left empty by hand marks **stays** (the MOP shows `[no pools left]`), unless you mark it too.
  Emptying by the IP list still deletes the pool / Wide IP as before. Unticking a group drops the marks shown only there.
- **Clear all** unticks every Wide IP and empties the delete list.
- Each checkbox now selects only its own Wide IP (before, Wide IPs sharing a pool or virtual server were all ticked
  together). The plan still adds what depends on the selection: a deleted pool is also removed from the other Wide
  IPs that use it, and a virtual server still used by another pool is kept.
- **Export report** uses a new layout: summary of the selection, the marked objects by type, manual review, and a
  dependency tree per Wide IP (state, LB mode, iRules, pools in order, members with IP:port, state and plan),
  plus the GTM servers that lose virtual servers.
- **Export Excel (.xlsx)**: pick the workbook that `decom` wrote and download a copy with only the rows of the
  selection (same colours, yellow IPs and filters). It runs in the browser, needs no library and does not change
  the original file.
- **Cleanup findings** (optional, off by default): empty pools, Wide IPs without pools, pools without a Wide IP and
  GTM servers without virtual servers, each with a mark button. Empty pools get an `EMPTY` badge.
- **New MOP layout**: no code fences; 1 Backups, 2 Verify Wide IP, 3 Verify iRules, 4 Delete Wide IP, 5 Remove
  pool from Wide IP, 6 Remove pool members, 7 Verify pool, 8 Verify pool references, 9 Remove pool, 10 Verify
  virtual servers references (grouped per GTM server), 11 Remove virtual servers (one command per GTM server,
  then the selected GTM servers), 12 Save config, 13.A Rollback (Step 0 re-creates GTM servers and virtual
  servers) and 13.B Rollback from the backup files.
- **CLI**: `--help` shows the workflow and examples for every mode; short options are uniform across commands:
  `-ho/--host`, `-u/--user`, `-p/--password`, `-o/--output`, `-r/--raw`, `-i/--ips`, `-c/--change-id`,
  `-f/--filter`. The old long names still work.
- The Excel report is written much faster on large devices (no more quadratic cell styling).

## [0.7.2] — 2026-12-02

- `decom` now also removes the **GSLB virtual servers** of the retired IPs from their GTM server, once no remaining
  pool member uses them, including virtual servers that no pool used at all.
- MOP: step **8.B Remove virtual servers from GTM server** (discovery check, "no pool uses it" grep,
  `virtual-servers delete`, verification); backup to `/var/tmp/bkp_server.txt`; rollback **Step 0** re-adds the
  virtual servers (destination, translation, monitor) before the members, and 10.B restores `bkp_server.txt` first.
- GTM servers left without any virtual server are listed but **not** deleted (only if the device itself was retired).
- Warning when a GTM server has `virtual-server-discovery` enabled.
- Diagram: virtual servers are part of the change units and of **Export MOP**; unused virtual servers get their own
  block per GTM server; the details panel, summary cards and report show them.

## [0.7.1] — 2026-12-02

- Diagram: click any object (Wide IP, pool, member, GSLB server, data center) to open a details panel with its
  settings, health, plan action and REST properties.
- Diagram: checkbox per Wide IP, "Select visible" / "Clear", and **Export report (.txt)** for the selection.
- Decommission diagram (`decom`, `diagram --ips`): **Export MOP (.txt)** builds `MOP_F5DNS.txt` for the selected
  Wide IPs only. Wide IPs that share an affected pool form one change unit and are selected together, so a pool
  is never deleted while another Wide IP still uses it.
- The browser MOP is rendered from data computed in Python (`mop_parts` per change unit); tests compare the
  JavaScript renderer with `render_mop` line by line.
- One-click release: `release.yml` can be run from Actions (`workflow_dispatch`); it tests, builds, creates the
  `vX.Y.Z` tag and GitHub release from `CHANGELOG.md`, and publishes to PyPI.
- Simulated decommission demo (`examples/raw_decom_simulated`, `retired_ips_SIMULATED.txt`,
  `create_decom_demo.py`) and README screenshot; Contributing section.
- Sanitized examples and docs for public use: site codes replaced by neutral names (DC1/DC2, BIGIP-DC1/DC2),
  example domains only, documentation IP ranges in tests; `.gitignore` covers the v0.7 outputs
  (Excel, MOP, diagram, selection reports).

## [0.7.0] — 2026-12-01

Based on v0.6.0.

- New `decom` command. From a list of IPs already retired on the LTMs it writes exactly three files:
  `<hostname>_F5auditdns.xlsx` (the full audit workbook, retired IPs in yellow, rollback columns filled),
  `MOP_F5DNS.txt` (backups, checks, delete Wide IP / remove pool from Wide IP / members / pools, save,
  rollback 10.A commands and 10.B `load sys config verify merge`) and `<hostname>_F5DNS_diagram.html`.
- Plan rules: members removed; empty pools deleted; Wide IPs left without pools deleted; Wide IPs that keep
  other pools only lose the dead pool (`pools delete`, `pools-cname delete`, `last-resort-pool none`).
  iRule/topology mentions and distributed-apps go to REVIEW and keep the dependent objects.
- Rollback columns in the audit workbook (Wide IP, pool, member, DNS Chains, Pool Impact, GSLB VS) are now
  rebuilt from the REST snapshot when no `--tmsh-backup-dir` is given; `analyze` defaults to
  `<hostname>_F5auditdns.xlsx` and also highlights `--ip-file` IPs in yellow.
- `diagram`: new default `--style simple` (static Wide IP → Pool → Member → Server → DC blocks), `--filter` /
  `--filter-file`, `--ips` impact view (summary cards, DELETE / REMOVE POOL / KEEP) and Mermaid export.
  `--style explorer` keeps the previous viewer.
- English only: CLI help, MOP, diagram and documentation. Spanish duplicates (`*_ES.md`, README_ES, CHANGELOG_ES,
  PROJECT_CONTEXT_ES) removed; shorter README, decommission guide; stale release-note drafts removed.

## [0.5.4] — 2026-11-24 (development; awaiting CI and PyPI release)

- Make **Focused View** the default for large GSLB maps: one Wide IP and its dependency chain at a readable zoom, with a 25-entry paginated Service Explorer.
- Add FQDN/IP/VS/Server/DC search that automatically focuses matching services; retain partition and health filters.
- Keep full **Overview** for all partitions and unlinked/audit categories, but collapse and page oversized branches; bound Expand to visible groups.
- Add inspector **Show Dependencies** navigation for resources shared by multiple Wide IPs; no graph data or CSV/Excel content is removed.
- Add 295-Wide-IP synthetic stress regression, Node.js syntax test, and local Chromium browser smoke tests.
- No BIG-IP changes and no new collector endpoints. All tmsh references remain NOT RUN.


## [0.5.3] — 2026-11-24 (published to PyPI)

- Add offline `diagram --from-raw DIR` mode and `--diagram --raw DIR` alias without changing collector behavior.
- Add global fullPath-indexed topology graph across partitions, preserving Direct and Last Resort Wide IP references, shared Pool Members, GSLB VS, Servers, Data Centers, and health-monitor dependencies.
- Add conservative orphan/review classification and snapshot-only health propagation; do not infer iQuery outages from missing telemetry.
- Export portable `gtm_topology.json` and an interactive horizontal HTML tree with Bézier links, zoom/pan, search, partition/status filters, object inspector, sanitized REST JSON and NOT RUN references.
- Add synthetic `--mock` with three partitions, optional LTM inventory evidence, `--format`, `--open`, `--no-raw-inspector` and `--d3-js` for embedding local D3 v7.
- Preserve all original analysis/Excel functions; add bilingual diagram documentation and regression tests.

## [0.5.2] — 2026-11-20 (development; not published)

- A single repeatable `analyze --file FILE` (TXT/CSV/XLSX) now highlights yellow and uses valid IP/endpoint entries for unapproved FreedIP/Pool Impact simulation.
- Object and GSLB VS names remain search-only; `--search-only` restores the previous highlight-only behavior.
- Preserve `--freed-ip-file` for explicit additional evidence and deduplicate repeated IP/port/route-domain combinations.
- Preserve all Verdict, Approval Status=PENDING, sheets, stats and evidence. Commands remain NOT RUN, with no device changes.
- Fix per-member Cleanup Readiness evidence source selection and add synthetic tests + bilingual documentation.


## [0.5.1] — 2026-11-20 (development; not published)

- Add offline `analyze --virtual-server NAME` (alias `--vs`) and `--object NAME` (alias `--search`) queries with exact object-name and address-aware IP/port/route-domain matching.
- Add repeatable `analyze --file FILE` for TXT, CSV and XLSX multi-column search; do not confuse it with the existing `--freed-ip-file` decommission evidence option.
- Highlight matching identity/destination cells in **yellow** without filtering existing report sheets or altering `Verdict`, `Approval Status`, simulation or cleanup decisions.
- Add optional **Search Results** worksheet/CSV with exact sheet/row/column, input source and FOUND / NOT FOUND evidence.
- Keep the 13 original worksheets, four v0.5.0 extension sheets and optional FreedIP intact.
- Add bilingual English/Spanish README suitable for PyPI long description, two full usage guides, engineering reference and publishing instructions in both languages, and bilingual CLI `--help`.
- Add English and Spanish metadata classifiers and project links, plus offline synthetic search regression tests.
- No live BIG-IP configuration operations and no PyPI publication.

## [0.5.0] — 2026-11-20 (development; not published)

- Preserve all 13 original workbook sheets, columns and v0.4.0 operational status/LTM matching.
- Add **Reference Map**, **Object Inventory**, **Pool Impact**, **Cleanup Procedure**, plus optional **FreedIP**.
- Cross-reference direct Wide IP and Last Resort relationships independently, accounting for missing and dynamic references.
- Add multi-pool GSLB Virtual Server references, parent/server dependencies, per-object read-only prechecks and postchecks.
- Simulate marked IP removal without changing Verdict or recording approval; every Approval Status starts PENDING.
- Support `analyze --freed-ip-file FILE` with strict TXT/CSV/XLSX multi-column parsing, IP, port and route-domain matching.
- Make every modification/rollback example `NOT RUN`; explicitly mark rollback as **ROLLBACK INCOMPLETE** when exact pre-change tmsh config is unavailable.
- Retain CLI validate, collect, analyze, `--no-stats`, LTM automatic and explicit mapping, `--ltm-coverage-complete` and CSV/Excel output.
- Reuse older RAW DNS snapshots for new graph analysis. No new live configuration endpoints are required.
- Maintain an offline synthetic test suite; never commit production snapshots or secrets.

## [0.4.0] — 2026-11-16

- Capture read-only GSLB operational statistics via `/stats` with explicit collection-health diagnostics.
- Split destination address into IP, port, route domain and service.
- Improve LTM correlation by IP/port/route-domain and retain virtual-server name mismatch evidence.
- Distinguish `UNKNOWN` from `NOT OBSERVED` and preserve LTM health and connection counters.


## [0.3.0] — 2026-11-12

- Analyze exactly one BIG-IP DNS at a time; DNS peer and Sync Group audits are out of scope.
- Add repeated `--ltm-raw-dir DIR`, recursively discovering any number of original F5Audit LTM RAW snapshots.
- Display `LTM Location`, evidence, scanned count and sources in member/virtual/server reports, without assuming an HA topology.
- Require explicit `--ltm-coverage-complete` before promoting an absence across auto-discovered inventories to a cleanup candidate.
- Preserve `--ltm-raw GSLB_SERVER=DIR` for explicit and evidence-rich comparisons.
- Add `NOT RUN:` text references for Delete and Rollback on in-use and noncandidate GSLB Pools, Pool Members, Virtual Servers, and Servers. No actions run.
- Keep Cleanup Candidates restricted to eligible, reviewed candidates; add `LTM Inventories` worksheet (13 sheets).
- Deduplicate repeated LTM host snapshots by most recent collection; reject corrupt/partial evidence for removal decisions.
- Validate with automated unit/integration tests using 1 and 10 simulated LTM snapshots.


## [0.2.0] — 2026-11-11

- Add Verdict / Notes / Delete / Rollback to GSLB inventories, and a dedicated Cleanup Candidates sheet (12 total).
- Compare GSLB Members and Virtual Servers against one or more **explicitly mapped** original F5Audit LTM raw snapshots (`--ltm-raw GSLB_SERVER=PATH`).
- Identify absent LTM Virtual Servers only when destination/name are absent in a complete LTM inventory and DNS/LTM collection timestamps are close (48h default).
- Classify unreferenced GSLB Pools as ORPHAN only when all static/dynamic relationship checks are complete.
- Suggest tmsh member removal/re-add and GSLB Virtual Server removal/re-add; guard application-owned objects and discovery-managed Virtual Servers. Pool rollback requires prior full config backup.
- Preserve strictly read-only collection and offline analysis: commands are never executed.
- Include fictional DNS + LTM snapshots for end-to-end cleanup demonstration and 32 automated tests.

## [0.1.2] — 2026-11-11

- Shorten automatic snapshot folder timestamps to `YYYYMMDD_HHMM` (minutes instead of seconds).
- Keep full device hostname, preserve custom `-o` behavior and the copy-paste `analyze` command.
- Avoid overwriting two snapshots started within the same minute by adding `_02`, `_03`, etc.
- Update README, `--help` and regression tests.

## [0.1.1] — 2026-11-11

- Optional `-o/--save-raw` for `collect`; automatic timestamped folder in current directory.
- Discover device hostname with a GET request to `/mgmt/tm/sys/global-settings` and safely fall back to the `-ho` input if unavailable.
- Avoid collisions and never silently overwrite previous snapshots.
- Always display the next `f5auditdns analyze --from-raw ... -o DNS_Audit.xlsx` command after saving the snapshot.
- Add IPv4 and management-FQDN examples with `--insecure` to top-level and subcommand help, plus README.
- Add offline regression tests for new CLI behavior.

## [0.1.0] — 2026-11-11

Initial separate F5AuditDNS prototype based on the philosophy (not the full LTM logic) of F5Audit 0.7.0.

- Read-only iControl REST connection and token authentication (original F5Audit MIT client adapted).
- `validate`, `collect`, `analyze` commands.
- GSLB object collection: Wide IPs, Pools, Pool Members, Servers, Data Centers, GSLB Virtual Servers.
- Support A, AAAA, CNAME, MX, NAPTR, SRV record types.
- Optional inventory of GTM monitors, listeners, iRules, topology, regions, prober pools.
- Offline JSON snapshots with collection identifiers and completeness tracking.
- Conservative correlation and manual review; no delete scripts.
- Excel report with 11 sheets and CSV exports.
- Simulated dataset and tests.

**Validation status:** local tests and simulated reports only. Not tested against live TMOS.

## 0.6.0 — TMSH-backed rollback and controlled cleanup procedures

- Add `backup-tmsh` read-only SSH capture using trusted OpenSSH host keys. Original configurations are confidential and stay local; BIG-IP is not modified.
- Add `analyze --tmsh-backup-dir` to enrich every original audit sheet with captured object definitions, SHA256 source evidence, and `NOT RUN` rollback references for GSLB Wide IPs, pools, members, GSLB Servers, virtual servers and Data Centers.
- Missing, ambiguous, sensitive or unavailable definitions stay `ROLLBACK INCOMPLETE`/manual review. Captured `tmsh list` blocks are **never** claimed as already tested restoration commands.
- Add `--approval-file` and `--procedure-txt` to export a **non-executable** TXT procedure for selected pools and members: ticket, prechecks, dependencies, proposed change, postchecks, rollback and restore verification.
- Block proposed pool deletion when any members remain unapproved or a Wide IP/Last Resort/dynamic dependency is present. Approval alone never bypasses safety gates.
- Preserve existing `collect`, `analyze`, `diagram`, all worksheets, FreedIP and LTM evidence. No production data in tests or examples.

- Added IP-based `--ip-file`, editable `--candidates-txt` PENDING approval manifest and `--compact-procedure` grouped cleanup plans (50 IPs / 15 members scenario). No IP-derived authorization, safe pool-empty simulation, rollback-aware phase ordering.
