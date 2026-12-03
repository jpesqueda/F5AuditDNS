"""MOP_F5DNS.txt: change procedure for an IP-driven BIG-IP DNS decommission.

Section layout follows the team's MOP template (1. Backups ... 10.B Rollback).
Every section is filled with the real objects of the plan. Nothing is executed.

The MOP is built in two stages so the HTML diagram can rebuild it for a
selection of Wide IPs:

* ``mop_parts(plan)`` -> JSON-friendly lists of lines (one "part" per plan or
  per change unit, see ``decom.change_units``);
* ``render_mop(meta, parts)`` -> the text. ``static/diagram_simple.js`` contains
  a line-by-line port of ``render_mop``; tests compare both.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .decom import (DELETE, DETACH, KEEP, REVIEW, DecomPlan, cmd_add_member, cmd_add_virtual, cmd_create_pool,
                    cmd_create_wideip, cmd_reattach, cmd_remove_members, cmd_remove_virtuals, cmd_wideip_change,
                    safe_id)
from .model import short

BKP_WIDEIP = "/var/tmp/bkp_wideip.txt"
BKP_POOL = "/var/tmp/bkp_pool.txt"
BKP_SERVER = "/var/tmp/bkp_server.txt"
FENCE = "```"


def mop_meta(plan: DecomPlan, generated: str | None = None) -> dict[str, Any]:
    """Header values that do not depend on the selection."""
    return {
        "host": plan.model.host,
        "snapshot": plan.model.collected_at,
        "change": plan.change_id or "-",
        "cid": safe_id(plan.change_id),
        "generated": generated or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "ips_total": len(plan.records),
        "ips_found": len(plan.records) - len(plan.not_found),
        "not_found": [r.endpoint for r in plan.not_found],
        "warnings": list(plan.warnings),
    }


def mop_parts(plan: DecomPlan) -> dict[str, Any]:
    """All MOP lines of a plan, grouped by section."""
    wip_delete = plan.wideips_with(DELETE)
    wip_detach = plan.wideips_with(DETACH)
    touched = wip_delete + wip_detach
    pool_delete = plan.pools_with(DELETE)
    pools = list(plan.pools)
    wref = lambda w: f"{w.wideip.rr} {w.wideip.path}"      # noqa: E731
    pref = lambda p: f"{p.pool.rr} {p.pool.path}"          # noqa: E731

    s3w = []
    for w in touched:
        names = list(dict.fromkeys([short(r.path) for r in w.detach] + [w.wideip.fqdn]))
        s3w += [f'tmsh list gtm rule | grep -i -E "{"|".join(names)}"',
                f"tmsh list gtm wideip {wref(w)} rules"]
    r2 = []
    for pa in pools:
        members = pa.pool.members if pa.action == DELETE else pa.removed
        r2.append([cmd_add_member(m) for m in members or []]
                  + [f"tmsh list gtm pool {pref(pa)} members"])
    by_server: dict[str, list] = {}
    for va in plan.virtuals:
        by_server.setdefault(va.virtual.server, []).append(va)
    s8b = []
    for server, vas in by_server.items():
        chunk = [f"tmsh list gtm server {server} virtual-server-discovery"]
        for va in vas:
            rr = "aaaa" if ":" in va.virtual.ip else "a"
            chunk.append(f'tmsh list gtm pool {rr} one-line | grep "{short(va.virtual.name)}"   # expected: no output')
        chunk += [cmd_remove_virtuals(server, [va.virtual.name for va in vas]),
                  f"tmsh list gtm server {server} virtual-servers"]
        s8b.append(chunk)
    keep_only = [pa for pa in plan.pools_with(KEEP)
                 if not any(r.key == pa.pool.key for w in touched for r in w.detach)]
    return {
        "members": len(plan.members),
        "wip_delete": [w.wideip.path for w in wip_delete],
        "wip_detach": [f"{w.wideip.path}  <-  remove {', '.join(short(r.path) for r in w.detach)}"
                       for w in wip_detach],
        "pool_delete": [p.pool.path for p in pool_delete],
        "pool_keep": [f"{p.pool.path}  ({len(p.remaining)} left)" for p in plan.pools_with(KEEP)],
        "review": [f"Pool {p.pool.path}: {'; '.join(p.reasons)}" for p in plan.pools_with(REVIEW)]
        + [f"Wide IP {w.wideip.path}: {'; '.join(w.reasons)}" for w in plan.wideips_with(REVIEW)],
        "bkp_wip": [f"tmsh list gtm wideip {wref(w)}" for w in touched],
        "bkp_pool": [f"tmsh list gtm pool {pref(p)}" for p in pools],
        "s2": [c for w in touched for c in (f"tmsh list gtm wideip {wref(w)} all-properties",
                                             f"tmsh show gtm wideip {wref(w)} detail")],
        "s3w": s3w,
        "s3p": [f'tmsh list gtm wideip one-line | grep "{short(p.pool.path)}"' for p in pool_delete],
        "s4": [c for w in wip_delete for c in cmd_wideip_change(w)],
        "s5": [c for w in wip_detach for c in cmd_wideip_change(w) + [f"tmsh list gtm wideip {wref(w)} pools"]],
        "s6": [cmd_remove_members(p) for p in pools],
        "s7": [c for p in pools for c in (f"tmsh list gtm pool {pref(p)} all-properties",
                                          f"tmsh show gtm pool {pref(p)} detail")],
        "s8": [[f'tmsh list gtm wideip one-line | grep "{short(p.pool.path)}"',
                f'tmsh list gtm rule | grep "{short(p.pool.path)}"',
                f"tmsh delete gtm pool {pref(p)}"] for p in pool_delete],
        "r1": [cmd_create_pool(p.pool) for p in pool_delete],
        "r2": r2,
        "r3a": [cmd_create_wideip(w.wideip) for w in wip_delete],
        "r3b": [c for w in wip_detach for c in cmd_reattach(w)],
        "r3l": [f"tmsh list gtm wideip {wref(w)} pools" for w in touched],
        "r4w": [f"tmsh show gtm wideip {wref(w)} detail" for w in touched],
        "r4p": [f"tmsh show gtm pool {pref(p)} detail" for p in pools],
        "keep_only": len(keep_only),
        "vs_list": [f"{va.virtual.server}  {va.virtual.name}  ({va.endpoint})"
                    + ("" if va.pools else "  [not used by any pool]") for va in plan.virtuals],
        "vs_count": len(plan.virtuals),
        "empty_srv": list(plan.empty_servers),
        "bkp_srv": [f"tmsh list gtm server {srv}" for srv in by_server],
        "s8b": s8b,
        "r0": [cmd_add_virtual(va.virtual) for va in plan.virtuals],
        "r4s": [f"tmsh list gtm server {srv} virtual-servers" for srv in by_server],
    }


def _merge(parts: list[dict[str, Any]]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for part in parts:
        for key, value in part.items():
            if isinstance(value, list):
                merged.setdefault(key, []).extend(value)
            else:
                merged[key] = merged.get(key, 0) + value
    return merged


def render_mop(meta: dict[str, Any], parts: list[dict[str, Any]], *, selection: str = "") -> str:
    p = _merge(parts)
    get = lambda k: p.get(k, [])     # noqa: E731
    uniq = lambda k: list(dict.fromkeys(get(k)))    # noqa: E731  (servers can appear in several units)
    out: list[str] = []

    def block(lines: list[str]) -> None:
        out.extend([FENCE, *(lines or ["# Not applicable to this change"]), FENCE, ""])

    def chunks(items: list[list[str]]) -> list[str]:
        lines: list[str] = []
        for i, chunk in enumerate(items):
            lines += ([""] if i else []) + chunk
        return lines

    out += ["MOP - IP decommission on BIG-IP DNS (GTM)", "=" * 60,
            f"Device: {meta['host']}", f"Snapshot: {meta['snapshot']}", f"Change: {meta['change']}",
            f"Generated: {meta['generated']} by F5AuditDNS (offline, nothing was executed)"]
    if selection:
        out.append(f"Scope: {selection}")
    out += ["", "Summary",
            f"- IPs in the list: {meta['ips_total']}  (found in GTM: {meta['ips_found']})",
            f"- Pool members to remove: {p.get('members', 0)}",
            f"- Wide IPs to delete completely: {len(get('wip_delete'))}",
            f"- Wide IPs that stay (only a pool is removed): {len(get('wip_detach'))}",
            f"- Pools to delete completely: {len(get('pool_delete'))}",
            f"- Pools that stay (only members are removed): {len(get('pool_keep'))}",
            f"- GSLB virtual servers to remove from GTM servers: {p.get('vs_count', 0)}"]
    if get("review"):
        out += ["", "MANUAL REVIEW (not included in the delete commands):"] + [f"- {r}" for r in get("review")]
    if meta["not_found"]:
        out += ["", "IPs not referenced in GTM (no DNS change needed):", "  " + ", ".join(meta["not_found"])]
    if meta["warnings"]:
        out += ["", "Warnings:"] + [f"- {w}" for w in meta["warnings"]]
    out += ["", "Notes",
            "- Run on ONE BIG-IP DNS of the sync group; the other members receive the change by sync.",
            "- Order: Wide IP -> pool from Wide IP -> members -> pool. BIG-IP does not allow deleting a pool",
            "  that is still assigned to a Wide IP.",
            "", "Wide IPs to delete:"]
    out += [f"  {x}" for x in get("wip_delete")] or ["  (none)"]
    out += ["Wide IPs that stay (the listed pool is removed):"]
    out += [f"  {x}" for x in get("wip_detach")] or ["  (none)"]
    out += ["Pools to delete:"]
    out += [f"  {x}" for x in get("pool_delete")] or ["  (none)"]
    out += ["Pools that stay (members are removed):"]
    out += [f"  {x}" for x in get("pool_keep")] or ["  (none)"]
    out += ["Virtual servers to remove (GTM server, virtual server, destination):"]
    out += [f"  {x}" for x in get("vs_list")] or ["  (none)"]
    if uniq("empty_srv"):
        out += ["GTM servers left without virtual servers (NOT deleted by this MOP; delete them only if the",
                "device itself was retired: tmsh delete gtm server <server>):"]
        out += [f"  {x}" for x in uniq("empty_srv")]
    out += ["", "", "Procedure"]

    ucs = f"pre_change_{meta['cid']}.ucs" if meta["cid"] else "pre_change.ucs"
    lines = [f"tmsh save sys ucs /var/local/ucs/{ucs}"]
    lines += [f"{c} {'>' if i == 0 else '>>'} {BKP_WIDEIP}" for i, c in enumerate(get("bkp_wip"))]
    lines += [f"{c} {'>' if i == 0 else '>>'} {BKP_POOL}" for i, c in enumerate(get("bkp_pool"))]
    lines += [f"{c} {'>' if i == 0 else '>>'} {BKP_SERVER}" for i, c in enumerate(uniq("bkp_srv"))]
    out += ["1. Backups", ""]
    block(lines)
    out += ["2. Verify Wide IP", ""]
    block(get("s2"))
    out += ["3. Verify iRules", ""]
    block(get("s3w") + get("s3p"))
    out += ["4. Delete Wide IP (only if the whole Wide IP is deleted)", ""]
    block(get("s4"))
    out += ["5. Remove pool from Wide IP (the Wide IP stays and only one pool is removed)", ""]
    block(get("s5"))
    out += ["6. Remove pool members (partial or full)", ""]
    block(get("s6"))
    out += ["7. Verify pool", ""]
    block(get("s7"))
    out += ["8. Delete Pool (only if fully deleted)", ""]
    block(chunks(get("s8")))
    out += ["8.B Remove virtual servers from GTM server (after step 6 and 8: no pool member may use them)", ""]
    block(chunks(get("s8b")))
    out += ["9. Save config", ""]
    block(["tmsh save sys config"])

    out += ["10.A Rollback (commands)",
            "The order is the reverse of the deletion: pool -> members -> Wide IP. Values (LB mode, order, etc.)",
            "were taken from the REST snapshot; compare them with the step 1 backup before running them.",
            "Step 0: Re-add virtual servers to GTM server (before the members of step 2)", ""]
    block(get("r0"))
    out += ["Step 1: Create pool", ""]
    block(get("r1"))
    out += ["Step 2: Add members", ""]
    block(chunks(get("r2")))
    out += ["Step 3: Create Wide IP / reassign pool", ""]
    lines = ["# Scenario A (the Wide IP was deleted):"] + (get("r3a") or ["# (none)"])
    lines += ["", "# Scenario B (the Wide IP still exists, only the pool was removed):"] + (get("r3b") or ["# (none)"])
    lines += [""] + get("r3l")
    block(lines)
    out += ["Step 4: Save and validate", ""]
    block(["tmsh save sys config"] + get("r4w") + get("r4p") + uniq("r4s"))
    keep_only = p.get("keep_only", 0)
    out += ["Scenario C (only members were removed): step 2 and step 4 are enough."
            + (f" Applies to {keep_only} pool(s) that stay." if keep_only else ""), ""]

    out += ["10.B Rollback - If possible (if the backup files exist)", ""]
    lines = []
    if get("bkp_srv"):
        lines += [f"tmsh load sys config verify merge file {BKP_SERVER}",
                  f"tmsh load sys config merge file {BKP_SERVER}"]
    if get("bkp_pool"):
        lines += [f"tmsh load sys config verify merge file {BKP_POOL}", f"tmsh load sys config merge file {BKP_POOL}"]
    if get("bkp_wip"):
        lines += [f"tmsh load sys config verify merge file {BKP_WIDEIP}",
                  f"tmsh load sys config merge file {BKP_WIDEIP}"]
    block(lines + ["tmsh save sys config"])
    return "\n".join(out).rstrip() + "\n"


def build_mop(plan: DecomPlan) -> str:
    return render_mop(mop_meta(plan), [mop_parts(plan)])


def write_mop(plan: DecomPlan, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:  # LF on every OS; Python 3.9 compatible
        handle.write(build_mop(plan))
    return target
