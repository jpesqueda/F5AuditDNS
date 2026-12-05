"""MOP_F5DNS.txt: change procedure for a BIG-IP DNS decommission.

Layout follows the team's MOP template: 1. Backups ... 12. Save config, then
13.A (rollback commands) and 13.B (merge of the step 1 backups). Every step is
filled with the real objects of the plan. Nothing is executed.

Two stages, so the diagram can rebuild the MOP for any selection:

* ``mop_parts(plan)`` -> JSON-friendly lines/values per section;
* ``render_mop(meta, parts)`` -> the text.

``static/diagram_planner.js`` ports both line by line; tests compare them.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .decom import (DELETE, DETACH, KEEP, REVIEW, DecomPlan, cmd_add_member, cmd_add_virtual, cmd_create_pool,
                    cmd_create_server, cmd_create_wideip, cmd_reattach, cmd_remove_members, cmd_wideip_change,
                    safe_id)
from .model import short

BKP_WIDEIP = "/var/tmp/bkp_wideip.txt"
BKP_POOL = "/var/tmp/bkp_pool.txt"
BKP_SERVER = "/var/tmp/bkp_server.txt"
NA = "# Not applicable to this change"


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
    servers = list(dict.fromkeys([va.virtual.server for va in plan.virtuals] + [sa.server for sa in plan.servers]))
    s3w = []
    for w in touched:
        names = list(dict.fromkeys([short(r.path) for r in w.detach] + [w.wideip.fqdn]))
        s3w += [f'tmsh list gtm rule | grep -i -E "{"|".join(names)}"',
                f"tmsh list gtm wideip {wref(w)} rules"]
    r2 = []
    for pa in pools:
        members = pa.pool.members if pa.action == DELETE else pa.removed
        if members:
            r2.append([cmd_add_member(m) for m in members] + [f"tmsh list gtm pool {pref(pa)} members"])
    keep_only = [pa for pa in plan.pools_with(KEEP)
                 if not any(r.key == pa.pool.key for w in touched for r in w.detach)]
    return {
        "members": len(plan.members),
        "wip_delete": [w.wideip.path for w in wip_delete],
        "wip_detach": [f"{w.wideip.path}  <-  remove {', '.join(short(r.path) for r in w.detach)}"
                       + ("" if w.remaining else "  [no pools left]") for w in wip_detach],
        "pool_delete": [p.pool.path for p in pool_delete],
        "pool_keep": [f"{p.pool.path}  ({len(p.remaining)} left)" for p in plan.pools_with(KEEP)],
        "review": [f"Pool {p.pool.path}: {'; '.join(p.reasons)}" for p in plan.pools_with(REVIEW)]
        + [f"Wide IP {w.wideip.path}: {'; '.join(w.reasons)}" for w in plan.wideips_with(REVIEW)],
        "vs_list": [f"{va.virtual.server}  {va.virtual.name}  ({va.endpoint})"
                    + ("" if va.pools else "  [not used by any pool]") for va in plan.virtuals],
        "srv_delete": [sa.server for sa in plan.servers if sa.action == DELETE],
        "empty_srv": list(plan.empty_servers),
        "bkp_wip": [f"tmsh list gtm wideip {wref(w)}" for w in touched],
        "bkp_pool": [f"tmsh list gtm pool {pref(p)}" for p in pools],
        "bkp_srv": [f"tmsh list gtm server {srv}" for srv in servers],
        "s2": [c for w in touched for c in (f"tmsh list gtm wideip {wref(w)} all-properties",
                                             f"tmsh show gtm wideip {wref(w)} detail")],
        "s3w": s3w,
        "s3p": [f'tmsh list gtm wideip one-line | grep -w "{short(p.pool.path)}"' for p in pool_delete],
        "s4": [c for w in wip_delete for c in cmd_wideip_change(w)],
        "s5": [c for w in wip_detach for c in cmd_wideip_change(w) + [f"tmsh list gtm wideip {wref(w)} pools"]],
        "s6": [cmd_remove_members(p) for p in pools if p.removed],
        "s7": [c for p in pools for c in (f"tmsh list gtm pool {pref(p)} all-properties",
                                          f"tmsh show gtm pool {pref(p)} detail")],
        "s8": [[f'tmsh list gtm wideip one-line | grep -w "{short(p.pool.path)}"',
                f'tmsh list gtm rule | grep -w "{short(p.pool.path)}"'] for p in pool_delete],
        "s9": [f"tmsh delete gtm pool {pref(p)}" for p in pool_delete],
        "vs": [[va.virtual.server, va.virtual.name, "aaaa" if ":" in va.virtual.ip else "a"] for va in plan.virtuals],
        "r0s": [cmd_create_server(sa.server, sa.raw) for sa in plan.servers if sa.action == DELETE],
        "r0": [cmd_add_virtual(va.virtual) for va in plan.virtuals],
        "r1": [cmd_create_pool(p.pool) for p in pool_delete],
        "r2": r2,
        "r3a": [cmd_create_wideip(w.wideip) for w in wip_delete],
        "r3b": [c for w in wip_detach for c in cmd_reattach(w)],
        "r3l": [f"tmsh list gtm wideip {wref(w)} pools" for w in touched],
        "r4w": [f"tmsh show gtm wideip {wref(w)} detail" for w in touched],
        "r4p": [f"tmsh show gtm pool {pref(p)} detail" for p in pools],
        "r4s": [f"tmsh list gtm server {srv} virtual-servers" for srv in servers],
        "keep_only": len(keep_only),
    }


def _by_server(vs: list[list[str]]) -> list[tuple[str, list[list[str]]]]:
    groups: dict[str, list[list[str]]] = {}
    for item in vs:
        groups.setdefault(item[0], []).append(item)
    return list(groups.items())


def render_mop(meta: dict[str, Any], p: dict[str, Any], *, selection: str = "") -> str:
    """The MOP text. Keep static/diagram_planner.js renderMop() in step with this function."""
    get = lambda k: p.get(k) or []     # noqa: E731
    out: list[str] = []

    def section(title: str, lines: list[str], gap: int = 1) -> None:
        out.extend([title, ""] + (lines or [NA]) + [""] * gap)

    def chunks(items: list[list[str]]) -> list[str]:
        lines: list[str] = []
        for i, chunk in enumerate(items):
            lines += ([""] if i else []) + chunk
        return lines

    def listing(title: str, items: list[str]) -> None:
        out.extend([title] + ([f"  {x}" for x in items] or ["  (none)"]) + [""])

    out += ["MOP - IP decommission on BIG-IP DNS (GTM)", "=" * 60,
            f"Device: {meta['host']}", f"Snapshot: {meta['snapshot']}", f"Change: {meta['change']}"]
    if selection:
        out.append(f"Scope: {selection}")
    out += ["", "Summary",
            f"- IPs in the list: {meta['ips_total']}  (found in GTM: {meta['ips_found']})",
            f"- Pool members to remove: {p.get('members', 0)}",
            f"- Wide IPs to delete completely: {len(get('wip_delete'))}",
            f"- Wide IPs that stay (only a pool is removed): {len(get('wip_detach'))}",
            f"- Pools to delete completely: {len(get('pool_delete'))}",
            f"- Pools that stay (only members are removed): {len(get('pool_keep'))}",
            f"- GSLB virtual servers to remove from GTM servers: {len(get('vs'))}"]
    if get("srv_delete"):
        out.append(f"- GTM servers to delete: {len(get('srv_delete'))}")
    if get("review"):
        out += ["", "MANUAL REVIEW (not included in the delete commands):"] + [f"- {r}" for r in get("review")]
    if meta["not_found"]:
        out += ["", "IPs not referenced in GTM (no DNS change needed):", "  " + ", ".join(meta["not_found"])]
    if meta["warnings"]:
        out += ["", "Warnings:"] + [f"- {w}" for w in meta["warnings"]]
    out += ["", "Notes",
            "- Run on ONE BIG-IP DNS of the sync group; the other members receive the change by sync.",
            "- Order: Wide IP -> pool from Wide IP -> members -> pool -> virtual servers. BIG-IP does not allow",
            "  deleting a pool that is still assigned to a Wide IP, nor a virtual server still used by a pool.",
            "", ""]
    listing("Wide IPs to delete:", get("wip_delete"))
    listing("Wide IPs that stay (the listed pool is removed):", get("wip_detach"))
    listing("Pools to delete:", get("pool_delete"))
    listing("Pools that stay (members are removed):", get("pool_keep"))
    listing("Virtual servers to remove (GTM server, virtual server, destination):", get("vs_list"))
    if get("srv_delete"):
        listing("GTM servers to delete (selected; their virtual servers are removed first):", get("srv_delete"))
    if get("empty_srv"):
        listing("GTM servers left without virtual servers (NOT deleted; delete them only if the device itself "
                "was retired):", get("empty_srv"))

    ucs = f"pre_change_{meta['cid']}" if meta["cid"] else "pre_change"
    out += ["Procedure", "1. Backups", "--", f"tmsh save sys ucs /var/local/ucs/{ucs}.ucs"]
    for items, target in ((get("bkp_wip"), BKP_WIDEIP), (get("bkp_pool"), BKP_POOL), (get("bkp_srv"), BKP_SERVER)):
        if items:
            out.append("--")
            out += [f"{c} {'>' if i == 0 else '>>'} {target}" for i, c in enumerate(items)]
    out.append("")
    section("2. Verify Wide IP", get("s2"))
    section("3. Verify iRules", get("s3w") + get("s3p"))
    section("4. Delete Wide IP (only if the whole Wide IP is deleted)", get("s4"))
    section("5. Remove pool from Wide IP (the Wide IP stays and only one pool is removed)", get("s5"))
    section("6. Remove pool members (partial or full)", get("s6"))
    section("7. Verify pool", get("s7"), gap=2)
    section("8. Verify pool references", chunks(get("s8")), gap=2)
    section("9. Remove pool", get("s9"), gap=2)
    vs_groups = _by_server(get("vs"))
    s10 = [[f"tmsh list gtm server {srv} virtual-server-discovery"]
           + [f'tmsh list gtm pool {rr} one-line | grep -w "{short(name)}"   # expected: no output'
              for _, name, rr in items] for srv, items in vs_groups]
    section("10. Verify virtual servers references", chunks(s10), gap=2)
    s11 = [f"tmsh modify gtm server {srv} virtual-servers delete {{ {' '.join(name for _, name, _ in items)} }}"
           for srv, items in vs_groups]
    for srv in get("srv_delete"):
        s11 += [f"tmsh list gtm server {srv} virtual-servers   # expected: no virtual servers",
                f"tmsh delete gtm server {srv}"]
    section("11. Remove virtual servers from GTM server (after steps 6 and 9: no pool member may use them)",
            s11, gap=2)
    section("12. Save config", ["tmsh save sys config"])

    out += ["=" * 61, "13.A Rollback (commands)",
            "The order is the reverse of the deletion: virtual servers -> pool -> members -> Wide IP. Values",
            "(LB mode, order, etc.) were taken from the REST snapshot; compare them with the step 1 backup first.",
            "Step 0: Re-create GTM servers and re-add virtual servers (before the members of step 2)", "", ""]
    out += (get("r0s") + get("r0")) or [NA]
    out += ["", ""]
    section("Step 1: Create pool", get("r1"), gap=2)
    section("Step 2: Add members", chunks(get("r2")), gap=2)
    lines = ["# Scenario A (the Wide IP was deleted):"] + (get("r3a") or ["# (none)"])
    lines += ["", "# Scenario B (the Wide IP still exists, only the pool was removed):"] + (get("r3b") or ["# (none)"])
    lines += [""] + get("r3l")
    section("Step 3: Create Wide IP / reassign pool", lines, gap=2)
    section("Step 4: Save and validate", ["tmsh save sys config"] + get("r4w") + get("r4p") + get("r4s"), gap=2)
    keep_only = p.get("keep_only", 0)
    out += ["Scenario C (only members were removed): step 2 and step 4 are enough."
            + (f" Applies to {keep_only} pool(s) that stay." if keep_only else ""), ""]
    lines = []
    for items, target in ((get("bkp_srv"), BKP_SERVER), (get("bkp_pool"), BKP_POOL), (get("bkp_wip"), BKP_WIDEIP)):
        if items:
            lines += [f"tmsh load sys config verify merge file {target}", f"tmsh load sys config merge file {target}"]
    section("13.B Rollback - If possible (if the backup files exist)", lines + ["tmsh save sys config"])
    return "\n".join(out).rstrip() + "\n"


def build_mop(plan: DecomPlan) -> str:
    return render_mop(mop_meta(plan), mop_parts(plan))


def write_mop(plan: DecomPlan, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:  # LF on every OS; Python 3.9 compatible
        handle.write(build_mop(plan))
    return target
