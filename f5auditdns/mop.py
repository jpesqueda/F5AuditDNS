"""MOP_F5DNS.txt: change procedure for an IP-driven BIG-IP DNS decommission.

Section layout follows the team's MOP template (1. Backups ... 10.B Rollback).
Every section is filled with the real objects of the plan. Nothing is executed.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .decom import (DELETE, DETACH, KEEP, REVIEW, DecomPlan, cmd_add_member, cmd_create_pool,
                    cmd_create_wideip, cmd_reattach, cmd_remove_members, cmd_wideip_change, safe_id)
from .model import short

BKP_WIDEIP = "/var/tmp/bkp_wideip.txt"
BKP_POOL = "/var/tmp/bkp_pool.txt"
FENCE = "```"


def _block(lines: list[str]) -> list[str]:
    return [FENCE, *(lines or ["# Not applicable to this change"]), FENCE, ""]


def _grep_any(names: list[str]) -> str:
    return "|".join(dict.fromkeys(names))


def build_mop(plan: DecomPlan) -> str:
    model = plan.model
    cid = safe_id(plan.change_id)
    wip_delete = plan.wideips_with(DELETE)
    wip_detach = plan.wideips_with(DETACH)
    touched_wips = wip_delete + wip_detach
    pool_delete = plan.pools_with(DELETE)
    pools = [pa for pa in plan.pools]                      # every pool that loses members

    out: list[str] = []
    add = out.extend

    # ---------------------------------------------------------------- header
    add([
        "MOP - IP decommission on BIG-IP DNS (GTM)",
        "=" * 60,
        f"Device: {model.host}",
        f"Snapshot: {model.collected_at}",
        f"Change: {plan.change_id or '-'}",
        f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} by F5AuditDNS (offline, nothing was executed)",
        "",
        "Summary",
        f"- IPs in the list: {len(plan.records)}  (found in GTM: {len(plan.records) - len(plan.not_found)})",
        f"- Pool members to remove: {len(plan.members)}",
        f"- Wide IPs to delete completely: {len(wip_delete)}",
        f"- Wide IPs that stay (only a pool is removed): {len(wip_detach)}",
        f"- Pools to delete completely: {len(pool_delete)}",
        f"- Pools that stay (only members are removed): {len(plan.pools_with(KEEP))}",
    ])
    review_p, review_w = plan.pools_with(REVIEW), plan.wideips_with(REVIEW)
    if review_p or review_w:
        add(["", "MANUAL REVIEW (not included in the delete commands):"])
        add([f"- Pool {p.pool.path}: {'; '.join(p.reasons)}" for p in review_p])
        add([f"- Wide IP {w.wideip.path}: {'; '.join(w.reasons)}" for w in review_w])
    if plan.not_found:
        add(["", "IPs not referenced in GTM (no DNS change needed):",
             "  " + ", ".join(r.endpoint for r in plan.not_found)])
    if plan.warnings:
        add(["", "Warnings:"] + [f"- {w}" for w in plan.warnings])
    add(["",
         "Notes",
         "- Run on ONE BIG-IP DNS of the sync group; the other members receive the change by sync.",
         "- Order: Wide IP -> pool from Wide IP -> members -> pool. BIG-IP does not allow deleting a pool",
         "  that is still assigned to a Wide IP.",
         "", "Wide IPs to delete:"]
        + ([f"  {w.wideip.path}" for w in wip_delete] or ["  (none)"])
        + ["Wide IPs that stay (the listed pool is removed):"]
        + ([f"  {w.wideip.path}  <-  remove {', '.join(short(r.path) for r in w.detach)}"
            for w in wip_detach] or ["  (none)"])
        + ["Pools to delete:"] + ([f"  {p.pool.path}" for p in pool_delete] or ["  (none)"])
        + ["Pools that stay (members are removed):"]
        + ([f"  {p.pool.path}  ({len(p.remaining)} left)" for p in plan.pools_with(KEEP)] or ["  (none)"])
        + ["", "", "Procedure"])

    # ---------------------------------------------------------------- 1. backups
    ucs = f"pre_change_{cid}.ucs" if cid else "pre_change.ucs"
    lines = [f"tmsh save sys ucs /var/local/ucs/{ucs}"]
    for n, w in enumerate(touched_wips):
        lines.append(f"tmsh list gtm wideip {w.wideip.rr} {w.wideip.path} {'>' if n == 0 else '>>'} {BKP_WIDEIP}")
    for n, pa in enumerate(pools):
        lines.append(f"tmsh list gtm pool {pa.pool.rr} {pa.pool.path} {'>' if n == 0 else '>>'} {BKP_POOL}")
    add(["1. Backups", ""] + _block(lines))

    # ---------------------------------------------------------------- 2. verify wide ip
    lines = []
    for w in touched_wips:
        lines += [f"tmsh list gtm wideip {w.wideip.rr} {w.wideip.path} all-properties",
                  f"tmsh show gtm wideip {w.wideip.rr} {w.wideip.path} detail"]
    add(["2. Verify Wide IP", ""] + _block(lines))

    # ---------------------------------------------------------------- 3. verify irules
    lines = []
    for w in touched_wips:
        names = [short(r.path) for r in w.detach] + [w.wideip.fqdn]
        lines += [f'tmsh list gtm rule | grep -i -E "{_grep_any(names)}"',
                  f"tmsh list gtm wideip {w.wideip.rr} {w.wideip.path} rules"]
    for pa in pool_delete:
        lines.append(f'tmsh list gtm wideip one-line | grep "{short(pa.pool.path)}"')
    add(["3. Verify iRules", ""] + _block(lines))

    # ---------------------------------------------------------------- 4. delete wide ip
    lines = [c for w in wip_delete for c in cmd_wideip_change(w)]
    add(["4. Delete Wide IP (only if the whole Wide IP is deleted)", ""] + _block(lines))

    # ---------------------------------------------------------------- 5. detach pool
    lines = []
    for w in wip_detach:
        lines += cmd_wideip_change(w)
        lines.append(f"tmsh list gtm wideip {w.wideip.rr} {w.wideip.path} pools")
    add(["5. Remove pool from Wide IP (the Wide IP stays and only one pool is removed)", ""] + _block(lines))

    # ---------------------------------------------------------------- 6. members
    lines = [cmd_remove_members(pa) for pa in pools]
    add(["6. Remove pool members (partial or full)", ""] + _block(lines))

    # ---------------------------------------------------------------- 7. verify pool
    lines = []
    for pa in pools:
        lines += [f"tmsh list gtm pool {pa.pool.rr} {pa.pool.path} all-properties",
                  f"tmsh show gtm pool {pa.pool.rr} {pa.pool.path} detail"]
    add(["7. Verify pool", ""] + _block(lines))

    # ---------------------------------------------------------------- 8. delete pool
    lines = []
    for pa in pool_delete:
        name = short(pa.pool.path)
        lines += [f'tmsh list gtm wideip one-line | grep "{name}"',
                  f'tmsh list gtm rule | grep "{name}"',
                  f"tmsh delete gtm pool {pa.pool.rr} {pa.pool.path}", ""]
    add(["8. Delete Pool (only if fully deleted)", ""] + _block(lines[:-1] if lines else []))

    # ---------------------------------------------------------------- 9. save
    add(["9. Save config", ""] + _block(["tmsh save sys config"]))

    # ---------------------------------------------------------------- 10.A rollback
    add(["10.A Rollback (commands)",
         "The order is the reverse of the deletion: pool -> members -> Wide IP. Values (LB mode, order, etc.)",
         "were taken from the REST snapshot; compare them with the step 1 backup before running them.",
         "Step 1: Create pool", ""])
    add(_block([cmd_create_pool(pa.pool) for pa in pool_delete]))

    add(["Step 2: Add members", ""])
    lines = []
    for pa in pools:
        members = pa.pool.members if pa.action == DELETE else pa.removed
        lines += [cmd_add_member(m) for m in members or []]
        lines += [f"tmsh list gtm pool {pa.pool.rr} {pa.pool.path} members", ""]
    add(_block(lines[:-1] if lines else []))

    add(["Step 3: Create Wide IP / reassign pool", ""])
    lines = ["# Scenario A (the Wide IP was deleted):"]
    lines += [cmd_create_wideip(w.wideip) for w in wip_delete] or ["# (none)"]
    lines += ["", "# Scenario B (the Wide IP still exists, only the pool was removed):"]
    lines += [c for w in wip_detach for c in cmd_reattach(w)] or ["# (none)"]
    lines.append("")
    lines += [f"tmsh list gtm wideip {w.wideip.rr} {w.wideip.path} pools" for w in touched_wips]
    add(_block(lines))

    add(["Step 4: Save and validate", ""])
    lines = ["tmsh save sys config"]
    lines += [f"tmsh show gtm wideip {w.wideip.rr} {w.wideip.path} detail" for w in touched_wips]
    lines += [f"tmsh show gtm pool {pa.pool.rr} {pa.pool.path} detail" for pa in pools]
    add(_block(lines))

    keep_only = [pa.pool.path for pa in plan.pools_with(KEEP)
                 if not any(r.key == pa.pool.key for w in touched_wips for r in w.detach)]
    add(["Scenario C (only members were removed): step 2 and step 4 are enough."
         + (f" Applies to {len(keep_only)} pool(s) that stay." if keep_only else ""), ""])

    # ---------------------------------------------------------------- 10.B merge
    add(["10.B Rollback - If possible (if the backup files exist)", ""])
    lines = []
    if pools:
        lines += [f"tmsh load sys config verify merge file {BKP_POOL}",
                  f"tmsh load sys config merge file {BKP_POOL}"]
    if touched_wips:
        lines += [f"tmsh load sys config verify merge file {BKP_WIDEIP}",
                  f"tmsh load sys config merge file {BKP_WIDEIP}"]
    lines.append("tmsh save sys config")
    add(_block(lines))
    return "\n".join(out).rstrip() + "\n"


def write_mop(plan: DecomPlan, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:  # LF on every OS; Python 3.9 compatible
        handle.write(build_mop(plan))
    return target
