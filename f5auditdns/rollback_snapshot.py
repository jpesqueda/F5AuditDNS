"""Fill the audit workbook's rollback columns from the REST snapshot.

v0.6.0 left every rollback cell as ``ROLLBACK INCOMPLETE``. When no saved TMSH
backup is supplied (``--tmsh-backup-dir``), this overlay writes ready-to-review
commands rebuilt from the snapshot:

* Wide IP  -> ``tmsh create gtm wideip ... pools add { ... } rules { ... }``
* Pool     -> ``tmsh create gtm pool ...`` + one ``members add`` per member
* Member   -> ``tmsh modify gtm pool ... members add { member { member-order N } }``
* GSLB VS  -> ``tmsh modify gtm server ... virtual-servers add { vs { destination ip:port } }``

Each command keeps the same ``NOT RUN:`` prefix as the row's delete command, and
the ``Rollback Status`` column says where it came from. The exact copy remains
the pre-change backup (MOP step 1).
"""
from __future__ import annotations

from .decom import cmd_add_member, cmd_create_wideip, cmd_restore_pool
from .model import GslbModel

STATUS = "REBUILT FROM REST SNAPSHOT - COMPARE WITH PRE-CHANGE BACKUP"


def _prefix_like(delete_cell: object) -> str:
    """Reuse the delete column's prefix ('NOT RUN: ', ' ' or '')."""
    first = str(delete_cell or "").splitlines()[0] if delete_cell else ""
    pos = first.find("tmsh ")
    return first[:pos] if pos > 0 and first[:pos].strip() in ("", "NOT RUN:") else ""


def _render(lines: list[str], prefix: str) -> str:
    return "\n".join(prefix + line for line in lines)


def _incomplete(row: dict, col: str) -> bool:
    status = str(row.get("Rollback Status", ""))
    return not row.get(col) or "INCOMPLETE" in status or "INCOMPLETE" in str(row.get(col))


def enrich_rollback_from_snapshot(audit, model: GslbModel) -> int:
    """Fill rollback cells that are still incomplete. Returns rows updated."""
    updated = 0
    pool_cmds: dict[tuple[str, str], list[str]] = {
        p.key: cmd_restore_pool(p) for p in model.pools.values()}
    member_cmd = {(m.rr, m.pool, m.name): cmd_add_member(m) for m in model.members()}

    for row in audit.wideips:
        w = model.wideips.get((str(row.get("Type", "")).lower(), row.get("Wide IP")))
        if w and _incomplete(row, "Recreate wide ip (Rollback)"):
            text = _render([cmd_create_wideip(w)], _prefix_like(row.get("Delete wide ip")))
            row["Recreate wide ip (Rollback)"] = row["Rollback"] = text
            row["Rollback Status"] = STATUS
            updated += 1

    pool_text: dict[tuple[str, str], str] = {}
    for row in audit.pools:
        key = (str(row.get("Type", "")).lower(), row.get("Pool"))
        if key in pool_cmds and _incomplete(row, "Recreate pool (Rollback)"):
            text = _render(pool_cmds[key], _prefix_like(row.get("Delete pool")))
            row["Recreate pool (Rollback)"] = row["Rollback"] = text
            row["Rollback Status"] = STATUS
            updated += 1
        pool_text[key] = row.get("Recreate pool (Rollback)", "")

    for row in audit.members:
        key = (str(row.get("Type", "")).lower(), row.get("Pool"), row.get("Member"))
        if key in member_cmd and _incomplete(row, "Recreate pool member (Rollback)"):
            prefix = _prefix_like(row.get("Delete pool member"))
            row["Recreate pool member (Rollback)"] = row["Rollback"] = _render([member_cmd[key]], prefix)
            if key[:2] in pool_cmds:
                row["Recreate pool (Rollback)"] = _render(pool_cmds[key[:2]], _prefix_like(row.get("Delete pool")))
            row["Rollback Status"] = STATUS
            updated += 1

    for row in audit.chains:
        key = (str(row.get("Type", "")).lower(), row.get("Pool"), row.get("Member"))
        if key in member_cmd and _incomplete(row, "Recreate pool member (Rollback)"):
            row["Recreate pool member (Rollback)"] = _render(
                [member_cmd[key]], _prefix_like(row.get("Delete pool member")))
            if key[:2] in pool_cmds:
                row["Recreate pool (Rollback)"] = _render(pool_cmds[key[:2]], _prefix_like(row.get("Delete pool")))
            row["Rollback"] = row["Recreate pool member (Rollback)"]
            updated += 1

    for row in audit.pool_impact:
        key = (str(row.get("Type", "")).lower(), row.get("GSLB Pool"))
        if key in pool_cmds and _incomplete(row, "Recreate pool (Rollback)"):
            row["Recreate pool (Rollback)"] = _render(pool_cmds[key], _prefix_like(row.get("Delete pool")))
            row["Rollback Status"] = STATUS
            updated += 1

    for row in audit.virtuals:
        v = model.virtuals.get((row.get("Server"), row.get("Virtual Server")))
        if v and v.destination and _incomplete(row, "Recreate virtual server (Rollback)"):
            cmd = (f"tmsh modify gtm server {v.server} virtual-servers add "
                   f"{{ {v.name} {{ destination {v.destination} }} }}")
            row["Recreate virtual server (Rollback)"] = row["Rollback"] = _render(
                [cmd], _prefix_like(row.get("Delete virtual server")))
            row["Rollback Status"] = STATUS
            updated += 1
    return updated
