"""Data embedded in the simple diagram: object details, per-Wide-IP report text
and, in decommission mode, MOP parts per change unit.

Everything is computed here in Python; ``static/diagram_simple.js`` only shows
it and concatenates the selected pieces, so the browser never invents commands.
"""
from __future__ import annotations

import json
from typing import Any

from .decom import DETACH, DecomPlan, change_units, restrict
from .model import GslbModel, short
from .mop import mop_meta, mop_parts

MAX_RAW = 6000   # characters of REST JSON shown per object


def _fmt(value: Any) -> str:
    if value in (None, "", [], {}):
        return "-"
    if isinstance(value, list):
        return ", ".join(map(str, value))
    return str(value)


def _raw(obj: dict[str, Any] | None) -> str:
    if not obj:
        return ""
    text = json.dumps(obj, indent=2, sort_keys=True, default=str)
    return text if len(text) <= MAX_RAW else text[:MAX_RAW] + "\n…"


def _plan_index(plan: DecomPlan | None):
    if plan is None:
        return {}, {}, {}
    members = {(ma.member.rr, ma.member.pool, ma.member.name): ma for ma in plan.members}
    pools = {pa.pool.key: pa for pa in plan.pools}
    wips = {wa.wideip.key: wa for wa in plan.wideips}
    return members, pools, wips


def node_info(model: GslbModel, health: dict[str, str], plan: DecomPlan | None = None) -> dict[str, dict[str, Any]]:
    from .diagram_simple import nid
    m_idx, p_idx, w_idx = _plan_index(plan)
    users: dict[tuple[str, str], list[str]] = {}
    for wip in model.wideips.values():
        for ref in wip.pools or []:
            users.setdefault(ref.key, []).append(wip.path)
    info: dict[str, dict[str, Any]] = {}

    for w in model.wideips.values():
        node = nid("w", w.rr, w.path)
        rows = [["Type", f"Wide IP {w.rr.upper()}"], ["FQDN", w.fqdn], ["Full path", w.path],
                ["Pool LB mode", _fmt(w.raw.get("poolLbMode"))],
                ["Pools", "\n".join(f"{r.path}  (order {r.order}, ratio {r.ratio}{', last-resort' if r.kind == 'LAST_RESORT' else ''})"
                                    for r in w.pools or []) or "-"],
                ["Rules", _fmt(w.raw.get("rules"))], ["Aliases", _fmt(w.raw.get("aliases"))],
                ["Persistence", _fmt(w.raw.get("persistence"))],
                ["State", "disabled" if w.raw.get("disabled") is True else "enabled"],
                ["Health", health.get(node) or "-"]]
        wa = w_idx.get(w.key)
        if wa:
            rows.insert(0, ["Plan", wa.action + (f" - remove {', '.join(short(r.path) for r in wa.detach)}"
                                                  if wa.action == DETACH else "")])
            if wa.reasons:
                rows.insert(1, ["Reason", "; ".join(wa.reasons)])
        info[node] = {"kind": "Wide IP", "title": w.fqdn, "rows": rows, "raw": _raw(w.raw)}

    for p in model.pools.values():
        node = nid("p", p.rr, p.path)
        raw = p.raw
        rows = [["Type", f"Pool {p.rr.upper()}"], ["Full path", p.path],
                ["LB mode", _fmt(raw.get("loadBalancingMode"))],
                ["Alternate / fallback", f"{_fmt(raw.get('alternateMode'))} / {_fmt(raw.get('fallbackMode'))}"],
                ["Monitor", _fmt(raw.get("monitor"))], ["TTL", _fmt(raw.get("ttl"))],
                ["Members", str(len(p.members or [])) if p.members is not None else "not collected"],
                ["Used by Wide IPs", "\n".join(users.get(p.key, [])) or "- (not referenced)"],
                ["Health", health.get(node) or "-"]]
        pa = p_idx.get(p.key)
        if pa:
            rows.insert(0, ["Plan", f"{pa.action} - members {len(p.members or [])} -> {len(pa.remaining)}"])
            if pa.reasons:
                rows.insert(1, ["Reason", "; ".join(pa.reasons)])
        info[node] = {"kind": "Pool", "title": short(p.path), "rows": rows, "raw": _raw(raw)}

        for m in p.members or []:
            mnode = nid("m", p.rr, p.path, m.name)
            vs = model.virtuals.get((m.server, m.virtual))
            rows = [["Type", "Pool member"], ["Member", m.name], ["Pool", p.path],
                    ["GSLB server", m.server or "-"], ["Virtual server", m.virtual or "-"],
                    ["IP:port", m.endpoint or "- (no resolvable IP)"],
                    ["Order / ratio", f"{m.order} / {m.ratio}"],
                    ["State", "disabled" if m.disabled else "enabled"],
                    ["Health", health.get(mnode) or "-"]]
            ma = m_idx.get((m.rr, m.pool, m.name))
            if ma:
                rows.insert(0, ["Plan", "DELETE"])
                rows.insert(1, ["IP source", ma.source])
            info[mnode] = {"kind": "Pool member", "title": short(m.virtual) or m.name, "rows": rows,
                           "raw": _raw({"member": m.raw, "virtualServer": vs.raw if vs else None})}

    for sid, obj in model.servers.items():
        node = nid("s", sid)
        vss = [v for (srv, _), v in model.virtuals.items() if srv == sid]
        addrs = obj.get("addresses")
        rows = [["Type", "GSLB server"], ["Full path", sid], ["Data center", model.datacenter_of(sid) or "-"],
                ["Product", _fmt(obj.get("product"))],
                ["Addresses", ", ".join(str(a.get("name", a)) if isinstance(a, dict) else str(a) for a in addrs)
                 if isinstance(addrs, list) and addrs else "-"],
                ["Virtual servers", str(len(vss))],
                ["VS discovery", _fmt(obj.get("virtualServerDiscovery"))], ["Health", health.get(node) or "-"]]
        info[node] = {"kind": "GSLB server", "title": short(sid), "rows": rows, "raw": _raw(obj)}
        dc = model.datacenter_of(sid)
        if dc:
            dnode = nid("d", dc)
            servers = sorted(s for s in model.servers if model.datacenter_of(s) == dc)
            info[dnode] = {"kind": "Data center", "title": short(dc),
                           "rows": [["Type", "Data center"], ["Full path", dc],
                                    ["GSLB servers", "\n".join(servers)]], "raw": ""}
    return info


def group_report(model: GslbModel, g, health: dict[str, str], plan: DecomPlan | None) -> str:
    from .diagram_simple import nid
    m_idx, p_idx, w_idx = _plan_index(plan)
    lines = ["=" * 78]
    if g.wideip:
        w = g.wideip
        wa = w_idx.get(w.key)
        act = ""
        if plan is not None:
            act = (wa.action + (f" (remove {', '.join(short(r.path) for r in wa.detach)})" if wa.action == DETACH else "")
                   if wa else "NO CHANGE (only pool members change)")
        lines.append(f"Wide IP: {w.path}  [{w.rr.upper()}]" + (f"   Plan: {act}" if act else ""))
        lines.append(f"  Pool LB mode: {_fmt(w.raw.get('poolLbMode'))} | Rules: {_fmt(w.raw.get('rules'))}"
                     f" | Health: {health.get(nid('w', w.rr, w.path)) or '-'}")
        if wa and wa.reasons:
            lines.append(f"  Reason: {'; '.join(wa.reasons)}")
        orders = {r.key: r for r in w.pools or []}
    else:
        lines.append("Pool without Wide IP")
        orders = {}
    for p in g.pools:
        pa = p_idx.get(p.key)
        ref = orders.get(p.key)
        head = f"  Pool: {p.path}" + (f"  (order {ref.order}{', last-resort' if ref.kind == 'LAST_RESORT' else ''})" if ref else "")
        if plan is not None:
            head += (f"   Plan: {pa.action}  members {len(p.members or [])} -> {len(pa.remaining)}" if pa
                     else "   Plan: NO CHANGE")
        lines.append(head + f" | LB: {_fmt(p.raw.get('loadBalancingMode'))}")
        if pa and pa.reasons:
            lines.append(f"    Reason: {'; '.join(pa.reasons)}")
        for m in p.members or []:
            tag = ""
            if plan is not None:
                tag = "[REMOVE] " if (m.rr, m.pool, m.name) in m_idx else "[ keep ] "
            lines.append(f"    {tag}{m.endpoint or '-':<22} {m.name}   "
                         f"{health.get(nid('m', p.rr, p.path, m.name)) or '-'} / {'disabled' if m.disabled else 'enabled'}")
    return "\n".join(lines)


def diagram_payload(model: GslbModel, groups: list, health: dict[str, str],
                    plan: DecomPlan | None = None) -> dict[str, Any]:
    """JSON blob embedded in the page."""
    payload: dict[str, Any] = {
        "device": model.host, "snapshot": model.collected_at,
        "info": {},
        "groups": [], "units": [], "meta": None,
    }
    unit_of: dict[tuple[str, tuple[str, str]], int] = {}
    if plan is not None:
        payload["meta"] = mop_meta(plan, generated="")
        for i, unit in enumerate(change_units(plan)):
            payload["units"].append({"parts": mop_parts(restrict(plan, [unit])),
                                     "wideips": [k[1] for k in unit.wideips], "pools": [k[1] for k in unit.pools]})
            for k in unit.wideips:
                unit_of[("w", k)] = i
            for k in unit.pools:
                unit_of[("p", k)] = i
    from .diagram_simple import _columns
    shown = {node for g in groups for col in _columns(g, model)[0] for node, _, _ in col}
    payload["info"] = {k: v for k, v in node_info(model, health, plan).items() if k in shown}
    for g in groups:
        key = ("w", g.wideip.key) if g.wideip else ("p", g.pools[0].key)
        payload["groups"].append({"title": g.wideip.path if g.wideip else g.pools[0].path,
                                  "unit": unit_of.get(key), "report": group_report(model, g, health, plan)})
    return payload


def payload_json(payload: dict[str, Any]) -> str:
    """JSON safe to place inside <script type="application/json">."""
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")

