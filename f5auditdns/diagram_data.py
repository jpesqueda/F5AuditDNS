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


def _vs_index(plan: DecomPlan | None) -> dict[tuple[str, str], Any]:
    return {va.key: va for va in plan.virtuals} if plan is not None else {}


def node_info(model: GslbModel, health: dict[str, str], plan: DecomPlan | None = None) -> dict[str, dict[str, Any]]:
    from .diagram_simple import nid
    m_idx, p_idx, w_idx = _plan_index(plan)
    v_idx = _vs_index(plan)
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
                rows.insert(2, ["GSLB virtual server", "removed from the GTM server (MOP step 8.B)"
                                if (m.server, m.virtual) in v_idx else "kept: still used by another pool member"])
            info[mnode] = {"kind": "Pool member", "title": short(m.virtual) or m.name, "rows": rows,
                           "raw": _raw({"member": m.raw, "virtualServer": vs.raw if vs else None})}

    for (srv, vname), v in model.virtuals.items():
        va = v_idx.get((srv, vname))
        rows = [["Type", "GSLB virtual server"], ["Name", vname], ["GTM server", srv],
                ["Destination", v.destination or "-"],
                ["Used by pools", "\n".join(f"{p}" for _, p in va.pools) if va and va.pools else "- (no pool)"]]
        if va:
            rows.insert(0, ["Plan", "REMOVE from GTM server (MOP step 8.B)"])
            rows.insert(1, ["IP source", va.source])
        info[nid("v", srv, vname)] = {"kind": "GSLB virtual server", "title": short(vname), "rows": rows,
                                      "raw": _raw(v.raw)}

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
    v_idx = _vs_index(plan)
    lines = ["=" * 78]
    if g.virtuals:
        lines.append(f"GTM server: {g.virtuals[0].server}   virtual servers not used by any pool")
        for v in g.virtuals:
            va = v_idx.get((v.server, v.name))
            lines.append(f"    [REMOVE] {(va.endpoint if va else v.destination):<22} {v.name}")
        return "\n".join(lines)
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
    removed_vs = list(dict.fromkeys((m.server, m.virtual) for p in g.pools for m in p.members or []
                                    if (m.server, m.virtual) in v_idx))
    if removed_vs:
        lines.append("  GSLB virtual servers removed from their GTM server (step 8.B):")
        lines += [f"    [REMOVE] {v_idx[k].endpoint:<22} {k[0]}  {k[1]}" for k in removed_vs]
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
                                     "wideips": [k[1] for k in unit.wideips], "pools": [k[1] for k in unit.pools],
                                     "virtuals": [f"{k[0]}:{k[1]}" for k in unit.virtuals]})
            for k in unit.wideips:
                unit_of[("w", k)] = i
            for k in unit.pools:
                unit_of[("p", k)] = i
            for k in unit.virtuals:
                unit_of[("v", k)] = i
    from .diagram_simple import _columns
    shown = {node for g in groups for col in _columns(g, model)[0] for node, _, _ in col}
    payload["info"] = {k: v for k, v in node_info(model, health, plan).items() if k in shown}
    for g in groups:
        if g.wideip:
            key, title = ("w", g.wideip.key), g.wideip.path
        elif g.pools:
            key, title = ("p", g.pools[0].key), g.pools[0].path
        else:
            key = ("v", (g.virtuals[0].server, g.virtuals[0].name))
            title = f"{g.virtuals[0].server}: virtual servers without pool"
        payload["groups"].append({"title": title,
                                  "unit": unit_of.get(key), "report": group_report(model, g, health, plan)})
    return payload


def payload_json(payload: dict[str, Any]) -> str:
    """JSON safe to place inside <script type="application/json">."""
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")

