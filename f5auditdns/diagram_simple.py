"""Simple, static GSLB diagram: one block per Wide IP, five fixed columns.

    Wide IP  ->  Pool  ->  Pool member (VS + IP:port)  ->  GSLB Server  ->  Data Center

No physics, no expand/collapse: what you filter is what you see. The same data
can be exported as Mermaid (``flowchart LR``) for Confluence/GitHub/Markdown.
"""
from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .freedip import _parse_token, _values
from .model import GslbModel, Member, Pool, WideIP, short


@dataclass
class Group:
    wideip: WideIP | None
    pools: list[Pool]
    matched: set[str] = field(default_factory=set)   # node ids that matched the filter
    virtuals: list = field(default_factory=list)     # GSLB VSs without pool (decommission view only)
    server: str | None = None                        # GTM server shown alone (finding: no virtual servers)
    finding: str = ""                                # cleanup finding shown in the optional section


# --------------------------------------------------------------------------- filtering

def load_filter_terms(values: Iterable[str] = (), files: Iterable[str] = ()) -> list[str]:
    terms: list[str] = []
    for v in values:
        terms += [t for t in re.split(r"[\s,;]+", str(v)) if t]
    for f in files:
        path = Path(f)
        if not path.is_file():
            raise ValueError(f"Filter file not found: {path}")
        terms += [str(t).strip() for _, t in _values(path) if str(t).strip()]
    return list(dict.fromkeys(terms))


def _same(term: str, path: str) -> bool:
    t, p = term.casefold(), str(path).casefold()
    return bool(p) and (t == p or t == p.rsplit("/", 1)[-1])


def nid(kind: str, *parts: str) -> str:
    return kind + "|" + "|".join(parts)


def member_match(term: str, m: Member, model: GslbModel) -> bool:
    ip = _parse_token(term)
    if ip:
        addr, port, rd = ip
        return m.ip == addr and (port is None or m.port == port) and (rd is None or (m.route_domain or 0) == rd)
    return (_same(term, m.name) or _same(term, m.virtual) or _same(term, m.server)
            or _same(term, model.datacenter_of(m.server)))


def build_groups(model: GslbModel, terms: list[str] | None = None) -> list[Group]:
    """Groups for every Wide IP touched by a term (or all Wide IPs if no terms)."""
    groups: list[Group] = []
    used_pools: set[tuple[str, str]] = set()
    for wip in sorted(model.wideips.values(), key=lambda w: (w.path, w.rr)):
        pools = [model.pools[r.key] for r in (wip.pools or []) if r.key in model.pools]
        pools = list({p.key: p for p in pools}.values())
        used_pools.update(p.key for p in pools)
        g = Group(wip, pools)
        if terms:
            for t in terms:
                if _same(t, wip.path):
                    g.matched.add(nid("w", wip.rr, wip.path))
                for p in pools:
                    if _same(t, p.path):
                        g.matched.add(nid("p", p.rr, p.path))
                    for m in p.members or []:
                        if member_match(t, m, model):
                            g.matched.add(nid("m", p.rr, p.path, m.name))
            if not g.matched:
                continue
        groups.append(g)
    # Pools not referenced by any Wide IP are shown only when explicitly matched.
    for key, pool in sorted(model.pools.items()):
        if key in used_pools or not terms:
            continue
        g = Group(None, [pool])
        for t in terms:
            if _same(t, pool.path):
                g.matched.add(nid("p", pool.rr, pool.path))
            for m in pool.members or []:
                if member_match(t, m, model):
                    g.matched.add(nid("m", pool.rr, pool.path, m.name))
        if g.matched:
            groups.append(g)
    return groups


# --------------------------------------------------------------------------- layout

COLS = [("Wide IP", 20, 280), ("Pool", 330, 280), ("Pool member  (IP:port · VS)", 640, 330),
        ("GSLB Server", 1000, 230), ("Data Center", 1260, 160)]
ROW, BOX, GAP_TOP = 34, 26, 8
HEALTH_COLORS = {"AVAILABLE": "#16a34a", "OFFLINE": "#dc2626", "UNAVAILABLE": "#d97706",
                 "DISABLED": "#64748b", "UNKNOWN": "#94a3b8", "NOT OBSERVED": "#94a3b8"}
ACTION_STYLE = {"remove": ("#fee2e2", "#dc2626", "DELETE"), "delete": ("#fee2e2", "#dc2626", "DELETE"),
                "detach": ("#fef3c7", "#b45309", "REMOVE POOL"), "keep": ("#ecfdf5", "#15803d", "KEEP"),
                "review": ("#ffedd5", "#c2410c", "REVIEW")}


def _columns(g: Group, model: GslbModel):
    cols: list[list[tuple[str, str, str]]] = [[], [], [], [], []]   # (id, label, tooltip)
    edges: list[tuple[str, str]] = []
    if g.wideip:
        w = g.wideip
        cols[0].append((nid("w", w.rr, w.path), f"{w.fqdn}  [{w.rr.upper()}]", w.path))
    seen_srv, seen_dc = set(), set()
    for p in g.pools:
        pid = nid("p", p.rr, p.path)
        cols[1].append((pid, short(p.path), p.path))
        if g.wideip:
            edges.append((nid("w", g.wideip.rr, g.wideip.path), pid))
        for m in p.members or []:
            mid = nid("m", p.rr, p.path, m.name)
            name = short(m.virtual) or m.name
            label = f"{m.endpoint} · {name}" if m.endpoint else name
            cols[2].append((mid, label, m.name))
            edges.append((pid, mid))
            if m.server:
                sid = nid("s", m.server)
                if sid not in seen_srv:
                    seen_srv.add(sid)
                    cols[3].append((sid, short(m.server), m.server))
                edges.append((mid, sid))
                dc = model.datacenter_of(m.server)
                if dc:
                    did = nid("d", dc)
                    if did not in seen_dc:
                        seen_dc.add(did)
                        cols[4].append((did, short(dc), dc))
                    if (sid, did) not in edges:
                        edges.append((sid, did))
    if g.server and not g.virtuals:
        sid = nid("s", g.server)
        cols[3].append((sid, short(g.server), g.server))
        dc = model.datacenter_of(g.server)
        if dc:
            cols[4].append((nid("d", dc), short(dc), dc))
            edges.append((sid, nid("d", dc)))
    for v in g.virtuals:
        vid = nid("v", v.server, v.name)
        endpoint = v.ip + (f":{v.port}" if v.port is not None else "")
        cols[2].append((vid, f"{endpoint} · {short(v.name)}" if v.ip else short(v.name), f"{v.server}:{v.name}"))
        sid = nid("s", v.server)
        if sid not in seen_srv:
            seen_srv.add(sid)
            cols[3].append((sid, short(v.server), v.server))
        edges.append((vid, sid))
        dc = model.datacenter_of(v.server)
        if dc:
            did = nid("d", dc)
            if did not in seen_dc:
                seen_dc.add(did)
                cols[4].append((did, short(dc), dc))
            if (sid, did) not in edges:
                edges.append((sid, did))
    return cols, edges


def _svg_group(g: Group, model: GslbModel, health: dict[str, str], actions: dict[str, str]) -> tuple[str, int]:
    cols, edges = _columns(g, model)
    empty_nodes = {nid("p", p.rr, p.path) for p in g.pools if p.members is not None and not p.members}
    rows = max(1, *(len(c) for c in cols))
    height = GAP_TOP + rows * ROW + 8
    pos: dict[str, tuple[float, float, int]] = {}
    parts = []
    for (title, x, w), items in zip(COLS, cols):
        # center short columns vertically in the block
        offset = (rows - len(items)) * ROW / 2
        for i, (node, label, tip) in enumerate(items):
            y = GAP_TOP + offset + i * ROW
            pos[node] = (x, y, w)
    for a, b in edges:
        if a in pos and b in pos:
            x1, y1, w1 = pos[a]
            x2, y2, _ = pos[b]
            sx, sy, ex, ey = x1 + w1, y1 + BOX / 2, x2, y2 + BOX / 2
            mx = (sx + ex) / 2
            cls = "edge cut" if actions.get(b) in ("remove", "delete") or actions.get(a) == "delete" else "edge"
            parts.append(f'<path class="{cls}" d="M{sx},{sy} C{mx},{sy} {mx},{ey} {ex},{ey}"/>')
    for (title, x, w), items in zip(COLS, cols):
        for node, label, tip in items:
            _, y, _ = pos[node]
            fill, stroke, badge = ACTION_STYLE.get(actions.get(node, ""), ("#ffffff", "#cbd5e1", ""))
            if not badge and node in empty_nodes:
                fill, stroke, badge = "#f8fafc", "#94a3b8", "EMPTY"
            matched = node in g.matched and node not in actions
            dot = HEALTH_COLORS.get(health.get(node, ""), "")
            maxchars = int(w / 7) - (len(badge) + 3 if badge else 9)    # room for a live "DELETE" badge
            text = label if len(label) <= maxchars else label[:maxchars - 1] + "…"
            dash = ' stroke-dasharray="4 3"' if actions.get(node) in ("remove", "delete") else ""
            hit = " hit" if matched else ""
            parts.append(
                f'<g class="node{hit}" data-id="{html.escape(node)}"><title>{html.escape(tip)}</title>'
                f'<rect x="{x}" y="{y}" width="{w}" height="{BOX}" rx="5" fill="{fill}" stroke="{stroke}"{dash}/>'
                + (f'<circle cx="{x + 10}" cy="{y + BOX / 2}" r="4" fill="{dot}"/>' if dot else "")
                + f'<text x="{x + (20 if dot else 8)}" y="{y + 17}">{html.escape(text)}</text>'
                + f'<text class="badge" x="{x + w - 6}" y="{y + 17}" fill="{stroke}">{badge}</text>' + "</g>")
    return "".join(parts), height


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>__TITLE__</title><style>
body{font:13px system-ui,Segoe UI,Arial,sans-serif;margin:0;color:#0f172a;background:#f8fafc}
header{position:sticky;top:0;background:#19344d;color:#fff;padding:10px 20px;z-index:2}
header h1{font-size:16px;margin:0 0 6px} header .meta{opacity:.8;font-size:12px}
.bar{display:flex;gap:12px;align-items:center;margin-top:8px;flex-wrap:wrap}
#q{padding:6px 8px;border-radius:5px;border:0;width:340px}
.legend span{display:inline-flex;align-items:center;gap:4px;margin-right:10px;font-size:12px}
.legend i{width:10px;height:10px;border-radius:50%;display:inline-block}
.cols{display:flex;padding:8px 20px 0;font-weight:600;color:#475569;font-size:12px}
.group{background:#fff;margin:10px 20px;border:1px solid #e2e8f0;border-radius:8px}
svg{display:block} .node text{font-size:12px;fill:#0f172a} .badge{font-size:10px!important;font-weight:700;text-anchor:end}
.node.hit rect{stroke:#2563eb;stroke-width:2.5} .gtitle{font-weight:700;font-size:12px;fill:#19344d}
.edge{fill:none;stroke:#94a3b8;stroke-width:1.2} .edge.cut{stroke:#dc2626;stroke-dasharray:4 3}
.hidden{display:none}
.summary{margin:12px 20px 0;display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:10px 12px}
.card b{font-size:22px;display:block} .card.del{border-left:5px solid #dc2626}
.card.mod{border-left:5px solid #d97706} .card.keep{border-left:5px solid #15803d} .card.info{border-left:5px solid #64748b}
.card details{margin-top:4px;font-size:12px;color:#334155} .card summary{cursor:pointer;color:#2563eb}
.card li{word-break:break-all}
.sumwrap>summary{margin:12px 20px 0;cursor:pointer;font-weight:700;color:#19344d;font-size:13px}
.node{cursor:pointer;user-select:none} .node:hover rect{stroke-width:2} .node.active rect{stroke:#7c3aed!important;stroke-width:3}
.ghead{display:flex;gap:10px;align-items:center;padding:6px 12px;border-bottom:1px solid #f1f5f9;font-size:12px}
.ghead label{display:flex;gap:6px;align-items:center;cursor:pointer;color:#19344d}
.ghead .tag{font-size:10px;font-weight:700;padding:1px 6px;border-radius:4px;background:#e2e8f0}
.ghead .tag.delete{background:#fee2e2;color:#b91c1c} .ghead .tag.detach{background:#fef3c7;color:#92400e}
.ghead .tag.members{background:#ecfdf5;color:#166534} .ghead .tag.vs{background:#fee2e2;color:#b91c1c} .ghead .tag.review{background:#ffedd5;color:#9a3412}
.ghead .linked{color:#64748b} .group.picked{outline:2px solid #2563eb}
.ghead .tag.finding{background:#ede9fe;color:#5b21b6} .ghead .tag.live{background:#ede9fe!important;color:#6d28d9!important} .ghead .acts{margin-left:auto;display:flex;gap:6px}
.ghead .acts button{padding:2px 8px;font-size:11px;background:#f1f5f9} .ghead .acts button.on{background:#7c3aed;color:#fff}
.group.finding{border-style:dashed} body:not(.show-findings) .group.finding{display:none}
.node.marked rect{stroke:#7c3aed!important;stroke-width:3;stroke-dasharray:6 3}
button.mark{background:#7c3aed;color:#fff} #btn-marks.has{background:#7c3aed;color:#fff}
#panel .marks li{display:flex;justify-content:space-between;gap:8px;padding:3px 0;border-bottom:1px solid #f1f5f9;word-break:break-all}
#panel .marks a{color:#b91c1c;cursor:pointer;text-decoration:none} #panel .preview{font-size:12px;background:#f8fafc;padding:8px;border-radius:6px}
.findtoggle{display:flex;gap:4px;align-items:center;font-size:12px;cursor:pointer}
button{padding:6px 10px;border-radius:5px;border:0;background:#e2e8f0;color:#0f172a;cursor:pointer;font:inherit}
button.primary{background:#2563eb;color:#fff} button:disabled{opacity:.45;cursor:default}
#selcount{font-size:12px;opacity:.85}
#panel{position:fixed;top:0;right:0;height:100%;width:420px;background:#fff;border-left:1px solid #cbd5e1;
box-shadow:-6px 0 18px rgba(15,23,42,.12);transform:translateX(105%);transition:transform .15s;z-index:5;overflow:auto}
#panel.open{transform:none} #panel .body{padding:14px 16px} #panel .x{position:absolute;right:10px;top:8px}
#panel .kind{font-size:11px;text-transform:uppercase;color:#64748b;letter-spacing:.04em} #panel h2{font-size:16px;margin:2px 0 10px;word-break:break-all}
#panel table{border-collapse:collapse;width:100%;font-size:12px} #panel th{text-align:left;color:#475569;vertical-align:top;padding:4px 8px 4px 0;white-space:nowrap}
#panel td{padding:4px 0;word-break:break-all} #panel tr{border-bottom:1px solid #f1f5f9}
#panel pre{font-size:11px;background:#f8fafc;padding:8px;overflow:auto;max-height:420px} #panel summary{cursor:pointer;color:#2563eb;margin-top:10px}
body.panel-open main{margin-right:430px}
</style></head><body><header><h1>__TITLE__</h1><div class="meta">__META__</div>
<div class="bar"><input id="q" placeholder="Filter by Wide IP, pool, server or IP…" oninput="f()">__SELECT__
<span id="count"></span>
<span id="selcount"></span><button onclick="selectVisible(true)">Select visible</button><button onclick="clearAll()" title="Untick every Wide IP and empty the delete list">Clear all</button>
__FINDTOGGLE__<button id="btn-marks" onclick="showMarks()">Delete list (0)</button>
<button id="btn-mop" class="primary" onclick="exportMop()">Export MOP (.txt)</button><button id="btn-report" class="primary" onclick="exportReport()">Export report (.txt)</button><button id="btn-diagram" class="primary" onclick="exportDiagram()" title="Save a copy of this diagram with only the selected Wide IPs and their marked objects">Export diagram (.html)</button>
<button id="btn-xlsx" class="primary" onclick="exportExcel()" title="Pick the decom workbook (&lt;hostname&gt;_F5auditdns.xlsx) to write a copy with only the selection">Export Excel (.xlsx)</button>
<input type="file" id="xlsx-file" accept=".xlsx" style="display:none">
<div class="legend">
<span><i style="background:#16a34a"></i>Available</span><span><i style="background:#dc2626"></i>Offline</span>
<span><i style="background:#64748b"></i>Disabled</span><span><i style="background:#94a3b8"></i>No data</span>
<span style="color:#93c5fd">▢ matches the filter</span>__LEGEND__</div></div></header><main>__SUMMARY__
<div class="cols">__COLS__</div>__GROUPS__</main>
<aside id="panel"><button class="x" onclick="closePanel()">✕</button><div class="body"></div></aside>
<script type="application/json" id="f5data">__DATA__</script>
<script type="application/json" id="f5plan">__PLAN__</script>
<script>__PLANNER__</script>
<script>__JS__</script>
<script>function f(){var q=document.getElementById('q').value.toLowerCase(),n=0,
a=document.getElementById('a'),av=a?a.value:'';
sf=document.getElementById('showf');document.body.classList.toggle('show-findings',!!(sf&&sf.checked));
document.querySelectorAll('.group').forEach(function(g){var s=(!q||g.dataset.t.indexOf(q)>=0)&&(!av||g.dataset.a==av)
&&(!g.classList.contains('finding')||(sf&&sf.checked));
g.classList.toggle('hidden',!s);if(s)n++});document.getElementById('count').textContent=n+' group(s) shown'}f()</script>
</body></html>"""


SELECT = ('<select id="a" onchange="f()" style="padding:6px;border-radius:5px;border:0">'
          '<option value="">All Wide IPs</option><option value="delete">Wide IP is deleted</option>'
          '<option value="keep">Wide IP stays (a pool may be removed)</option>'
          '<option value="members">Only members are removed</option><option value="review">Review</option>'
          '<option value="vs">Virtual servers without pool</option></select>')


def render_simple_html(model: GslbModel, groups: list[Group], output: str | Path, *,
                       title: str = "F5 DNS - GSLB", health: dict[str, str] | None = None,
                       actions: dict[str, str] | None = None, note: str = "",
                       summary_html: str = "", plan=None, records: list | None = None,
                       change_id: str = "") -> Path:
    """Write the diagram page.

    ``plan`` (the full DecomPlan) colours the boxes and links the Wide IPs that must be
    changed together; ``records`` (the IP list) feeds the in-browser planner, which builds
    the MOP of the selection plus the objects marked for deletion.
    """
    import json
    from importlib import resources
    from .diagram_data import diagram_payload, payload_json, planner_data
    health, actions = health or {}, actions or {}
    payload = diagram_payload(model, groups, health, plan)
    # objects the IP-list plan already deletes: the page does not offer to mark them again
    payload["actions"] = {k: v for k, v in actions.items() if v in ("delete", "remove")}
    tags = {"delete": "DELETE", "detach": "REMOVE POOL", "keep": "KEEP", "members": "MEMBERS ONLY",
            "review": "REVIEW", "vs": "VIRTUAL SERVERS ONLY"}
    blocks = []
    for i, g in enumerate(groups):
        svg, h = _svg_group(g, model, health, actions)
        cols, _ = _columns(g, model)
        search = " ".join(tip for col in cols for _, label, tip in col) + " " + " ".join(
            label for col in cols for _, label, _ in col)
        wact = (actions.get(nid("w", g.wideip.rr, g.wideip.path), "members") if g.wideip
                else "vs" if g.virtuals else "members")
        gtitle = payload["groups"][i]["title"]
        # Wide IPs that also use a pool this group deletes: the MOP removes the pool from them too
        others = []
        if g.wideip and plan is not None:
            for p in g.pools:
                if actions.get(nid("p", p.rr, p.path)) == "delete":
                    others += [w.path for w in model.wideips.values()
                               if w.key != g.wideip.key and any(r.key == p.key for r in w.pools or [])]
            others = list(dict.fromkeys(others))
        # quick "mark for deletion" buttons: [label, [node ids]]
        acts = []
        if g.wideip:
            acts.append(["Delete Wide IP", [nid("w", g.wideip.rr, g.wideip.path)]])
        empty = [nid("p", p.rr, p.path) for p in g.pools if p.members is not None and not p.members]
        if empty:
            acts.append([f"Delete empty pool{'s' if len(empty) > 1 else ''} ({len(empty)})", empty])
        if not g.wideip and g.pools and not empty:
            acts.append(["Delete pool", [nid("p", g.pools[0].rr, g.pools[0].path)]])
        if g.server and not g.virtuals:
            acts.append(["Delete GTM server", [nid("s", g.server)]])
        buttons = "".join(f'<button type="button" class="markbtn" data-marks="{html.escape(json.dumps(ids))}">'
                          f'{html.escape(label)}</button>' for label, ids in acts)
        tag = (f'<span class="tag finding">FINDING: {FINDINGS[g.finding]}</span>' if g.finding
               else f'<span class="tag {wact}">{tags[wact]}</span>' if actions else "")
        head = (f'<div class="ghead"><label><input type="checkbox" class="sel" data-g="{i}"> '
                f'<b>{html.escape(gtitle)}</b></label>{tag}'
                + (f'<span class="linked">shares a deleted pool with {html.escape(", ".join(others[:3]))}'
                   f'{f" and {len(others) - 3} more" if len(others) > 3 else ""} '
                   f'(the MOP also removes the pool from it)</span>' if others else "")
                + (f'<span class="acts">{buttons}</span>' if buttons else "") + "</div>")
        css = "group finding" if g.finding else "group"
        blocks.append(f'<div class="{css}" data-a="{"finding" if g.finding else wact}" '
                      f'data-t="{html.escape(search.lower())}">{head}'
                      f'<svg width="1440" height="{h}" viewBox="0 0 1440 {h}">{svg}</svg></div>')
    findings = sum(1 for g in groups if g.finding)
    toggle = (f'<label class="findtoggle"><input type="checkbox" id="showf" onchange="f()"> '
              f'Cleanup findings ({findings})</label>' if findings else "")
    cols = "".join(f'<div style="position:absolute;left:{x + 20}px">{t}</div>' for t, x, _ in COLS)
    legend = ('<span style="color:#fca5a5">▭ delete</span><span style="color:#fcd34d">▭ remove pool</span>'
              '<span style="color:#86efac">▭ keep</span>' if actions else "")
    legend += '<span style="color:#c4b5fd">▭ marked for deletion</span>'
    shown = sum(1 for g in groups if not g.finding)
    meta = (f"Device: {html.escape(model.host)} · Snapshot: {html.escape(model.collected_at)} · "
            f"{shown} group(s) · Read only" + (f" · {html.escape(note)}" if note else ""))
    page = (PAGE.replace("__TITLE__", html.escape(title)).replace("__META__", meta)
            .replace("__LEGEND__", legend).replace("__SUMMARY__", summary_html)
            .replace("__SELECT__", SELECT if actions else "").replace("__FINDTOGGLE__", toggle)
            .replace("__COLS__", f'<div style="position:relative;height:16px;width:1440px">{cols}</div>')
            .replace("__GROUPS__", "\n".join(blocks) or '<p style="padding:20px">No matches.</p>'))
    static = resources.files("f5auditdns").joinpath("static")
    js = static.joinpath("diagram_simple.js").read_text(encoding="utf-8")
    planner = (static.joinpath("diagram_planner.js").read_text(encoding="utf-8") + "\n"
               + static.joinpath("diagram_xlsx.js").read_text(encoding="utf-8"))
    plan_json = payload_json(planner_data(model, list(records or []), change_id, health=health))
    page = (page.replace("__DATA__", payload_json(payload)).replace("__PLAN__", plan_json)
            .replace("__PLANNER__", planner.replace("</", "<\\/")).replace("__JS__", js.replace("</", "<\\/")))
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(page, encoding="utf-8")
    return target


def render_mermaid(model: GslbModel, groups: list[Group], output: str | Path,
                   actions: dict[str, str] | None = None) -> Path:
    actions = actions or {}
    ids: dict[str, str] = {}

    def ref(node: str) -> str:
        return ids.setdefault(node, f"n{len(ids) + 1}")

    def label(text: str) -> str:
        return '"' + text.replace('"', "'") + '"'

    lines = ["flowchart LR",
             "  classDef del fill:#fee2e2,stroke:#dc2626,stroke-dasharray:4 3",
             "  classDef mod fill:#fef3c7,stroke:#d97706",
             "  classDef hit stroke:#2563eb,stroke-width:3px"]
    for gi, g in enumerate(groups, 1):
        cols, edges = _columns(g, model)
        lines.append(f'  subgraph g{gi}[{label(g.wideip.fqdn if g.wideip else "Pool without Wide IP")}]')
        lines.append("    direction LR")
        for col in cols[:3]:   # Wide IP, pools, members inside the block
            for node, text, _ in col:
                lines.append(f"    {ref(node + '#' + str(gi))}[{label(text)}]")
        lines.append("  end")
        for col in cols[3:]:   # servers and data centers are shared between blocks
            for node, text, _ in col:
                if node not in ids:
                    lines.append(f"  {ref(node)}[({label(text)})]")
        for a, b in edges:
            ka = a if a.startswith(("s|", "d|")) else a + "#" + str(gi)
            kb = b if b.startswith(("s|", "d|")) else b + "#" + str(gi)
            cut = actions.get(b) in ("remove", "delete")
            lines.append(f"  {ref(ka)} {'-.->' if cut else '-->'} {ref(kb)}")
        for col in cols[:3]:
            for node, _, _ in col:
                cls = {"remove": "del", "delete": "del", "detach": "mod"}.get(actions.get(node, ""))
                if cls:
                    lines.append(f"  class {ref(node + '#' + str(gi))} {cls}")
                elif node in g.matched:
                    lines.append(f"  class {ref(node + '#' + str(gi))} hit")
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def health_index(audit) -> dict[str, str]:
    """Map simple-diagram node ids to the analyzer's Health column."""
    out: dict[str, str] = {}
    if audit is None:
        return out
    for r in audit.wideips:
        out[nid("w", r["Type"].lower(), r["Wide IP"])] = r.get("Health", "")
    for r in audit.pools:
        out[nid("p", r["Type"].lower(), r["Pool"])] = r.get("Health", "")
    for r in audit.members:
        out[nid("m", r["Type"].lower(), r["Pool"], r["Member"])] = r.get("Health", "")
    for r in audit.servers:
        out[nid("s", r["Server"])] = r.get("Health", "")
    for r in getattr(audit, "virtuals", []) or []:
        if r.get("Server") and r.get("Virtual Server"):
            out[nid("v", r["Server"], r["Virtual Server"])] = r.get("Health", "")
    return out


def decom_actions(plan) -> dict[str, str]:
    """Node id -> remove/delete/detach/review for the decom impact diagram."""
    from .decom import DELETE, DETACH, REVIEW
    out: dict[str, str] = {}
    for ma in plan.members:
        m = ma.member
        out[nid("m", m.rr, m.pool, m.name)] = "remove"
    for pa in plan.pools:
        out[nid("p", pa.pool.rr, pa.pool.path)] = {DELETE: "delete", REVIEW: "review"}.get(pa.action, "keep")
    for wa in plan.wideips:
        # a Wide IP that keeps its other pools stays: green KEEP (its removed pool is shown in red)
        out[nid("w", wa.wideip.rr, wa.wideip.path)] = {DELETE: "delete", DETACH: "keep",
                                                        REVIEW: "review"}[wa.action]
    for va in plan.virtuals:
        out[nid("v", va.virtual.server, va.virtual.name)] = "remove"
    return out


def decom_summary_html(plan) -> str:
    """Cards on top of the impact diagram: what is deleted, detached or kept."""
    from .decom import DELETE, DETACH, KEEP, REVIEW

    def card(css: str, title: str, items: list[str]) -> str:
        lis = "".join(f"<li>{html.escape(i)}</li>" for i in items[:500])
        more = f"<details><summary>show list</summary><ul>{lis}</ul></details>" if items else ""
        return f'<div class="card {css}"><b>{len(items)}</b>{html.escape(title)}{more}</div>'

    cards = [
        card("del", "Wide IPs to delete", [w.wideip.path for w in plan.wideips_with(DELETE)]),
        card("mod", "Wide IPs that stay (a pool is removed)",
             [f"{w.wideip.path}  ←  {', '.join(short(r.path) for r in w.detach)}" for w in plan.wideips_with(DETACH)]),
        card("del", "Pools to delete", [p.pool.path for p in plan.pools_with(DELETE)]),
        card("keep", "Pools that stay (members are removed)",
             [f"{p.pool.path}  ({len(p.remaining)} left)" for p in plan.pools_with(KEEP)]),
        card("del", "Pool members to remove", [f"{m.member.endpoint}  {m.member.name}" for m in plan.members]),
        card("del", "GSLB virtual servers to remove",
             [f"{va.virtual.server}  {va.virtual.name}  ({va.endpoint})" + ("" if va.pools else "  - no pool")
              for va in plan.virtuals]),
        card("info", "IPs not referenced in GTM", [r.endpoint for r in plan.not_found]),
    ]
    if plan.empty_servers:
        cards.append(card("mod", "GTM servers left without virtual servers (not deleted)", list(plan.empty_servers)))
    review = [f"{p.pool.path}: {'; '.join(p.reasons)}" for p in plan.pools_with(REVIEW)]
    review += [f"{w.wideip.path}: {'; '.join(w.reasons)}" for w in plan.wideips_with(REVIEW)]
    if review:
        cards.append(card("mod", "Manual review", review))
    return ('<details class="sumwrap" open><summary>Summary</summary><div class="summary">'
            + "".join(cards) + "</div></details>")


FINDINGS = {"wip_no_pools": "WIDE IP WITHOUT POOLS", "empty_pool": "EMPTY POOL", "unused_pool": "POOL WITHOUT WIDE IP",
            "empty_server": "GTM SERVER WITHOUT VIRTUAL SERVERS"}


def findings_groups(model: GslbModel, shown: list[Group]) -> list[Group]:
    """Cleanup findings not already drawn, for the optional "cleanup findings" section."""
    wips = {g.wideip.key for g in shown if g.wideip}
    pools = {p.key for g in shown for p in g.pools}
    used = {r.key for w in model.wideips.values() for r in w.pools or []}
    out: list[Group] = []
    for w in sorted(model.wideips.values(), key=lambda w: (w.path, w.rr)):
        if w.key in wips:
            continue
        wpools = [model.pools[r.key] for r in w.pools or [] if r.key in model.pools]
        wpools = list({p.key: p for p in wpools}.values())
        if not w.pools:
            out.append(Group(w, [], finding="wip_no_pools"))
        elif any(p.members is not None and not p.members for p in wpools):
            out.append(Group(w, wpools, finding="empty_pool"))
    for key, pool in sorted(model.pools.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        if key not in used and key not in pools:
            out.append(Group(None, [pool], finding="unused_pool"))
    has_vs = {srv for srv, _ in model.virtuals}
    for srv in sorted(model.servers):
        if srv not in has_vs:
            out.append(Group(None, [], server=srv, finding="empty_server"))
    return out


def decom_groups(model: GslbModel, plan) -> list[Group]:
    """Every Wide IP (or orphan pool) that loses a member, plus one block per GTM server
    for virtual servers that no pool uses."""
    groups = build_groups(model, list(dict.fromkeys(ma.member.name for ma in plan.members)))
    orphans: dict[str, list] = {}
    for va in plan.virtuals:
        if not va.pools:
            orphans.setdefault(va.virtual.server, []).append(va.virtual)
    groups += [Group(None, [], virtuals=vss) for _, vss in sorted(orphans.items())]
    return groups


def write_json(model: GslbModel, groups: list[Group], output: str | Path) -> Path:
    data = []
    for g in groups:
        data.append({"wideIP": g.wideip.path if g.wideip else None,
                     "type": g.wideip.rr if g.wideip else g.pools[0].rr,
                     "pools": [{"pool": p.path, "members": [
                         {"member": m.name, "server": m.server, "virtualServer": m.virtual,
                          "endpoint": m.endpoint, "dataCenter": model.datacenter_of(m.server),
                          "disabled": m.disabled} for m in (p.members or [])]} for p in g.pools],
                     "matched": sorted(g.matched)})
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"schema": "f5auditdns.simple.v1", "device": model.host,
                                  "collectedUTC": model.collected_at, "groups": data},
                                 ensure_ascii=False, indent=2), encoding="utf-8")
    return target
