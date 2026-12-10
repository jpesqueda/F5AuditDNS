"""v0.7.0: IP-driven DNS decommission plan and simple filtered diagram."""
from __future__ import annotations

from openpyxl import load_workbook

from f5auditdns.cli import main
from f5auditdns.collector import Snapshot
from f5auditdns.decom import DELETE, DETACH, KEEP, REVIEW, build_plan
from f5auditdns.mop import build_mop
from f5auditdns.diagram_simple import build_groups, render_mermaid
from f5auditdns.freedip import FreedIPRecord
from f5auditdns.model import build_model

DEAD = "198.51.100.10"      # retired on LTM
DEAD2 = "198.51.100.20"     # retired on LTM
LIVE = "198.51.100.99"


def snapshot(rules=None, topology=None, apps=None) -> Snapshot:
    """Two servers; wide IPs covering keep / delete / detach / last-resort cases."""
    snap = Snapshot({"tool": "f5auditdns", "collection_id": "t", "host": "dns-test",
                     "collected_at": "2026-12-01T00:00:00+00:00", "scope": "all"})
    d = snap.datasets
    d["gtm_datacenter"] = [{"fullPath": "/Common/DC1"}]
    d["gtm_server"] = [{"fullPath": "/Common/LTM1", "datacenter": "/Common/DC1"},
                       {"fullPath": "/Common/LTM2", "datacenter": "/Common/DC1",
                        "virtualServerDiscovery": "enabled-no-delete"}]
    d["server_virtuals::/Common/LTM1"] = [
        {"name": "vs_dead", "fullPath": "/Common/vs_dead", "destination": f"{DEAD}:443"},
        {"name": "vs_dead80", "fullPath": "/Common/vs_dead80", "destination": f"{DEAD}:80"},
        {"name": "vs_live", "fullPath": "/Common/vs_live", "destination": f"{LIVE}:443"}]
    d["server_virtuals::/Common/LTM2"] = [
        {"name": "vs_dead2", "fullPath": "/App/vs_dead2", "destination": f"{DEAD2}:443"},
        {"name": "vs_orphan", "fullPath": "/Common/vs_orphan", "destination": f"{DEAD2}:8443"}]
    pools = {
        "/Common/p_mixed": [("/Common/LTM1:/Common/vs_dead", 0), ("/Common/LTM1:/Common/vs_live", 1)],
        "/Common/p_dead": [("/Common/LTM1:/Common/vs_dead", 0), ("/Common/LTM2:/App/vs_dead2", 1)],
        "/Common/p_dead80": [("/Common/LTM1:/Common/vs_dead80", 0)],
        "/Common/p_live": [("/Common/LTM1:/Common/vs_live", 0)],
        "/Common/p_lr": [("/Common/LTM2:/App/vs_dead2", 0)],
    }
    d["gtm_pool_a"] = [{"fullPath": p, "loadBalancingMode": "round-robin", "ttl": 30,
                        "monitor": "/Common/gateway_icmp"} for p in pools]
    for p, members in pools.items():
        d[f"pool_members::a::{p}"] = [{"name": n, "memberOrder": o, "ratio": 1, "enabled": True}
                                      for n, o in members]
    wideips = {
        "/Common/keep.example.com": (["p_mixed"], None),            # pool keeps a member
        "/Common/gone.example.com": (["p_dead", "p_dead80"], None),  # every pool empties -> delete
        "/Common/half.example.com": (["p_live", "p_dead"], None),    # detach p_dead
        "/Common/lr.example.com": (["p_live"], "/Common/p_lr"),      # last-resort empties -> detach LR
    }
    d["gtm_wideip_a"] = []
    for w, (wp, lr) in wideips.items():
        obj = {"fullPath": w, "poolLbMode": "round-robin", "rules": ["/Common/acl"]}
        if lr:
            obj["lastResortPool"] = f"a {lr}"
        d["gtm_wideip_a"].append(obj)
        d[f"wideip_pools::a::{w}"] = [{"name": n, "partition": "Common", "order": i, "ratio": 1}
                                      for i, n in enumerate(wp)]
    for rr in ("aaaa", "cname", "mx", "naptr", "srv"):
        d[f"gtm_pool_{rr}"] = []
        d[f"gtm_wideip_{rr}"] = []
    d["gtm_rule"] = rules or []
    d["gtm_topology"] = topology or []
    d["gtm_distributed_app"] = apps or []
    d["gtm_listener"] = [{"fullPath": "/Common/l1", "address": "192.0.2.53"}]
    snap.meta["endpoint_results"] = {k: "OK" for k in d}
    return snap


def plan_for(*ips, **kw):
    snap = snapshot(**{k: kw.pop(k) for k in ("rules", "topology", "apps") if k in kw})
    records = [FreedIPRecord(*ip, "test") if isinstance(ip, tuple) else FreedIPRecord(ip, None, None, "test")
               for ip in ips]
    return build_plan(build_model(snap), records, change_id="CHG1", **kw)


def by_pool(plan):
    return {pa.pool.path: pa for pa in plan.pools}


def by_wideip(plan):
    return {wa.wideip.path: wa for wa in plan.wideips}


def test_members_pools_and_wideips_follow_the_rules():
    plan = plan_for(DEAD, DEAD2)
    pools, wips = by_pool(plan), by_wideip(plan)
    assert len(plan.members) == 5
    assert pools["/Common/p_mixed"].action == KEEP
    assert [m.name for m in pools["/Common/p_mixed"].remaining] == ["/Common/LTM1:/Common/vs_live"]
    assert pools["/Common/p_dead"].action == DELETE
    assert pools["/Common/p_lr"].action == DELETE
    assert "/Common/keep.example.com" not in wips
    assert wips["/Common/gone.example.com"].action == DELETE
    assert wips["/Common/half.example.com"].action == DETACH
    assert [r.path for r in wips["/Common/half.example.com"].remaining] == ["/Common/p_live"]
    assert wips["/Common/lr.example.com"].action == DETACH
    assert [r.kind for r in wips["/Common/lr.example.com"].detach] == ["LAST_RESORT"]


def test_port_specific_entry_only_matches_that_port():
    plan = plan_for((DEAD, 80, None))
    assert [m.member.name for m in plan.members] == ["/Common/LTM1:/Common/vs_dead80"]
    assert by_pool(plan)["/Common/p_dead80"].action == DELETE
    # gone.example.com still has p_dead with members -> only detach
    assert by_wideip(plan)["/Common/gone.example.com"].action == DETACH


def test_unknown_ip_is_reported_not_found():
    plan = plan_for(DEAD, "203.0.113.7")
    assert [r.ip for r in plan.not_found] == ["203.0.113.7"]


def test_irule_or_topology_reference_blocks_pool_delete():
    plan = plan_for(DEAD, DEAD2, rules=[{"fullPath": "/Common/sel", "apiAnonymous": "pool p_lr"}],
                    topology=[{"name": "ldns: region /Common/r server: pool /Common/p_dead80"}])
    pools = by_pool(plan)
    assert pools["/Common/p_lr"].action == REVIEW
    assert pools["/Common/p_dead80"].action == REVIEW
    # lr.example.com keeps p_lr attached because the pool is not deleted
    assert "/Common/lr.example.com" not in by_wideip(plan)
    # gone.example.com still references p_dead80 (review) -> only detach p_dead
    assert by_wideip(plan)["/Common/gone.example.com"].action == DETACH


def test_distributed_app_blocks_wideip_and_keeps_its_pools():
    plan = plan_for(DEAD, DEAD2, apps=[{"fullPath": "/Common/app", "wideips": ["/Common/gone.example.com"]}])
    assert by_wideip(plan)["/Common/gone.example.com"].action == REVIEW
    assert by_pool(plan)["/Common/p_dead"].action == REVIEW
    # half.example.com no longer detaches p_dead, because p_dead is kept for review
    assert "/Common/half.example.com" not in by_wideip(plan)


def section(text: str, start: str, end: str) -> str:
    return text[text.index(start):text.index(end)]


def test_mop_follows_template_order_and_objects():
    mop = build_mop(plan_for(DEAD, DEAD2))
    titles = ["1. Backups", "2. Verify Wide IP", "3. Verify iRules", "4. Delete Wide IP", "5. Remove pool from Wide IP",
              "6. Remove pool members", "7. Verify pool", "8. Verify pool references", "9. Remove pool",
              "10. Verify virtual servers references", "11. Remove virtual servers", "12. Save config",
              "13.A Rollback (commands)", "Step 0:", "Step 1: Create pool", "Step 2: Add members",
              "Step 3: Create Wide IP / reassign pool", "Step 4: Save and validate", "Scenario C",
              "13.B Rollback"]
    positions = [mop.index("\n" + t) for t in titles]
    assert positions == sorted(positions)
    s1 = section(mop, "\n1. Backups", "\n2. Verify")
    assert "tmsh save sys ucs /var/local/ucs/pre_change_CHG1.ucs" in s1
    assert "tmsh list gtm wideip a /Common/gone.example.com > /var/tmp/bkp_wideip.txt" in s1
    assert "tmsh list gtm wideip a /Common/half.example.com >> /var/tmp/bkp_wideip.txt" in s1
    assert "tmsh list gtm pool a /Common/p_dead > /var/tmp/bkp_pool.txt" in s1
    assert "keep.example.com" not in section(mop, "\n2. Verify", "\n6. Remove")
    s3 = section(mop, "\n3. Verify iRules", "\n4. Delete")
    assert 'tmsh list gtm rule | grep -i -E "p_dead|p_dead80|gone.example.com"' in s3
    assert 'tmsh list gtm wideip one-line | grep -w "p_lr"' in s3
    s4 = section(mop, "\n4. Delete", "\n5. Remove")
    assert s4.count("tmsh delete gtm wideip") == 1 and "gone.example.com" in s4
    s5 = section(mop, "\n5. Remove", "\n6. Remove")
    assert "tmsh modify gtm wideip a /Common/half.example.com pools delete { /Common/p_dead }" in s5
    assert "tmsh modify gtm wideip a /Common/lr.example.com last-resort-pool none" in s5
    s6 = section(mop, "\n6. Remove", "\n7. Verify")
    assert ("tmsh modify gtm pool a /Common/p_dead members delete { /Common/LTM1:/Common/vs_dead "
            "/Common/LTM2:/App/vs_dead2 }") in s6
    s8 = section(mop, "\n8. Verify pool references", "\n9. Remove pool")
    assert 'tmsh list gtm wideip one-line | grep -w "p_dead"' in s8 and 'tmsh list gtm rule | grep -w "p_dead"' in s8
    s9 = section(mop, "\n9. Remove pool", "\n10. Verify")
    assert "tmsh delete gtm pool a /Common/p_dead\n" in s9 and "p_mixed" not in s9
    assert "```" not in mop and "Generated:" not in mop
    rb = section(mop, "\n13.A", "\n13.B")
    assert ("tmsh create gtm pool a /Common/p_dead load-balancing-mode round-robin "
            "monitor /Common/gateway_icmp ttl 30") in rb
    assert ("tmsh modify gtm pool a /Common/p_dead members add "
            "{ /Common/LTM2:/App/vs_dead2 { member-order 1 } }") in rb
    # kept pool: only the removed member comes back
    assert "tmsh modify gtm pool a /Common/p_mixed members add { /Common/LTM1:/Common/vs_dead { member-order 0 } }" in rb
    assert "vs_live { member-order" not in rb
    assert ("tmsh create gtm wideip a /Common/gone.example.com pool-lb-mode round-robin pools add "
            "{ /Common/p_dead { order 0 } /Common/p_dead80 { order 1 } } rules { /Common/acl }") in rb
    assert "tmsh modify gtm wideip a /Common/half.example.com pools add { /Common/p_dead { order 1 } }" in rb
    assert "tmsh modify gtm wideip a /Common/lr.example.com last-resort-pool a /Common/p_lr" in rb
    tail = mop[mop.index("\n13.B"):]
    assert tail.index("verify merge file /var/tmp/bkp_pool.txt") < tail.index("merge file /var/tmp/bkp_wideip.txt")
    assert "tmsh save sys config" in tail


def test_decom_cli_writes_excel_mop_and_diagram(tmp_path):
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"# retired\n{DEAD}\n{DEAD2}\n203.0.113.7\n", encoding="utf-8")
    out = tmp_path / "out"
    assert main(["decom", "--from-raw", str(raw), "--ips", str(ips), "-o", str(out)]) == 0
    assert sorted(x.name for x in out.iterdir()) == [
        "MOP_F5DNS.txt", "dns-test_F5DNS_diagram.html", "dns-test_F5auditdns.xlsx"]
    wb = load_workbook(out / "dns-test_F5auditdns.xlsx")
    assert {"Wide IP Findings", "GSLB Pool Findings", "Pool Members", "DNS Chains", "Pool Impact"} <= set(wb.sheetnames)
    ws = wb["Pool Members"]
    header = [c.value for c in ws[1]]
    rows = [dict(zip(header, [c.value for c in r])) for r in ws.iter_rows(min_row=2)]
    ip_col = header.index("Destination IP")
    painted = {r[ip_col].value for r in ws.iter_rows(min_row=2) if r[ip_col].fill.fgColor.rgb.endswith("FFF59D")}
    assert painted == {DEAD, DEAD2}
    dead = next(r for r in rows if r["Pool"] == "/Common/p_mixed" and r["Member"].endswith("vs_dead"))
    assert dead["Recreate pool member (Rollback)"].endswith(
        "tmsh modify gtm pool a /Common/p_mixed members add { /Common/LTM1:/Common/vs_dead { member-order 0 } }")
    assert "INCOMPLETE" not in dead["Rollback Status"]
    wh = [c.value for c in wb["Wide IP Findings"][1]]
    gone = next(dict(zip(wh, [c.value for c in r])) for r in wb["Wide IP Findings"].iter_rows(min_row=2)
                if r[wh.index("Wide IP")].value == "/Common/gone.example.com")
    assert "tmsh create gtm wideip a /Common/gone.example.com" in gone["Recreate wide ip (Rollback)"]
    page = (out / "dns-test_F5DNS_diagram.html").read_text(encoding="utf-8")
    assert "Wide IPs to delete" in page and "REMOVE POOL" in page and ">KEEP<" in page
    assert "203.0.113.7" in page   # listed as "not referenced in GTM"


def test_analyze_ip_file_paints_ips_yellow(tmp_path):
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"{DEAD}\n", encoding="utf-8")
    import os
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        assert main(["analyze", "--from-raw", str(raw), "--ip-file", str(ips)]) == 0
    finally:
        os.chdir(cwd)
    # default folder ANALYZE_YYYY_MM_DD, file <hostname>_F5auditdns.xlsx
    found = list(tmp_path.glob("ANALYZE_*/dns-test_F5auditdns.xlsx"))
    assert len(found) == 1
    wb = load_workbook(found[0])
    assert "Search Results" in wb.sheetnames
    ws = wb["Pool Members"]
    header = [c.value for c in ws[1]]
    col = header.index("Destination IP")
    painted = [r[col].value for r in ws.iter_rows(min_row=2) if r[col].fill.fgColor.rgb.endswith("FFF59D")]
    assert painted and set(painted) == {DEAD}


def test_diagram_filter_by_server_pool_and_ip(tmp_path):
    model = build_model(snapshot())
    assert {g.wideip.fqdn for g in build_groups(model, ["LTM2"])} == {
        "gone.example.com", "half.example.com", "lr.example.com"}
    assert [g.wideip.fqdn for g in build_groups(model, ["p_mixed"])] == ["keep.example.com"]
    assert {g.wideip.fqdn for g in build_groups(model, [f"{DEAD}:80"])} == {"gone.example.com"}
    assert len(build_groups(model)) == 4
    mmd = render_mermaid(model, build_groups(model, ["keep.example.com"]), tmp_path / "x.mmd").read_text(encoding="utf-8")
    assert mmd.startswith("flowchart LR") and "198.51.100.99:443 · vs_live" in mmd


def test_diagram_cli_simple_with_filter_file(tmp_path):
    raw = tmp_path / "raw"
    snapshot().write(raw)
    flt = tmp_path / "filter.txt"
    flt.write_text("half.example.com\n", encoding="utf-8")
    out = tmp_path / "diag"
    assert main(["diagram", "--format", "both", "--from-raw", str(raw), "--filter-file", str(flt), "-o", str(out)]) == 0
    page = (out / "f5_dns_topology.html").read_text(encoding="utf-8")
    assert "<b>/Common/half.example.com</b>" in page and "<b>/Common/keep.example.com</b>" not in page
    assert (out / "f5_dns_topology.mmd").is_file() and (out / "f5_dns_topology.json").is_file()
    assert main(["diagram", "--format", "both", "--from-raw", str(raw), "--style", "explorer", "--filter", "x",
                 "-o", str(tmp_path / "e")]) == 1


def test_diagram_ips_shows_what_gets_deleted(tmp_path):
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"{DEAD}\n", encoding="utf-8")
    out = tmp_path / "impact"
    assert main(["diagram", "--format", "both", "--from-raw", str(raw), "--ips", str(ips), "-o", str(out)]) == 0
    page = (out / "f5_dns_topology.html").read_text(encoding="utf-8")
    assert ">DELETE<" in page and "Pools to delete" in page
    assert "<b>/Common/lr.example.com</b>" not in page    # untouched by 198.51.100.10: no group drawn


# --- v0.7.x diagram selection: change units, browser MOP parity, page payload -------------

def test_change_units_group_wideips_that_share_a_pool_or_virtual_server():
    from f5auditdns.decom import change_units, restrict
    plan = plan_for(DEAD2)
    units = change_units(plan)
    as_sets = [(set(w for _, w in u.wideips), set(p for _, p in u.pools), set(v for _, v in u.virtuals))
               for u in units]
    # vs_dead2 is a member of p_dead and p_lr -> gone, half and lr change together
    assert ({"/Common/gone.example.com", "/Common/half.example.com", "/Common/lr.example.com"},
            {"/Common/p_dead", "/Common/p_lr"}, {"/App/vs_dead2"}) in as_sets
    # a VS that no pool uses is a unit of its own
    assert (set(), set(), {"/Common/vs_orphan"}) in as_sets
    whole = restrict(plan, units)
    assert (len(whole.members), len(whole.pools), len(whole.wideips), len(whole.virtuals)) == (
        len(plan.members), len(plan.pools), len(plan.wideips), len(plan.virtuals))


def test_virtual_servers_removed_only_when_no_pool_uses_them():
    plan = plan_for(DEAD, DEAD2)
    assert sorted(va.key for va in plan.virtuals) == [
        ("/Common/LTM1", "/Common/vs_dead"), ("/Common/LTM1", "/Common/vs_dead80"),
        ("/Common/LTM2", "/App/vs_dead2"), ("/Common/LTM2", "/Common/vs_orphan")]
    orphan = next(va for va in plan.virtuals if va.key[1] == "/Common/vs_orphan")
    assert orphan.pools == [] and orphan.endpoint == f"{DEAD2}:8443"
    assert plan.empty_servers == ["/Common/LTM2"]        # LTM1 keeps vs_live
    assert any("virtual-server-discovery 'enabled-no-delete'" in w for w in plan.warnings)
    # port-specific entry: only the :80 VS goes, the :443 VS is still used by p_mixed... and removed members
    only80 = plan_for((DEAD, 80, None))
    assert [va.key[1] for va in only80.virtuals] == ["/Common/vs_dead80"]


def test_mop_virtual_server_steps_and_rollback():
    mop = build_mop(plan_for(DEAD, DEAD2))
    s10 = section(mop, "\n10. Verify virtual servers references", "\n11. Remove")
    assert s10.count("tmsh list gtm server /Common/LTM2 virtual-server-discovery") == 1   # grouped per server
    assert 'tmsh list gtm pool a one-line | grep -w "vs_orphan"   # expected: no output' in s10
    s11 = section(mop, "\n11. Remove virtual servers", "\n12. Save")
    assert "tmsh modify gtm server /Common/LTM2 virtual-servers delete { /App/vs_dead2 /Common/vs_orphan }" in s11
    assert s11.count("virtual-servers delete") == 2 and "vs_live" not in s11
    assert "tmsh delete gtm server" not in mop          # servers are deleted only when selected
    assert any("check the first command of step 10." in w for w in plan_for(DEAD, DEAD2).warnings)
    assert "tmsh list gtm server /Common/LTM1 > /var/tmp/bkp_server.txt" in mop
    assert "GTM servers left without virtual servers" in mop and "  /Common/LTM2\n" in mop
    rb = section(mop, "\n13.A", "\n13.B")
    assert rb.index("Step 0: Re-create GTM servers") < rb.index("Step 2: Add members")
    assert ("tmsh modify gtm server /Common/LTM2 virtual-servers add "
            f"{{ /Common/vs_orphan {{ destination {DEAD2}:8443 }} }}") in rb
    tail = mop[mop.index("\n13.B"):]
    assert tail.index("bkp_server.txt") < tail.index("bkp_pool.txt") < tail.index("bkp_wideip.txt")


def test_mop_for_one_unit_only_touches_that_unit():
    from f5auditdns.decom import change_units, restrict
    from f5auditdns.mop import mop_meta, mop_parts, render_mop
    plan = plan_for(DEAD2)
    unit = next(u for u in change_units(plan) if u.virtuals == [("/Common/LTM2", "/Common/vs_orphan")])
    mop = render_mop(mop_meta(plan, generated="T"), mop_parts(restrict(plan, [unit])), selection="orphan VS")
    assert "Scope: orphan VS" in mop
    assert "virtual-servers delete { /Common/vs_orphan }" in mop
    assert "vs_dead2" not in mop and "members delete" not in mop
    assert "tmsh delete gtm pool" not in mop and "tmsh delete gtm wideip" not in mop
    assert "GTM servers left without virtual servers" not in mop    # vs_dead2 is not in this selection


def _js_mops(tmp_path, model, records, selections):
    """Run static/diagram_planner.js in Node for each selection (None if node is missing)."""
    import json
    import shutil
    import subprocess
    from pathlib import Path

    from f5auditdns.diagram_data import planner_data
    node = shutil.which("node")
    if not node:
        return None
    js = Path(__file__).resolve().parents[1] / "f5auditdns" / "static" / "diagram_planner.js"

    def ids(kind, keys):
        return [kind + "|" + "|".join(k) for k in sorted(keys)]
    sels = [{"pools": None if s.pools is None else ids("p", [(r, p) for r, p in s.pools]),
             "orphan_servers": None if s.orphan_servers is None else sorted(s.orphan_servers),
             "del_pools": ids("p", s.del_pools), "del_wideips": ids("w", s.del_wideips),
             "del_members": ids("m", s.del_members), "del_virtuals": ids("v", s.del_virtuals),
             "del_servers": sorted(s.del_servers)} for s in selections]
    data = tmp_path / "planner.json"
    data.write_text(json.dumps({"data": planner_data(model, records, "CHG1"), "sels": sels}), encoding="utf-8")
    script = (f"const P = require({json.dumps(str(js))}); const d = require({json.dumps(str(data))});"
              "process.stdout.write(JSON.stringify(d.sels.map(s => P.buildMop(d.data, s, 'G', 'scope'))));")
    out = subprocess.run([node, "-e", script], capture_output=True, text=True, encoding="utf-8", check=True).stdout
    return json.loads(out)


def test_browser_planner_matches_python(tmp_path):
    import pytest

    from f5auditdns.decom import Selection, build_plan, change_units
    from f5auditdns.mop import mop_meta, mop_parts, render_mop
    snap = snapshot(rules=[{"fullPath": "/Common/sel", "apiAnonymous": "pool p_lr"}])
    model = build_model(snap)
    records = [FreedIPRecord(DEAD, None, None, "IP"), FreedIPRecord(DEAD2, None, None, "IP")]
    units = change_units(build_plan(model, records, change_id="CHG1"))
    unit_pools = [set(u.pools) for u in units]
    selections = [
        Selection(),                                                    # whole IP list (CLI view)
        Selection(pools=unit_pools[0], orphan_servers=set()),           # one unit
        Selection(pools=set(), orphan_servers={"/Common/LTM2"}),        # orphan VSs only
        Selection(pools=set(), orphan_servers=set(), del_pools={("a", "/Common/p_live")}),
        Selection(pools=set(), orphan_servers=set(), del_wideips={("a", "/Common/keep.example.com")}),
        Selection(pools=set(), orphan_servers=set(), del_wideips={("a", "/Common/half.example.com")}),
        Selection(pools=set(), orphan_servers=set(), del_members={("a", "/Common/p_live", "/Common/LTM1:/Common/vs_live")}),
        Selection(pools=set(), orphan_servers=set(), del_virtuals={("/Common/LTM1", "/Common/vs_live")}),
        Selection(pools=set(), orphan_servers=set(), del_servers={"/Common/LTM1"}),
        Selection(pools=unit_pools[0], orphan_servers={"/Common/LTM2"}, del_servers={"/Common/LTM2"},
                  del_wideips={("a", "/Common/lr.example.com")}),
    ]
    got = _js_mops(tmp_path, model, records, selections)
    if got is None:
        pytest.skip("node is not installed")
    for i, sel in enumerate(selections):
        plan = build_plan(model, records, change_id="CHG1", selection=sel)
        assert got[i] == render_mop(mop_meta(plan, generated="G"), mop_parts(plan), selection="scope"), f"case {i}"


def test_marked_objects_extend_the_plan():
    from f5auditdns.decom import Selection, build_plan
    from f5auditdns.mop import build_mop
    model = build_model(snapshot())
    none = dict(pools=set(), orphan_servers=set())
    # deleting a Wide IP takes its pools only when no other Wide IP uses them
    plan = build_plan(model, [], selection=Selection(**none, del_wideips={("a", "/Common/half.example.com")}))
    assert {(w.wideip.path, w.action) for w in plan.wideips} == {("/Common/half.example.com", DELETE)}
    assert {p.pool.path: p.action for p in plan.pools} == {}       # p_live and p_dead are used elsewhere
    plan = build_plan(model, [], selection=Selection(**none, del_wideips={("a", "/Common/keep.example.com")}))
    assert {p.pool.path: p.action for p in plan.pools} == {"/Common/p_mixed": DELETE}
    assert [m.source for m in plan.members] == ["pool /Common/p_mixed is deleted"] * 2
    # deleting a GTM server removes its VSs, the members that use them, then the server
    plan = build_plan(model, [], selection=Selection(**none, del_servers={"/Common/LTM2"}))
    assert [s.server for s in plan.servers] == ["/Common/LTM2"]
    assert {va.key[1] for va in plan.virtuals} == {"/App/vs_dead2", "/Common/vs_orphan"}
    mop = build_mop(plan)
    s11 = section(mop, "\n11. Remove virtual servers", "\n12. Save")
    assert s11.index("virtual-servers delete { /App/vs_dead2 /Common/vs_orphan }") < s11.index(
        "tmsh delete gtm server /Common/LTM2")
    rb = section(mop, "\n13.A", "\n13.B")
    assert rb.index("tmsh create gtm server /Common/LTM2") < rb.index("virtual-servers add")
    assert "- GTM servers to delete: 1" in mop
    # an explicitly deleted pool referenced by a topology record goes to manual review
    topo = [{"name": "ldns: region /Common/r1 server: pool /Common/p_live", "order": 1}]
    plan = build_plan(build_model(snapshot(topology=topo)), [],
                      selection=Selection(**none, del_pools={("a", "/Common/p_live")}))
    assert {p.pool.path: p.action for p in plan.pools} == {"/Common/p_live": REVIEW}
    assert plan.members == []


def test_diagram_page_embeds_details_and_exports(tmp_path):
    import json
    import re
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"{DEAD}\n{DEAD2}\n", encoding="utf-8")
    assert main(["diagram", "--format", "both", "--from-raw", str(raw), "--ips", str(ips), "-o", str(tmp_path / "imp")]) == 0
    page = (tmp_path / "imp" / "f5_dns_topology.html").read_text(encoding="utf-8")
    data = json.loads(re.search(r'<script type="application/json" id="f5data">(.*?)</script>', page, re.S).group(1))
    assert 'id="btn-mop"' in page and 'id="btn-report"' in page and 'class="sel"' in page
    member = "m|a|/Common/p_mixed|/Common/LTM1:/Common/vs_dead"
    rows = dict(data["info"][member]["rows"])
    assert rows["Plan"] == "DELETE" and rows["IP:port"] == "198.51.100.10:443"
    titles = [g["title"] for g in data["groups"]]
    gone, half = titles.index("/Common/gone.example.com"), titles.index("/Common/half.example.com")
    assert data["groups"][gone]["unit"] == data["groups"][half]["unit"] is not None
    assert "shares a deleted pool with" in page and "/Common/half.example.com" in page
    assert all("pool_ids" in g for g in data["groups"])
    assert "[REMOVE] 198.51.100.10:443" in data["groups"][gone]["report"]
    assert 'id="f5plan"' in page and "F5Planner" in page and 'id="btn-marks"' in page
    # plain diagram: details, report and MOP of the objects marked for deletion
    assert main(["diagram", "--format", "both", "--from-raw", str(raw), "-o", str(tmp_path / "plain")]) == 0
    plain = (tmp_path / "plain" / "f5_dns_topology.html").read_text(encoding="utf-8")
    assert 'id="btn-mop"' in plain and 'id="btn-report"' in plain and '"info":{' in plain


def test_shipped_decom_demo_runs(tmp_path):
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "examples"
    out = tmp_path / "demo"
    assert main(["decom", "--from-raw", str(root / "raw_decom_simulated"),
                 "--ips", str(root / "retired_ips_SIMULATED.txt"), "-o", str(out)]) == 0
    mop = (out / "MOP_F5DNS.txt").read_text(encoding="utf-8")
    assert "tmsh delete gtm wideip a /Common/legacy.example.com" in mop
    assert "tmsh modify gtm wideip a /Common/portal.example.com last-resort-pool none" in mop
    assert "203.0.113.77" in mop   # listed as not referenced in GTM


def test_diagram_shows_virtual_servers_and_exports_them(tmp_path):
    import json
    import re
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"{DEAD}\n{DEAD2}\n", encoding="utf-8")
    assert main(["diagram", "--format", "both", "--from-raw", str(raw), "--ips", str(ips), "-o", str(tmp_path / "imp")]) == 0
    page = (tmp_path / "imp" / "f5_dns_topology.html").read_text(encoding="utf-8")
    data = json.loads(re.search(r'<script type="application/json" id="f5data">(.*?)</script>', page, re.S).group(1))
    titles = [g["title"] for g in data["groups"]]
    orphan = titles.index("/Common/LTM2: virtual servers without pool")
    unit = data["units"][data["groups"][orphan]["unit"]]
    assert unit["virtuals"] == ["/Common/LTM2:/Common/vs_orphan"] and unit["wideips"] == []
    assert data["groups"][orphan]["kind"] == "v" and data["groups"][orphan]["server"] == "/Common/LTM2"
    vs_rows = dict(data["info"]["v|/Common/LTM2|/Common/vs_orphan"]["rows"])
    assert vs_rows["Plan"].startswith("REMOVE") and vs_rows["Used by pools"] == "- (no pool)"
    member = dict(data["info"]["m|a|/Common/p_mixed|/Common/LTM1:/Common/vs_dead"]["rows"])
    assert member["GSLB virtual server"].startswith("removed")
    gone = data["groups"][titles.index("/Common/gone.example.com")]["report"]
    assert "GSLB virtual servers removed" in gone and "/Common/vs_dead" in gone
    assert "GSLB virtual servers to remove" in page and "GTM servers left without virtual servers" in page


def _node_run(tmp_path, script):
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        return None
    return subprocess.run([node, "-e", script], capture_output=True, text=True, encoding="utf-8", check=True).stdout


def test_browser_report_and_excel_export(tmp_path):
    """Export report (tree format) and Export Excel (rows of the selection, styles kept)."""
    import json
    from pathlib import Path

    import pytest

    from f5auditdns.diagram_data import planner_data
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"{DEAD}\n", encoding="utf-8")
    out = tmp_path / "out"
    assert main(["decom", "-r", str(raw), "-i", str(ips), "-o", str(out)]) == 0
    model = build_model(Snapshot.read(raw))
    data = tmp_path / "planner.json"
    data.write_text(json.dumps(planner_data(model, [FreedIPRecord(DEAD, None, None, "IP")], "CHG1")), encoding="utf-8")
    static = Path(__file__).resolve().parents[1] / "f5auditdns" / "static"
    sel = {"pools": [], "orphan_servers": [], "del_pools": [], "del_wideips": ["w|a|/Common/keep.example.com"],
           "del_members": [], "del_virtuals": [], "del_servers": []}
    script = (f"const fs=require('fs');const P=require({json.dumps(str(static / 'diagram_planner.js'))});"
              f"const X=require({json.dumps(str(static / 'diagram_xlsx.js'))});"
              f"const D=JSON.parse(fs.readFileSync({json.dumps(str(data))}));const sel={json.dumps(sel)};"
              "const pl=P.plan(D,sel);"
              "const rep=P.report(D,pl,{device:'dns-test',selected:0,marks:sel.del_wideips});"
              f"X.filterWorkbook(fs.readFileSync({json.dumps(str(out / 'dns-test_F5auditdns.xlsx'))}),P.excelScope(D,pl),"
              "[['Selection export','test']]).then(async r=>{"
              f"fs.writeFileSync({json.dumps(str(tmp_path / 'sel.xlsx'))},Buffer.from(await r.blob.arrayBuffer()));"
              "process.stdout.write(JSON.stringify({rep:rep,host:r.host,blocked:Object.keys(P.deletedIds(pl))}));});")
    res = _node_run(tmp_path, script)
    if res is None:
        pytest.skip("node is not installed")
    res = json.loads(res)
    rep = res["rep"]
    assert rep.startswith("F5AuditDNS - selection report\nDevice: dns-test\nSelected: 0\n\nSummary\n")
    assert "Wide IPs marked for deletion: 1\n  - /Common/keep.example.com [A]" in rep
    assert "Wide IP: /Common/keep.example.com [A]  Plan: DELETE" in rep
    assert "└── [Order 0] /Common/p_mixed (LB: round-robin | Members: 2) -- Plan: DELETE" in rep
    assert "/Common/LTM1:/Common/vs_live -- 198.51.100.99:443 [" in rep
    assert res["host"] == "dns-test"
    # objects already deleted are reported so the page refuses to mark them again
    assert {"w|a|/Common/keep.example.com", "p|a|/Common/p_mixed"} <= set(res["blocked"])
    wb = load_workbook(tmp_path / "sel.xlsx")
    rows = lambda ws: [dict(zip([c.value for c in ws[1]], [c.value for c in r])) for r in ws.iter_rows(min_row=2)]
    assert [r["Wide IP"] for r in rows(wb["Wide IP Findings"])] == ["/Common/keep.example.com"]
    assert {r["Pool"] for r in rows(wb["Pool Members"])} == {"/Common/p_mixed"}
    ws = wb["Pool Members"]
    col = [c.value for c in ws[1]].index("Destination IP")
    painted = {r[col].value for r in ws.iter_rows(min_row=2) if r[col].fill.fgColor.rgb.endswith("FFF59D")}
    assert painted == {DEAD}                                   # yellow IPs survive the copy
    assert wb["Pool Members"].auto_filter.ref.endswith(str(ws.max_row))
    summary = [r for r in wb["Summary"].iter_rows(values_only=True)]
    assert ("Selection export", "test") in summary
    assert len(rows(wb["Collection Health"])) == len(rows(load_workbook(out / "dns-test_F5auditdns.xlsx")["Collection Health"]))


def test_marks_never_delete_the_parent_on_their_own():
    """A pool or Wide IP left empty by objects marked by hand stays, unless it is marked too."""
    from f5auditdns.decom import Selection, build_plan
    from f5auditdns.mop import build_mop
    model = build_model(snapshot())
    none = dict(pools=set(), orphan_servers=set())
    # pool p_mixed deleted by hand: keep.example.com loses its only pool but stays
    plan = build_plan(model, [], selection=Selection(**none, del_pools={("a", "/Common/p_mixed")}))
    wa = next(w for w in plan.wideips if w.wideip.path == "/Common/keep.example.com")
    assert wa.action == DETACH and wa.remaining == [] and "not selected for deletion" in wa.reasons[0]
    mop = build_mop(plan)
    assert "tmsh delete gtm wideip" not in mop
    assert "/Common/keep.example.com  <-  remove p_mixed  [no pools left]" in mop
    # the only member of p_live removed by hand: the pool stays, empty
    plan = build_plan(model, [], selection=Selection(
        **none, del_members={("a", "/Common/p_live", "/Common/LTM1:/Common/vs_live")}))
    assert [(p.pool.path, p.action, len(p.remaining)) for p in plan.pools] == [("/Common/p_live", KEEP, 0)]
    assert plan.wideips == []
    # marking the Wide IP too deletes it
    plan = build_plan(model, [], selection=Selection(**none, del_pools={("a", "/Common/p_mixed")},
                                                     del_wideips={("a", "/Common/keep.example.com")}))
    assert [(w.wideip.path, w.action) for w in plan.wideips] == [("/Common/keep.example.com", DELETE)]
    # the IP list still deletes what it empties
    assert {w.wideip.path: w.action for w in plan_for(DEAD, DEAD2).wideips}["/Common/gone.example.com"] == DELETE
