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
              "6. Remove pool members", "7. Verify pool", "8. Delete Pool", "9. Save config",
              "10.A Rollback (commands)", "Step 1: Create pool", "Step 2: Add members",
              "Step 3: Create Wide IP / reassign pool", "Step 4: Save and validate", "Scenario C",
              "10.B Rollback"]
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
    assert 'tmsh list gtm wideip one-line | grep "p_lr"' in s3
    s4 = section(mop, "\n4. Delete", "\n5. Remove")
    assert s4.count("tmsh delete gtm wideip") == 1 and "gone.example.com" in s4
    s5 = section(mop, "\n5. Remove", "\n6. Remove")
    assert "tmsh modify gtm wideip a /Common/half.example.com pools delete { /Common/p_dead }" in s5
    assert "tmsh modify gtm wideip a /Common/lr.example.com last-resort-pool none" in s5
    s6 = section(mop, "\n6. Remove", "\n7. Verify")
    assert ("tmsh modify gtm pool a /Common/p_dead members delete { /Common/LTM1:/Common/vs_dead "
            "/Common/LTM2:/App/vs_dead2 }") in s6
    s8 = section(mop, "\n8. Delete Pool", "\n9. Save")
    assert "tmsh delete gtm pool a /Common/p_dead\n" in s8 and "p_mixed" not in s8
    rb = section(mop, "\n10.A", "\n10.B")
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
    tail = mop[mop.index("\n10.B"):]
    assert tail.index("verify merge file /var/tmp/bkp_pool.txt") < tail.index("merge file /var/tmp/bkp_wideip.txt")
    assert "tmsh save sys config" in tail


def test_decom_cli_writes_excel_mop_and_diagram(tmp_path):
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"# retired\n{DEAD}\n{DEAD2}\n203.0.113.7\n", encoding="utf-8")
    out = tmp_path / "out"
    assert main(["decom", "--from-raw", str(raw), "--ips", str(ips), "-o", str(out), "--change-id", "CHG1"]) == 0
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
    wb = load_workbook(tmp_path / "dns-test_F5auditdns.xlsx")   # default name: <hostname>_F5auditdns.xlsx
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
    assert main(["diagram", "--from-raw", str(raw), "--filter-file", str(flt), "-o", str(out)]) == 0
    page = (out / "f5_dns_topology.html").read_text(encoding="utf-8")
    assert "/Common/half.example.com" in page and "/Common/keep.example.com" not in page
    assert (out / "f5_dns_topology.mmd").is_file() and (out / "f5_dns_topology.json").is_file()
    assert main(["diagram", "--from-raw", str(raw), "--style", "explorer", "--filter", "x",
                 "-o", str(tmp_path / "e")]) == 1


def test_diagram_ips_shows_what_gets_deleted(tmp_path):
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"{DEAD}\n", encoding="utf-8")
    out = tmp_path / "impact"
    assert main(["diagram", "--from-raw", str(raw), "--ips", str(ips), "-o", str(out)]) == 0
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
    s8b = section(mop, "\n8.B Remove virtual servers", "\n9. Save")
    assert "tmsh list gtm server /Common/LTM2 virtual-server-discovery" in s8b
    assert 'tmsh list gtm pool a one-line | grep "vs_orphan"   # expected: no output' in s8b
    assert "tmsh modify gtm server /Common/LTM2 virtual-servers delete { /App/vs_dead2 /Common/vs_orphan }" in s8b
    assert "vs_live" not in s8b
    assert section(mop, "\n6. Remove", "\n7. Verify") and mop.index("\n8. Delete Pool") < mop.index("\n8.B")
    assert "tmsh list gtm server /Common/LTM1 > /var/tmp/bkp_server.txt" in mop
    assert "GTM servers left without virtual servers" in mop and "  /Common/LTM2\n" in mop
    rb = section(mop, "\n10.A", "\n10.B")
    assert rb.index("Step 0: Re-add virtual servers") < rb.index("Step 2: Add members")
    assert ("tmsh modify gtm server /Common/LTM2 virtual-servers add "
            f"{{ /Common/vs_orphan {{ destination {DEAD2}:8443 }} }}") in rb
    tail = mop[mop.index("\n10.B"):]
    assert tail.index("bkp_server.txt") < tail.index("bkp_pool.txt") < tail.index("bkp_wideip.txt")


def test_mop_for_one_unit_only_touches_that_unit():
    from f5auditdns.decom import change_units, restrict
    from f5auditdns.mop import mop_meta, mop_parts, render_mop
    plan = plan_for(DEAD2)
    unit = next(u for u in change_units(plan) if u.virtuals == [("/Common/LTM2", "/Common/vs_orphan")])
    mop = render_mop(mop_meta(plan, generated="T"), [mop_parts(restrict(plan, [unit]))], selection="orphan VS")
    assert "Scope: orphan VS" in mop
    assert "virtual-servers delete { /Common/vs_orphan }" in mop
    assert "vs_dead2" not in mop and "members delete" not in mop
    assert "tmsh delete gtm pool" not in mop and "tmsh delete gtm wideip" not in mop
    assert "GTM servers left without virtual servers" not in mop    # vs_dead2 is not in this selection


def test_browser_mop_renderer_matches_python(tmp_path):
    import json
    import shutil
    import subprocess
    from pathlib import Path

    import pytest

    from f5auditdns.decom import change_units, restrict
    from f5auditdns.mop import mop_meta, mop_parts, render_mop
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    plan = plan_for(DEAD, DEAD2, rules=[{"fullPath": "/Common/sel", "apiAnonymous": "pool p_lr"}])
    meta = mop_meta(plan, generated="2026-01-01 00:00 UTC")
    units = change_units(plan)
    cases = [units, units[:1], units[1:2]]
    js = Path(__file__).resolve().parents[1] / "f5auditdns" / "static" / "diagram_simple.js"
    for i, sel in enumerate(cases):
        parts = [mop_parts(restrict(plan, [u])) for u in sel]
        data = tmp_path / f"case{i}.json"
        data.write_text(json.dumps({"meta": meta, "parts": parts}), encoding="utf-8")
        script = (f"const {{renderMop}} = require({json.dumps(str(js))});"
                  f"const d = require({json.dumps(str(data))});"
                  "process.stdout.write(renderMop(d.meta, d.parts, 'scope'));")
        out = subprocess.run([node, "-e", script], capture_output=True, text=True, encoding="utf-8", check=True).stdout
        assert out == render_mop(meta, parts, selection="scope"), f"case {i}"


def test_diagram_page_embeds_details_and_exports(tmp_path):
    import json
    import re
    raw = tmp_path / "raw"
    snapshot().write(raw)
    ips = tmp_path / "ips.txt"
    ips.write_text(f"{DEAD}\n{DEAD2}\n", encoding="utf-8")
    assert main(["diagram", "--from-raw", str(raw), "--ips", str(ips), "-o", str(tmp_path / "imp")]) == 0
    page = (tmp_path / "imp" / "f5_dns_topology.html").read_text(encoding="utf-8")
    data = json.loads(re.search(r'<script type="application/json" id="f5data">(.*?)</script>', page, re.S).group(1))
    assert 'id="btn-mop"' in page and 'id="btn-report"' in page and 'class="sel"' in page
    member = "m|a|/Common/p_mixed|/Common/LTM1:/Common/vs_dead"
    rows = dict(data["info"][member]["rows"])
    assert rows["Plan"] == "DELETE" and rows["IP:port"] == "198.51.100.10:443"
    titles = [g["title"] for g in data["groups"]]
    gone, half = titles.index("/Common/gone.example.com"), titles.index("/Common/half.example.com")
    assert data["groups"][gone]["unit"] == data["groups"][half]["unit"] is not None
    assert "selected together with" in page and "/Common/half.example.com" in page
    assert "[REMOVE] 198.51.100.10:443" in data["groups"][gone]["report"]
    # plain diagram: details + report, but no MOP export
    assert main(["diagram", "--from-raw", str(raw), "-o", str(tmp_path / "plain")]) == 0
    plain = (tmp_path / "plain" / "f5_dns_topology.html").read_text(encoding="utf-8")
    assert 'id="btn-mop"' not in plain and 'id="btn-report"' in plain and '"info":{' in plain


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
    assert main(["diagram", "--from-raw", str(raw), "--ips", str(ips), "-o", str(tmp_path / "imp")]) == 0
    page = (tmp_path / "imp" / "f5_dns_topology.html").read_text(encoding="utf-8")
    data = json.loads(re.search(r'<script type="application/json" id="f5data">(.*?)</script>', page, re.S).group(1))
    titles = [g["title"] for g in data["groups"]]
    orphan = titles.index("/Common/LTM2: virtual servers without pool")
    unit = data["units"][data["groups"][orphan]["unit"]]
    assert unit["virtuals"] == ["/Common/LTM2:/Common/vs_orphan"] and unit["wideips"] == []
    assert "virtual-servers delete { /Common/vs_orphan }" in "\n".join(sum(unit["parts"]["s8b"], []))
    vs_rows = dict(data["info"]["v|/Common/LTM2|/Common/vs_orphan"]["rows"])
    assert vs_rows["Plan"].startswith("REMOVE") and vs_rows["Used by pools"] == "- (no pool)"
    member = dict(data["info"]["m|a|/Common/p_mixed|/Common/LTM1:/Common/vs_dead"]["rows"])
    assert member["GSLB virtual server"].startswith("removed")
    gone = data["groups"][titles.index("/Common/gone.example.com")]["report"]
    assert "GSLB virtual servers removed" in gone and "/Common/vs_dead" in gone
    assert "GSLB virtual servers to remove" in page and "GTM servers left without virtual servers" in page
