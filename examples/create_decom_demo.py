"""Create a SIMULATED RAW snapshot for trying `f5auditdns decom` without a BIG-IP.

All names are fictitious, all IPs are RFC 5737 documentation addresses.

    python examples/create_decom_demo.py
    f5auditdns decom --from-raw examples/raw_decom_simulated --ips examples/retired_ips_SIMULATED.txt -o DECOM_demo

The demo covers every decommission case:
  shop.example.com    one pool keeps a member            -> only members are removed
  legacy.example.com  every pool becomes empty           -> Wide IP and pools deleted
  api.example.com     one of two pools becomes empty     -> pool removed from the Wide IP
  portal.example.com  last-resort pool becomes empty     -> last-resort-pool none
  vs_api_8443         GSLB virtual server used by no pool -> removed from its GTM server
  reports.example.com keeps only an EMPTY pool           -> mark it in the diagram to delete the Wide IP too
Every GSLB virtual server on a retired IP is removed from its GTM server once no pool uses it.

Cleanup findings for the diagram ("Cleanup findings" toggle, "Mark for deletion"):
  pool_reports_old    empty pool still referenced by reports.example.com
  old.example.com     Wide IP without pools
  pool_unused         pool that no Wide IP uses
  BIGIP-DC2-OLD       GTM server without virtual servers
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from f5auditdns.collector import RECORD_TYPES, Snapshot  # noqa: E402

RETIRED = ["198.51.100.10", "198.51.100.20"]   # already decommissioned on the LTMs
LIVE = "198.51.100.99"


def build() -> Snapshot:
    snap = Snapshot({"tool": "f5auditdns", "collection_id": "decom-demo", "host": "dns01.example.com",
                     "collected_at": "2026-12-01T12:00:00+00:00", "scope": "all", "SIMULATED": True})
    d = snap.datasets
    d["gtm_datacenter"] = [{"fullPath": "/Common/DC1"}, {"fullPath": "/Common/DC2"}]
    d["gtm_server"] = [{"fullPath": "/Common/BIGIP-DC1", "datacenter": "/Common/DC1", "product": "bigip"},
                       {"fullPath": "/Common/BIGIP-DC2", "datacenter": "/Common/DC2", "product": "bigip"},
                       {"fullPath": "/Common/BIGIP-DC2-OLD", "datacenter": "/Common/DC2", "product": "bigip"}]
    d["server_virtuals::/Common/BIGIP-DC2-OLD"] = []
    d["server_virtuals::/Common/BIGIP-DC1"] = [
        {"name": "vs_legacy_443", "fullPath": "/Common/vs_legacy_443", "destination": f"{RETIRED[0]}:443"},
        {"name": "vs_legacy_80", "fullPath": "/Common/vs_legacy_80", "destination": f"{RETIRED[0]}:80"},
        {"name": "vs_shop_443", "fullPath": "/Common/vs_shop_443", "destination": f"{LIVE}:443"}]
    d["server_virtuals::/Common/BIGIP-DC2"] = [
        {"name": "vs_api_443", "fullPath": "/Apps/vs_api_443", "destination": f"{RETIRED[1]}:443"},
        {"name": "vs_api_8443", "fullPath": "/Apps/vs_api_8443", "destination": f"{RETIRED[1]}:8443"}]
    pools = {
        "/Common/pool_shop": [("/Common/BIGIP-DC1:/Common/vs_legacy_443", 0), ("/Common/BIGIP-DC1:/Common/vs_shop_443", 1)],
        "/Common/pool_legacy_dc1": [("/Common/BIGIP-DC1:/Common/vs_legacy_443", 0), ("/Common/BIGIP-DC2:/Apps/vs_api_443", 1)],
        "/Common/pool_legacy_80": [("/Common/BIGIP-DC1:/Common/vs_legacy_80", 0)],
        "/Common/pool_live": [("/Common/BIGIP-DC1:/Common/vs_shop_443", 0)],
        "/Common/pool_fallback": [("/Common/BIGIP-DC2:/Apps/vs_api_443", 0)],
        "/Common/pool_reports": [("/Common/BIGIP-DC1:/Common/vs_legacy_80", 0)],
        "/Common/pool_reports_old": [],
        "/Common/pool_unused": [("/Common/BIGIP-DC1:/Common/vs_shop_443", 0)],
    }
    d["gtm_pool_a"] = [{"fullPath": p, "loadBalancingMode": "round-robin", "ttl": 30,
                        "monitor": "/Common/gateway_icmp"} for p in pools]
    for path, members in pools.items():
        d[f"pool_members::a::{path}"] = [{"name": n, "memberOrder": o, "ratio": 1, "enabled": True} for n, o in members]
    wideips = {
        "/Common/shop.example.com": (["pool_shop"], None),
        "/Common/legacy.example.com": (["pool_legacy_dc1", "pool_legacy_80"], None),
        "/Common/api.example.com": (["pool_live", "pool_legacy_dc1"], None),
        "/Common/portal.example.com": (["pool_live"], "/Common/pool_fallback"),
        "/Common/reports.example.com": (["pool_reports", "pool_reports_old"], None),
        "/Common/old.example.com": ([], None),
    }
    d["gtm_wideip_a"] = []
    for path, (wpools, last_resort) in wideips.items():
        obj = {"fullPath": path, "poolLbMode": "round-robin", "rules": ["/Common/rule_acl"]}
        if last_resort:
            obj["lastResortPool"] = f"a {last_resort}"
        d["gtm_wideip_a"].append(obj)
        d[f"wideip_pools::a::{path}"] = [{"name": n, "partition": "Common", "order": i, "ratio": 1}
                                         for i, n in enumerate(wpools)]
    for rr in RECORD_TYPES:
        d.setdefault(f"gtm_pool_{rr}", [])
        d.setdefault(f"gtm_wideip_{rr}", [])
    d["gtm_rule"] = [{"fullPath": "/Common/rule_acl"}]
    d["gtm_topology"] = []
    d["gtm_distributed_app"] = []
    d["gtm_listener"] = [{"fullPath": "/Common/listener_dns", "address": "192.0.2.53"}]
    snap.meta["endpoint_results"] = {k: "OK" for k in d}
    return snap


if __name__ == "__main__":
    target = ROOT / "raw_decom_simulated"
    if target.exists():
        shutil.rmtree(target)      # generated data: rebuild from scratch
    build().write(target)
    (ROOT / "retired_ips_SIMULATED.txt").write_text(
        "# SIMULATED list of IPs already retired on the LTMs\n" + "\n".join(RETIRED) + "\n203.0.113.77\n",
        encoding="utf-8")
    print(f"Simulated RAW: {target}")
