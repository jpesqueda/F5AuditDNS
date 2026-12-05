"""Small, explicit GSLB object model built from an offline RAW snapshot.

``analyzer.py`` produces report rows. This module produces *objects* with the
relationships needed to plan a change (decommission) or draw a focused
diagram: Wide IP -> Pool -> Member -> GSLB Server/Virtual Server -> IP.

Nothing here talks to a BIG-IP.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .analyzer import names_of, normalize_path, ref_name, resolve_member
from .collector import RECORD_TYPES, Snapshot, object_id
from .destination import parse_destination


def short(path: str) -> str:
    """'/Common/app.example.com' -> 'app.example.com'."""
    return str(path).rsplit("/", 1)[-1]


def _partition(obj: dict[str, Any], default: str = "Common") -> str:
    return str(obj.get("partition") or obj.get("tmPartition") or default)


def _is_disabled(obj: dict[str, Any]) -> bool:
    disabled = obj.get("disabled")
    if disabled is True or str(disabled).lower() in ("true", "yes", "disabled"):
        return True
    enabled = obj.get("enabled")
    return enabled is False or str(enabled).lower() in ("false", "no")


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@dataclass
class VirtualServer:
    server: str
    name: str
    destination: str
    ip: str
    port: int | None
    route_domain: int | None
    raw: dict[str, Any]

    @property
    def member_name(self) -> str:
        return f"{self.server}:{self.name}"


@dataclass
class Member:
    rr: str
    pool: str
    name: str                  # /Common/Server:/Partition/vs  (tmsh member identity)
    server: str
    virtual: str
    ip: str
    port: int | None
    route_domain: int | None
    order: int
    ratio: int
    disabled: bool
    raw: dict[str, Any]

    @property
    def endpoint(self) -> str:
        if not self.ip:
            return ""
        rd = f"%{self.route_domain}" if self.route_domain not in (None, 0) else ""
        port = f":{self.port}" if self.port is not None else ""
        return f"{self.ip}{rd}{port}"


@dataclass
class Pool:
    rr: str
    path: str
    raw: dict[str, Any]
    members: list[Member] | None   # None = subcollection not collected (unknown)

    @property
    def key(self) -> tuple[str, str]:
        return (self.rr, self.path)


@dataclass
class PoolRef:
    rr: str            # record type of the referenced pool (a, aaaa, cname...)
    path: str
    order: int
    ratio: int
    kind: str          # POOL | CNAME_POOL | LAST_RESORT

    @property
    def key(self) -> tuple[str, str]:
        return (self.rr, self.path)


@dataclass
class WideIP:
    rr: str
    path: str
    raw: dict[str, Any]
    pools: list[PoolRef] | None   # None = association not collected (unknown)

    @property
    def key(self) -> tuple[str, str]:
        return (self.rr, self.path)

    @property
    def fqdn(self) -> str:
        return short(self.path)


@dataclass
class GslbModel:
    host: str = ""
    collected_at: str = ""
    wideips: dict[tuple[str, str], WideIP] = field(default_factory=dict)
    pools: dict[tuple[str, str], Pool] = field(default_factory=dict)
    servers: dict[str, dict[str, Any]] = field(default_factory=dict)
    virtuals: dict[tuple[str, str], VirtualServer] = field(default_factory=dict)
    rules: dict[str, str] = field(default_factory=dict)            # path -> iRule text
    topology: list[str] = field(default_factory=list)              # record names / json
    distributed_apps: dict[str, list[str]] = field(default_factory=dict)  # path -> wide IP names
    listeners: list[str] = field(default_factory=list)             # listener IPs
    missing: list[str] = field(default_factory=list)               # incomplete datasets

    # ------------------------------------------------------------------ lookups
    def pool_users(self, key: tuple[str, str]) -> list[tuple[WideIP, PoolRef]]:
        """Wide IPs (and how) that reference a pool directly."""
        out = []
        for wip in self.wideips.values():
            for ref in wip.pools or []:
                if ref.key == key:
                    out.append((wip, ref))
        return out

    def members(self) -> list[Member]:
        return [m for p in self.pools.values() for m in (p.members or [])]

    def datacenter_of(self, server: str) -> str:
        obj = self.servers.get(server) or {}
        return normalize_path(obj.get("datacenter"), _partition(obj)) if obj.get("datacenter") else ""


def build_model(snap: Snapshot) -> GslbModel:
    ds = snap.datasets
    results = snap.meta.get("endpoint_results", {})
    model = GslbModel(host=str(snap.meta.get("device_hostname") or snap.meta.get("host") or ""),
                      collected_at=str(snap.meta.get("collected_at") or ""))
    model.missing = sorted(k for k, v in results.items() if v != "OK" and not k.startswith("stats_"))

    # Servers and their GSLB virtual servers.
    for obj in ds.get("gtm_server", []) or []:
        sid = object_id(obj)
        model.servers[sid] = obj
        for v in ds.get(f"server_virtuals::{sid}", []) or []:
            vname = object_id(v)
            dest = str(v.get("destination") or v.get("address") or "")
            d = parse_destination(dest, v.get("port"))
            model.virtuals[(sid, vname)] = VirtualServer(sid, vname, dest, d.address, d.port,
                                                         d.route_domain, v)
    index = {k: v.destination for k, v in model.virtuals.items()}

    # Pools and members.
    for rr in RECORD_TYPES:
        for obj in ds.get(f"gtm_pool_{rr}", []) or []:
            path = object_id(obj)
            rows = ds.get(f"pool_members::{rr}::{path}")
            if rows is None and isinstance(obj.get("members"), list):
                rows = obj["members"]
            members = None
            if isinstance(rows, list):
                members = []
                for row in rows:
                    raw = str(row.get("fullPath") or row.get("name") or "")
                    server, vs, status = resolve_member(raw, index)
                    v = model.virtuals.get((server, vs)) if status == "MATCHED" else None
                    if v is None and ":" in raw:  # keep the tmsh identity even if unmapped
                        server, _, vs = raw.partition(":")
                    members.append(Member(
                        rr=rr, pool=path, name=raw, server=server, virtual=vs,
                        ip=v.ip if v else "", port=v.port if v else None,
                        route_domain=v.route_domain if v else None,
                        order=_int(row.get("memberOrder", row.get("member-order")), 0),
                        ratio=_int(row.get("ratio"), 1), disabled=_is_disabled(row), raw=row))
            model.pools[(rr, path)] = Pool(rr, path, obj, members)

    # Wide IPs and pool references (order/ratio preserved for rollback).
    for rr in RECORD_TYPES:
        for obj in ds.get(f"gtm_wideip_{rr}", []) or []:
            wid = object_id(obj)
            part = _partition(obj)
            rows = ds.get(f"wideip_pools::{rr}::{wid}")
            if rows is None and isinstance(obj.get("pools"), list):
                rows = obj["pools"]
            refs: list[PoolRef] | None = None
            if isinstance(rows, list):
                refs = []
                for n, row in enumerate(rows):
                    name = ref_name(row)
                    rpart = str(row.get("partition") or part) if isinstance(row, dict) else part
                    if name:
                        refs.append(PoolRef(rr, normalize_path(name, rpart),
                                            _int(row.get("order"), n) if isinstance(row, dict) else n,
                                            _int(row.get("ratio"), 1) if isinstance(row, dict) else 1,
                                            "POOL"))
                cn_rows = ds.get(f"wideip_pools_cname::{rr}::{wid}")
                if cn_rows is None and isinstance(obj.get("poolsCname"), list):
                    cn_rows = obj["poolsCname"]
                for n, row in enumerate(cn_rows or []):
                    name = ref_name(row)
                    rpart = str(row.get("partition") or part) if isinstance(row, dict) else part
                    if name:
                        refs.append(PoolRef("cname", normalize_path(name, rpart),
                                            _int(row.get("order"), n) if isinstance(row, dict) else n,
                                            _int(row.get("ratio"), 1) if isinstance(row, dict) else 1,
                                            "CNAME_POOL"))
                lr = str(obj.get("lastResortPool") or "").strip()
                if lr and lr.lower() != "none":
                    # REST shows 'a /Common/pool' or just '/Common/pool'.
                    parts = lr.split()
                    lr_type = parts[0].lower() if len(parts) == 2 else rr
                    lr_path = normalize_path(parts[-1], part)
                    if (lr_type, lr_path) not in model.pools and ("cname", lr_path) in model.pools:
                        lr_type = "cname"
                    refs.append(PoolRef(lr_type, lr_path, 0, 1, "LAST_RESORT"))
            model.wideips[(rr, wid)] = WideIP(rr, wid, obj, refs)

    # Objects that can reference pools / wide IPs by name (dynamic references).
    for obj in ds.get("gtm_rule", []) or []:
        model.rules[object_id(obj)] = str(obj.get("apiAnonymous") or obj.get("definition") or "")
    for obj in ds.get("gtm_topology", []) or []:
        model.topology.append(json.dumps(obj, sort_keys=True, default=str))
    for obj in ds.get("gtm_distributed_app", []) or []:
        model.distributed_apps[object_id(obj)] = names_of(obj.get("wideips"))
    for obj in ds.get("gtm_listener", []) or []:
        addr = parse_destination(obj.get("address") or obj.get("destination") or "").address
        if addr:
            model.listeners.append(addr)
    return model


def text_references(text: str, path: str) -> bool:
    """True when ``text`` mentions an object by full path or exact short name."""
    if not text or not path:
        return False
    end = r"(?![\w.\-])"
    if re.search(re.escape(path) + end, text):
        return True
    name = re.escape(short(path))
    return re.search(rf"(?<![\w.\-/]){name}{end}", text) is not None
