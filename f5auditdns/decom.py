"""IP-driven decommission plan for BIG-IP DNS (GTM).

Input: a RAW snapshot plus a list of IPs that were already retired on the LTMs.
Output: an ordered, reviewable plan. Nothing is executed.

Rules
-----
1. Every GSLB pool member whose virtual-server destination matches an IP in the
   list is removed (``modify gtm pool ... members delete``).
2. A pool left with zero members is deleted, unless something else may still
   use it (iRule text, topology record, or a Wide IP that must be kept).
3. A Wide IP is deleted when *all* of its pools (incl. CNAME and last-resort
   pools) are deleted. If it still has other pools, only the dead pool
   references are detached.

Execution order (see mop.py) follows TMOS dependencies: a pool that is still
referenced by a Wide IP cannot be deleted, so Wide IPs are deleted/detached
before the empty pools are deleted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .freedip import FreedIPRecord
from .model import GslbModel, Member, Pool, PoolRef, VirtualServer, WideIP, text_references

# --------------------------------------------------------------------------- plan objects

KEEP, DELETE, DETACH, REVIEW = "KEEP", "DELETE", "DETACH", "REVIEW"


@dataclass
class MemberAction:
    member: Member
    source: str                     # where the IP came from (file/line)


@dataclass
class PoolAction:
    pool: Pool
    removed: list[Member]
    remaining: list[Member]
    action: str = KEEP              # KEEP (modify only) | DELETE | REVIEW (left empty)
    reasons: list[str] = field(default_factory=list)


@dataclass
class WideIPAction:
    wideip: WideIP
    detach: list[PoolRef]
    remaining: list[PoolRef]
    action: str = DETACH            # DETACH | DELETE | REVIEW
    reasons: list[str] = field(default_factory=list)


@dataclass
class VirtualAction:
    """A GSLB virtual server removed from its GTM server (no pool uses it anymore)."""
    virtual: VirtualServer
    pools: list[tuple[str, str]]    # pools whose removed members used it ([] = it was already unused)
    source: str

    @property
    def key(self) -> tuple[str, str]:
        return (self.virtual.server, self.virtual.name)

    @property
    def endpoint(self) -> str:
        v = self.virtual
        rd = f"%{v.route_domain}" if v.route_domain not in (None, 0) else ""
        return f"{v.ip}{rd}" + (f":{v.port}" if v.port is not None else "")


@dataclass
class DecomPlan:
    model: GslbModel
    change_id: str
    records: list[FreedIPRecord]
    members: list[MemberAction] = field(default_factory=list)
    pools: list[PoolAction] = field(default_factory=list)
    wideips: list[WideIPAction] = field(default_factory=list)
    virtuals: list[VirtualAction] = field(default_factory=list)
    ip_hits: dict[str, int] = field(default_factory=dict)       # endpoint -> matched objects
    warnings: list[str] = field(default_factory=list)
    empty_servers: list[str] = field(default_factory=list)      # GTM servers left without any VS

    @property
    def not_found(self) -> list[FreedIPRecord]:
        return [r for r in self.records if not self.ip_hits.get(r.endpoint)]

    def pools_with(self, action: str) -> list[PoolAction]:
        return [p for p in self.pools if p.action == action]

    def wideips_with(self, action: str) -> list[WideIPAction]:
        return [w for w in self.wideips if w.action == action]


# --------------------------------------------------------------------------- planning

def _matches(obj: Member | VirtualServer, record: FreedIPRecord) -> bool:
    if not obj.ip or obj.ip != record.ip:
        return False
    if record.port is not None and obj.port != record.port:
        return False
    if record.route_domain is not None and (obj.route_domain or 0) != record.route_domain:
        return False
    return True


def _pool_blockers(model: GslbModel, pool: Pool) -> list[str]:
    reasons = []
    for rule, text in model.rules.items():
        if text_references(text, pool.path):
            reasons.append(f"Mentioned in iRule {rule}")
    if any(text_references(record, pool.path) for record in model.topology):
        reasons.append("Mentioned in a GTM topology record")
    return reasons


def _wideip_blockers(model: GslbModel, wip: WideIP) -> list[str]:
    reasons = []
    for app, wideips in model.distributed_apps.items():
        if any(w in (wip.path, wip.fqdn) for w in wideips):
            reasons.append(f"Member of distributed-app {app}")
    for rule, text in model.rules.items():
        if text_references(text, wip.path):
            reasons.append(f"Mentioned in iRule {rule}")
    return reasons


def build_plan(model: GslbModel, records: Iterable[FreedIPRecord], *,
               change_id: str = "") -> DecomPlan:
    records = list(records)
    plan = DecomPlan(model=model, change_id=change_id, records=records)
    if model.missing:
        plan.warnings.append("Incomplete snapshot datasets: " + ", ".join(model.missing[:15]))
    unknown = sum(w.pools is None for w in model.wideips.values())
    if unknown:
        plan.warnings.append(f"{unknown} Wide IP(s) without a collected pool list (usually Wide IPs with no pools); "
                             "covered by the step 3 grep.")
    if model.rules and not any(model.rules.values()):
        plan.warnings.append(f"{len(model.rules)} GTM iRule(s): the RAW does not store iRule text; "
                             "step 3 (grep on the device) is the iRule check.")

    # 1) members
    removed: dict[tuple[str, str], list[Member]] = {}
    for member in model.members():
        hit = next((r for r in records if _matches(member, r)), None)
        if hit is None:
            continue
        plan.members.append(MemberAction(member, hit.source))
        plan.ip_hits[hit.endpoint] = plan.ip_hits.get(hit.endpoint, 0) + 1
        removed.setdefault((member.rr, member.pool), []).append(member)
    unmapped = [m for m in model.members() if not m.ip and m.rr in ("a", "aaaa")]
    if unmapped:
        plan.warnings.append(f"{len(unmapped)} A/AAAA pool member(s) have no resolvable IP and cannot be matched; "
                             "check the Pool Members sheet (empty Destination IP).")

    # 2) pools
    actions: dict[tuple[str, str], PoolAction] = {}
    for key, gone in removed.items():
        pool = model.pools[key]
        remaining = [m for m in pool.members or [] if m not in gone]
        pa = PoolAction(pool, gone, remaining)
        if not remaining:
            blockers = _pool_blockers(model, pool)
            pa.action, pa.reasons = (REVIEW, blockers) if blockers else (DELETE, [])
        actions[key] = pa

    # 3) Wide IPs - iterate until stable, because keeping a Wide IP keeps its pools.
    blocked: dict[tuple[str, str], WideIPAction] = {}
    while True:
        deleting = {k for k, a in actions.items() if a.action == DELETE}
        changed = False
        wip_actions: list[WideIPAction] = []
        for wip in model.wideips.values():
            refs = wip.pools or []
            detach = [r for r in refs if r.key in deleting]
            if not detach:
                continue
            remaining = [r for r in refs if r.key not in deleting]
            wa = WideIPAction(wip, detach, remaining)
            if not remaining:
                blockers = _wideip_blockers(model, wip)
                if blockers:
                    wa.action, wa.reasons = REVIEW, blockers
                    blocked[wip.key] = wa
                    for ref in detach:
                        pa = actions[ref.key]
                        pa.action = REVIEW
                        pa.reasons.append(f"Last pool of Wide IP {wip.path}, which is under review")
                    wa.detach, wa.remaining = [], list(refs)   # nothing is removed from it
                    changed = True
                else:
                    wa.action = DELETE
            else:
                wa.action = DETACH
                only_lr = all(r.kind == "LAST_RESORT" for r in remaining)
                if only_lr:
                    wa.reasons.append("Only the last-resort pool remains")
            wip_actions.append(wa)
        if not changed:
            break
    plan.pools = sorted(actions.values(), key=lambda a: a.pool.path)
    listed = {wa.wideip.key for wa in wip_actions}
    wip_actions += [wa for key, wa in blocked.items() if key not in listed]
    plan.wideips = sorted(wip_actions, key=lambda a: a.wideip.path)

    # 4) GSLB virtual servers with a listed IP that no remaining pool member uses.
    gone = {id(ma.member) for ma in plan.members}
    still_used = {(m.server, m.virtual) for m in model.members() if id(m) not in gone}
    used_by: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for ma in plan.members:
        keys = used_by.setdefault((ma.member.server, ma.member.virtual), [])
        if (ma.member.rr, ma.member.pool) not in keys:
            keys.append((ma.member.rr, ma.member.pool))
    for key, vs in sorted(model.virtuals.items()):
        hit = next((r for r in records if _matches(vs, r)), None)
        if hit is None or key in still_used:
            continue
        plan.virtuals.append(VirtualAction(vs, used_by.get(key, []), hit.source))
        if key not in used_by:      # unused VS: the IP is still "found" in GTM
            plan.ip_hits[hit.endpoint] = plan.ip_hits.get(hit.endpoint, 0) + 1
    removing = {va.key for va in plan.virtuals}
    for server in sorted({va.virtual.server for va in plan.virtuals}):
        if all(k in removing for k in model.virtuals if k[0] == server):
            plan.empty_servers.append(server)
        mode = str((model.servers.get(server) or {}).get("virtualServerDiscovery") or "").lower()
        if mode.startswith("enabled"):
            plan.warnings.append(f"GTM server {server} has virtual-server-discovery '{mode}': "
                                 + ("iQuery may have removed these virtual servers already; "
                                    if mode == "enabled" else "")
                                 + "check the first command of step 8.B.")
    return plan


# --------------------------------------------------------------------------- tmsh helpers

POOL_ATTRS = (
    "alternateMode", "description", "dynamicRatio", "fallbackIp", "fallbackMode",
    "limitMaxBps", "limitMaxBpsStatus", "limitMaxConnections", "limitMaxConnectionsStatus",
    "limitMaxPps", "limitMaxPpsStatus", "loadBalancingMode", "manualResume",
    "maxAnswersReturned", "minMembersUpMode", "minMembersUpValue", "monitor",
    "qosHitRatio", "qosHops", "qosKilobytesSecond", "qosLcs", "qosPacketRate", "qosRtt",
    "qosTopology", "qosVsCapacity", "qosVsScore", "ttl", "verifyMemberAvailability",
)
WIDEIP_ATTRS = (
    "description", "failureRcode", "failureRcodeResponse", "failureRcodeTtl",
    "minimalResponse", "persistCidrIpv4", "persistCidrIpv6", "persistence",
    "poolLbMode", "topologyPreferEdns0ClientSubnet", "ttlPersistence",
)
MEMBER_ATTRS = ("limitMaxBps", "limitMaxBpsStatus", "limitMaxConnections",
                "limitMaxConnectionsStatus", "limitMaxPps", "limitMaxPpsStatus")


def kebab(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z0-9])", "-", name).lower().replace("ipv-4", "ipv4").replace("ipv-6", "ipv6")


def tmsh_value(value: Any) -> str:
    if isinstance(value, bool):
        return "enabled" if value else "disabled"
    text = str(value)
    if text == "" or re.search(r'[\s{}";]', text):
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return text


def _attrs(raw: dict[str, Any], names: Iterable[str]) -> list[str]:
    out = []
    for key in names:
        if key in raw and raw[key] not in (None, "", [], {}):
            if key == "monitor" and raw[key] == "default":
                continue
            if key.startswith("limit") and str(raw[key]).lower() in ("0", "disabled", "false"):
                continue  # TMOS defaults: keep rollback commands short
            out.append(f"{kebab(key)} {tmsh_value(raw[key])}")
    return out


def _member_opts(m: Member) -> str:
    opts = [f"member-order {m.order}"]
    if m.ratio != 1:
        opts.append(f"ratio {m.ratio}")
    opts += _attrs(m.raw, MEMBER_ATTRS)
    if m.disabled:
        opts.append("disabled")
    return " ".join(opts)


def _ref_opts(r: PoolRef) -> str:
    return f"order {r.order}" + (f" ratio {r.ratio}" if r.ratio != 1 else "")


def _disabled(raw: dict[str, Any]) -> bool:
    return raw.get("disabled") is True or raw.get("enabled") is False


# --- change commands -------------------------------------------------------------

def cmd_remove_members(pa: PoolAction) -> str:
    names = " ".join(m.name for m in pa.removed)
    return f"tmsh modify gtm pool {pa.pool.rr} {pa.pool.path} members delete {{ {names} }}"


def cmd_wideip_change(wa: WideIPAction) -> list[str]:
    """Delete the Wide IP, or detach only the pools that are being deleted."""
    w = wa.wideip
    if wa.action == DELETE:
        return [f"tmsh delete gtm wideip {w.rr} {w.path}"]
    cmds = []
    pools = [r.path for r in wa.detach if r.kind == "POOL"]
    cname = [r.path for r in wa.detach if r.kind == "CNAME_POOL"]
    if pools:
        cmds.append(f"tmsh modify gtm wideip {w.rr} {w.path} pools delete {{ {' '.join(pools)} }}")
    if cname:
        cmds.append(f"tmsh modify gtm wideip {w.rr} {w.path} pools-cname delete {{ {' '.join(cname)} }}")
    if any(r.kind == "LAST_RESORT" for r in wa.detach):
        cmds.append(f"tmsh modify gtm wideip {w.rr} {w.path} last-resort-pool none")
    return cmds


# --- rollback commands (rebuilt from the REST snapshot) --------------------------

def cmd_create_pool(pool: Pool) -> str:
    """Create the pool with its settings; members are added separately."""
    parts = _attrs(pool.raw, POOL_ATTRS)
    if _disabled(pool.raw):
        parts.append("disabled")
    return f"tmsh create gtm pool {pool.rr} {pool.path}" + (" " + " ".join(parts) if parts else "")


def cmd_add_member(m: Member) -> str:
    return f"tmsh modify gtm pool {m.rr} {m.pool} members add {{ {m.name} {{ {_member_opts(m)} }} }}"


def cmd_restore_pool(pool: Pool) -> list[str]:
    return [cmd_create_pool(pool)] + [cmd_add_member(m) for m in pool.members or []]


def cmd_create_wideip(w: WideIP) -> str:
    parts = _attrs(w.raw, WIDEIP_ATTRS)
    refs = w.pools or []
    pools = [r for r in refs if r.kind == "POOL"]
    cname = [r for r in refs if r.kind == "CNAME_POOL"]
    lr = [r for r in refs if r.kind == "LAST_RESORT"]
    if pools:
        parts.append("pools add { " + " ".join(f"{r.path} {{ {_ref_opts(r)} }}" for r in pools) + " }")
    if cname:
        parts.append("pools-cname add { " + " ".join(f"{r.path} {{ {_ref_opts(r)} }}" for r in cname) + " }")
    if lr:
        parts.append(f"last-resort-pool {lr[0].rr} {lr[0].path}")
    aliases = w.raw.get("aliases")
    if isinstance(aliases, list) and aliases:
        parts.append("aliases add { " + " ".join(map(str, aliases)) + " }")
    rules = w.raw.get("rules")
    if isinstance(rules, list) and rules:
        parts.append("rules { " + " ".join(map(str, rules)) + " }")
    if _disabled(w.raw):
        parts.append("disabled")
    return f"tmsh create gtm wideip {w.rr} {w.path}" + (" " + " ".join(parts) if parts else "")


def cmd_reattach(wa: WideIPAction) -> list[str]:
    w = wa.wideip
    cmds = []
    pools = [r for r in wa.detach if r.kind == "POOL"]
    cname = [r for r in wa.detach if r.kind == "CNAME_POOL"]
    if pools:
        cmds.append(f"tmsh modify gtm wideip {w.rr} {w.path} pools add {{ "
                    + " ".join(f"{r.path} {{ {_ref_opts(r)} }}" for r in pools) + " }")
    if cname:
        cmds.append(f"tmsh modify gtm wideip {w.rr} {w.path} pools-cname add {{ "
                    + " ".join(f"{r.path} {{ {_ref_opts(r)} }}" for r in cname) + " }")
    for r in wa.detach:
        if r.kind == "LAST_RESORT":
            cmds.append(f"tmsh modify gtm wideip {w.rr} {w.path} last-resort-pool {r.rr} {r.path}")
    return cmds


VS_ATTRS = ("translationAddress", "translationPort", "monitor", "description")


def cmd_remove_virtuals(server: str, names: list[str]) -> str:
    return f"tmsh modify gtm server {server} virtual-servers delete {{ {' '.join(names)} }}"


def cmd_add_virtual(v: VirtualServer) -> str:
    opts = [f"destination {v.destination}"]
    for key in VS_ATTRS:
        value = v.raw.get(key)
        if value in (None, "", "none", 0, "0", "default", "any"):
            continue
        opts.append(f"{kebab(key)} {tmsh_value(value)}")
    if _disabled(v.raw):
        opts.append("disabled")
    return f"tmsh modify gtm server {v.server} virtual-servers add {{ {v.name} {{ {' '.join(opts)} }} }}"


def safe_id(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", text).strip("._")


# --- change units: what must be changed together -----------------------------

@dataclass
class ChangeUnit:
    """Wide IPs, pools and GSLB virtual servers that cannot be changed independently.

    Two Wide IPs belong to the same unit when they reference the same affected
    pool: removing that pool's members (or deleting it) changes both, and a pool
    can only be deleted after every Wide IP that uses it is detached/deleted.
    A virtual server joins the unit of every pool whose members used it, because
    it can only be removed once none of those members exist.
    """
    pools: list[tuple[str, str]]
    wideips: list[tuple[str, str]]
    virtuals: list[tuple[str, str]] = field(default_factory=list)


def change_units(plan: DecomPlan) -> list[ChangeUnit]:
    nodes = [("p", pa.pool.key) for pa in plan.pools] + [("v", va.key) for va in plan.virtuals]
    parent = {n: n for n in nodes}

    def find(n):
        while parent[n] != n:
            parent[n] = parent[parent[n]]
            n = parent[n]
        return n

    def union(a, b):
        parent[find(a)] = find(b)

    users: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for wip in plan.model.wideips.values():
        refs = [("p", r.key) for r in wip.pools or [] if ("p", r.key) in parent]
        for ref in refs:
            users.setdefault(ref[1], []).append(wip.key)
        for a, b in zip(refs, refs[1:]):
            union(a, b)
    first_orphan: dict[str, Any] = {}
    for va in plan.virtuals:
        for pool in va.pools:
            if ("p", pool) in parent:
                union(("v", va.key), ("p", pool))
        if not va.pools:   # unused VSs of one GTM server are removed with one command: one unit
            node = ("v", va.key)
            union(node, first_orphan.setdefault(va.virtual.server, node))
    units: dict[Any, ChangeUnit] = {}
    for kind, key in nodes:
        unit = units.setdefault(find((kind, key)), ChangeUnit([], []))
        if kind == "v":
            unit.virtuals.append(key)
            continue
        unit.pools.append(key)
        for wkey in users.get(key, []):
            if wkey not in unit.wideips:
                unit.wideips.append(wkey)

    def order(u: ChangeUnit) -> str:
        if u.wideips:
            return "0" + sorted(w for _, w in u.wideips)[0]
        if u.pools:
            return "1" + u.pools[0][1]
        return "2" + u.virtuals[0][0] + u.virtuals[0][1]
    return sorted(units.values(), key=order)


def restrict(plan: DecomPlan, units: list[ChangeUnit]) -> DecomPlan:
    """The same plan, limited to the given change units."""
    pools = {k for u in units for k in u.pools}
    wips = {k for u in units for k in u.wideips}
    vss = {k for u in units for k in u.virtuals}
    # a server is "left empty" by this selection only if all its removed VSs are selected
    servers = {srv for srv in plan.empty_servers
               if all(va.key in vss for va in plan.virtuals if va.virtual.server == srv)}
    return DecomPlan(model=plan.model, change_id=plan.change_id, records=plan.records,
                     members=[ma for ma in plan.members if (ma.member.rr, ma.member.pool) in pools],
                     pools=[pa for pa in plan.pools if pa.pool.key in pools],
                     wideips=[wa for wa in plan.wideips if wa.wideip.key in wips],
                     virtuals=[va for va in plan.virtuals if va.key in vss],
                     ip_hits=plan.ip_hits, warnings=plan.warnings,
                     empty_servers=[s for s in plan.empty_servers if s in servers])
