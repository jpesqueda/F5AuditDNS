"""Review-first, compact change plans from decommissioned-IP evidence.

Purely offline. IP marks nominate GSLB pool members, NEVER authorize deletes.
A pool may be nominated only if its entire member inventory is known and all
captured members appear in the proposed removal set. Even then, it remains
PENDING and requires a separate pool approval plus dependency checks.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .change_plan import Selection
from .cleanup import safe_member, safe_object
from .freedip import FreedIPRecord, match_freed_ip

if TYPE_CHECKING:
    from .analyzer import Audit


@dataclass
class CandidateSet:
    ips: list[FreedIPRecord]
    members: dict[tuple[str, str, str], dict]
    pools: dict[tuple[str, str], dict]
    unmatched_ips: list[str]
    flags: dict[tuple[str, str, str], list[str]]
    # A pool qualifies for the draft only when ALL members are identified,
    # inventory is complete, and at least one member matched.
    empty_pool_candidates: set[tuple[str, str]]
    dynamic_reference_uncertain: bool


def _mkey(row: dict) -> tuple[str, str, str]:
    return str(row['Type']).lower(), str(row['Pool']), str(row['Member'])


def _pkey(row: dict) -> tuple[str, str]:
    return str(row['Type']).lower(), str(row['Pool'])


def _valid_destination(row: dict) -> bool:
    return bool(row.get('Destination IP')) and row.get('Mapping') == 'MATCHED'


def _dynamic_reference_uncertain(audit: 'Audit') -> bool:
    """Require all optional dynamic catalogs and manual review when records exist.

    Topology records are not always represented by direct Wide IP->Pool links.
    Marking them as fully covered without checking their meaning risks an
    unsafe empty-pool deletion. Prefer a conservative manual review gate.
    """
    required = ('gtm_rule', 'gtm_topology', 'gtm_distributed_app')
    statuses = {str(x.get('Dataset')): x.get('Status') for x in audit.collection_health}
    if any(statuses.get(key) != 'OK' for key in required):
        return True
    if any(x.get('Dataset') in required for x in audit.auxiliary):
        return True
    return False


def build_ip_candidates(audit: 'Audit', ips: list[FreedIPRecord]) -> CandidateSet:
    """Match IP(/port/RD) evidence to *known* GSLB pool members only.

    Match quality and ambiguous cross-pool hits remain visible. Neither a
    matching IP nor a TMSH backup is change authorization.
    """
    if not ips:
        raise ValueError('No valid IP endpoints supplied for cleanup proposal')
    selected: dict[tuple[str, str, str], dict] = {}
    flags: dict[tuple[str, str, str], list[str]] = {}
    matched_records: set[tuple[str, int | None, int | None]] = set()
    for row in audit.members:
        if not _valid_destination(row):
            continue
        for ip in ips:
            source, quality = match_freed_ip(
                row.get('Destination IP'), row.get('Port'), row.get('Route Domain'), [ip])
            if not source:
                continue
            matched_records.add((ip.ip, ip.port, ip.route_domain))
            key = _mkey(row)
            selected[key] = row
            note = flags.setdefault(key, [])
            if 'IP ONLY' in quality and 'IP-ONLY MATCH: verify destination port and RD' not in note:
                note.append('IP-ONLY MATCH: verify destination port and RD')
            if 'RD NOT VERIFIED' in quality and 'ROUTE DOMAIN NOT PROVIDED: verify manually' not in note:
                note.append('ROUTE DOMAIN NOT PROVIDED: verify manually')
    # An IP can legitimately appear in several members; never collapse those
    # objects into a single inferred approval.
    by_ip: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
    for ip in ips:
        for key, row in selected.items():
            source, _ = match_freed_ip(row.get('Destination IP'), row.get('Port'), row.get('Route Domain'), [ip])
            if source:
                by_ip[ip.endpoint].add(key)
    for endpoint, keys in by_ip.items():
        if len(keys) > 1:
            for key in keys:
                flags.setdefault(key, []).append(f'SHARED ENDPOINT {endpoint}: {len(keys)} pool member matches; approve individually')

    pools = {_pkey(p): p for p in audit.pools}
    all_members: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for member in audit.members:
        all_members[_mkey(member)[:2]].append(member)
    empty = set()
    for key, pool in pools.items():
        n = pool.get('Member count')
        group = all_members.get(key, [])
        # Never infer empty when the subcollection is unknown, missing or
        # count disagrees with the materialized members.
        if isinstance(n, int) and n > 0 and n == len(group) and all(_mkey(m) in selected for m in group):
            empty.add(key)
    unmatched = [ip.endpoint for ip in ips if (ip.ip, ip.port, ip.route_domain) not in matched_records]
    return CandidateSet(ips, selected, pools, unmatched, flags, empty,
                        _dynamic_reference_uncertain(audit))


def _explanation(pool: dict, key: tuple[str, str], candidates: CandidateSet) -> str:
    remarks = []
    if pool.get('Wide IP Reference'):
        remarks.append('BLOCKED: Wide IP / Last Resort reference')
    if candidates.dynamic_reference_uncertain or pool.get('Reference Confidence') != 'NO STATIC REFS IN COMPLETE SNAPSHOT':
        remarks.append('BLOCKED: Topology/iRules or incomplete dynamic reference coverage')
    if pool.get('Rollback Status') != 'CAPTURED - VERIFY TMSH SYNTAX':
        remarks.append('BLOCKED: TMSH rollback missing/unvalidated')
    return '; '.join(remarks) or 'EMPTY CANDIDATE ONLY - requires separate pool approval and live checks'


def _no_overwrite(path: str | Path) -> Path:
    output = Path(path)
    if output.exists():
        raise ValueError(f'Refusing to overwrite existing TXT: {output}')
    output.parent.mkdir(parents=True, exist_ok=True)
    return output


def write_candidate_manifest(candidates: CandidateSet, target: str | Path, *,
                             ticket: str = 'CHG-REPLACE', hostname: str = '') -> Path:
    """Write human-readable TXT AND editable PENDING approval lines.

    Operators may explicitly replace PENDING with APPROVED, and must replace
    CHG-REPLACE with a genuine external change ticket. No auto-approval.
    """
    import re
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,80}', ticket):
        raise ValueError('Change ID must be 3-80 safe ASCII characters')
    out = _no_overwrite(target)
    lines = [
        'F5AuditDNS | IP-BASED GSLB CLEANUP CANDIDATES (DRAFT ONLY)',
        '=' * 76,
        f'Device: {hostname or "UNKNOWN"}',
        f'Change ID: {ticket}',
        f'Input IP/endpoints: {len(candidates.ips)}',
        f'Matched pool members: {len(candidates.members)}',
        f'Affected pools: {len({key[:2] for key in candidates.members})}',
        f'Pools empty after PROPOSED removals: {len(candidates.empty_pool_candidates)}',
        f'Unmatched IPs: {len(candidates.unmatched_ips)}',
        '',
        '# ALL TARGETS ARE PENDING. Each approved MEMBER and each approved POOL must',
        '# be reviewed separately; no deletion is authorized by an IP match.',
        '# To approve: edit PENDING -> APPROVED only for reviewed, authorized',
        '# objects, set the correct external CHG ticket, and save as a new file.',
        '# Keep any BLOCKED pool as PENDING until its dependencies are resolved.',
        '# Do not remove the type, pool or member fullPath from the 6 fields.',
        '',
        '# [MEMBERS - ONE APPROVAL LINE PER MATCHED POOL MEMBER]',
    ]
    for key, row in sorted(candidates.members.items()):
        rr, pool, member = key
        endpoint = str(row.get('Destination IP') or '')
        if row.get('Route Domain') not in (None, ''):
            endpoint += '%' + str(row['Route Domain'])
        if row.get('Port') not in (None, ''):
            endpoint += ':' + str(row['Port'])
        notes = candidates.flags.get(key, [])
        lines += [f'# Endpoint: {endpoint} | Pool: {pool} | Notes: {"; ".join(notes) or "verify exact server/VS"}',
                  f'PENDING|MEMBER|{rr}|{pool}|{member}|{ticket}']
    lines += ['', '# [POOLS - WOULD BE EMPTY AFTER ALL PROPOSED MEMBER REMOVALS]']
    for key in sorted(candidates.empty_pool_candidates):
        rr, pool = key
        lines += [f'# {pool}: {_explanation(candidates.pools[key], key, candidates)}',
                  f'PENDING|POOL|{rr}|{pool}||{ticket}']
    lines += ['', '# [UNMATCHED IP/ENDPOINTS - NO GSLB POOL MEMBER FOUND]']
    lines += ['# ' + ip for ip in candidates.unmatched_ips] or ['# None']
    lines += ['', '# NO CONFIGURATION WAS CHANGED. INPUT IPS ARE EVIDENCE, NOT APPROVAL.']
    # The same file must be parseable by parse_approvals(): only PENDING|
    # entries are data, everything else is commentary for operator review.
    manifest = [line if (not line or line.startswith('#') or line.startswith('PENDING|'))
                else '# ' + line for line in lines]
    out.write_text('\n'.join(manifest) + '\n', encoding='utf-8')
    return out


def _approval_key(selection: Selection) -> tuple[str, str, str] | tuple[str, str]:
    return (selection.rr, selection.pool, selection.member) if selection.kind == 'MEMBER' else (selection.rr, selection.pool)


def _not_run(cmd: str) -> str:
    """Ensure a proposed command is unmistakably non-executed text."""
    if not cmd:
        return 'NOT RUN: # Missing command evidence'
    return '\n'.join(s if s.startswith('NOT RUN:') else 'NOT RUN: ' + s
                     for s in cmd.splitlines())


def _safe_member_delete(rr: str, pool: str, members: list[str]) -> str:
    if not safe_object(pool) or not members or any(not safe_member(m) for m in members):
        return 'NOT RUN: # INVALID IDENTIFIER - no command rendered'
    # `members delete { name1 name2 }` is a TMSH command proposal, not shell code.
    return 'NOT RUN: tmsh modify gtm pool ' + rr + ' ' + pool + ' members delete { ' + ' '.join(members) + ' }'


def write_compact_change_plan(audit: 'Audit', target: str | Path, candidates: CandidateSet,
                              approvals: list[Selection] | None = None,
                              *, hostname: str = '', collected_at: str = '') -> Path:
    """Compact 6-phase non-executable TXT grouped by affected pool.

    `approvals=None` is a dry-run draft; even an explicitly approved pool is
    BLOCKED unless member removals, backup and reference checks pass.
    """
    out = _no_overwrite(target)
    approvals = approvals or []
    approved_members = {(_approval_key(x)) for x in approvals if x.approved and x.kind == 'MEMBER'}
    approved_pools = {(_approval_key(x)) for x in approvals if x.approved and x.kind == 'POOL'}
    # Fail closed if the approval file names targets beyond the input IP scope.
    for x in approvals:
        if x.approved and x.ticket.upper() == 'CHG-REPLACE':
            raise ValueError('Replace the CHG-REPLACE placeholder with a real change ID before approval')
        if x.kind == 'MEMBER' and _approval_key(x) not in candidates.members:
            raise ValueError(f'Approval MEMBER not in IP candidate set: {x.rr} {x.pool} {x.member}')
        if x.kind == 'POOL' and _approval_key(x) not in candidates.empty_pool_candidates:
            raise ValueError(f'Approval POOL not empty after IP candidate removals: {x.rr} {x.pool}')
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for key, row in sorted(candidates.members.items()):
        grouped[key[:2]].append(row)
    all_by_pool: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in audit.members:
        all_by_pool[_mkey(row)[:2]].append(row)
    pool_status = {}
    removed = {}
    blocked = {}
    for key, rows in sorted(grouped.items()):
        p = candidates.pools.get(key)
        eligible = []
        why = []
        pool_count = p.get('Member count') if p else None
        inventory_ok = isinstance(pool_count, int) and pool_count == len(all_by_pool[key])
        for row in rows:
            mk = _mkey(row)
            if mk not in approved_members:
                continue
            if not inventory_ok:
                why.append('POOL MEMBER INVENTORY INCOMPLETE: ' + mk[-1])
                continue
            if row.get('Rollback Status') != 'CAPTURED - VERIFY TMSH SYNTAX':
                why.append('MEMBER BACKUP MISSING: ' + mk[-1])
                continue
            if row.get('Mapping') != 'MATCHED':
                why.append('MEMBER MAPPING UNKNOWN: ' + mk[-1])
                continue
            if not safe_member(mk[-1]) or not safe_object(mk[1]):
                why.append('INVALID MEMBER IDENTIFIER: ' + mk[-1])
                continue
            eligible.append(row)
        # IMPORTANT: deleting the final member of a referenced pool can
        # interrupt DNS even if the pool delete itself would be blocked.
        # No automatic unlink workflow is implied by an IP list.
        if inventory_ok and pool_count > 0 and len(eligible) == pool_count and p and (
                p.get('Wide IP Reference') or
                p.get('Reference Confidence') != 'NO STATIC REFS IN COMPLETE SNAPSHOT' or
                candidates.dynamic_reference_uncertain):
            why.append('LAST-MEMBER REMOVAL BLOCKED: pool is referenced by a Wide IP/Last Resort '
                       'or dynamic dependency coverage is uncertain')
            eligible = []
        removed[key] = eligible
        blocked[key] = why
        n = p.get('Member count') if p else None
        inventory_complete = isinstance(n, int) and n == len(all_by_pool[key])
        if not inventory_complete:
            pool_status[key] = ('UNKNOWN', 'POOL MEMBER INVENTORY INCOMPLETE')
        else:
            after = n - len(eligible)
            pool_status[key] = (str(after), 'SIMULATED AFTER APPROVED, REVIEW-READY MEMBER STEPS')

    delete_pools = set()
    pool_blockers = {}
    for key in sorted(candidates.empty_pool_candidates):
        p = candidates.pools[key]
        reasons = []
        if key not in approved_pools:
            reasons.append('SEPARATE POOL APPROVAL PENDING')
        remaining = pool_status.get(key, ('UNKNOWN', ''))[0]
        if remaining != '0':
            reasons.append(f'REMAINING MEMBERS AFTER APPROVED REMOVALS: {remaining}')
        if p.get('Wide IP Reference'):
            reasons.append('WIDE IP / LAST RESORT REFERENCE EXISTS')
        if p.get('Reference Confidence') != 'NO STATIC REFS IN COMPLETE SNAPSHOT' or candidates.dynamic_reference_uncertain:
            reasons.append('TOPOLOGY / DYNAMIC OR INCOMPLETE DEPENDENCY COVERAGE')
        if p.get('Rollback Status') != 'CAPTURED - VERIFY TMSH SYNTAX':
            reasons.append('POOL ROLLBACK NOT CAPTURED')
        if reasons:
            pool_blockers[key] = reasons
        else:
            delete_pools.add(key)

    lines = [
        'F5AuditDNS | COMPACT GSLB CLEANUP (REVIEW ONLY / NOT EXECUTED)',
        '=' * 78,
        f'Device: {hostname or "UNKNOWN"} | Snapshot UTC: {collected_at or "UNKNOWN"}',
        f'Input IPs: {len(candidates.ips)} | Matched members: {len(candidates.members)} | '
        f'Affected pools: {len(grouped)} | Unmatched IPs: {len(candidates.unmatched_ips)}',
        f'Approved member steps passing evidence checks: {sum(map(len, removed.values()))} | '
        f'Pool deletes proposed after gates: {len(delete_pools)}',
        'ALL COMMANDS ARE NOT RUN. No change is authorized or executed by this file.',
        'Review snapshot freshness, DNS resolution, sync/iQuery, LTM and external CHG approvals.',
        '',
        'PHASE 1 | PRECHANGE / VERIFY BACKUP AND CURRENT DEPENDENCIES',
        '-' * 78,
        'NOT RUN: # Confirm approved full UCS and confidential TMSH backup exist,',
        'NOT RUN: # have verified hashes and correspond to this BIG-IP and current config.',
    ]
    for key in sorted(grouped):
        rr, name = key
        p = candidates.pools.get(key, {})
        lines += [_not_run(f'tmsh list gtm pool {rr} {name} all-properties'),
                  _not_run(f'tmsh show gtm pool {rr} {name} detail'),
                  f'# BACKUP {rr.upper()} {name}: {p.get("Rollback Source", "MISSING")} '
                  f'SHA256={p.get("Rollback SHA256", "MISSING")}']
        if p.get('Wide IP Reference'):
            lines.append(f'# WIDE IP REFERENCES: {p["Wide IP Reference"]}')
        lines.append(_not_run(p.get('Check Dynamic References (grep)', 'NOT RUN: # Dynamic links unknown')))

    lines += ['', 'PHASE 2 | REMOVE APPROVED MEMBERS (GROUPED PER POOL)', '-' * 78]
    for key in sorted(grouped):
        rr, name = key
        eligible = removed.get(key, [])
        lines.append(f'# {rr.upper()} {name}: {len(eligible)} ready of {len(grouped[key])} IP-matched members')
        if eligible:
            lines.append(_safe_member_delete(rr, name, sorted(row['Member'] for row in eligible)))
        else:
            lines.append('NOT RUN: # NO APPROVED AND BACKUP-SUPPORTED MEMBER DELETIONS')
        for error in blocked.get(key, []):
            lines.append('# BLOCKED: ' + error)
        pending = len([m for m in grouped[key] if _mkey(m) not in approved_members])
        if pending:
            lines.append(f'# PENDING: {pending} matched members not explicitly approved')
        lines.append(_not_run(f'tmsh list gtm pool {rr} {name} members'))

    lines += ['', 'PHASE 3 | SIMULATE EMPTY POOLS AFTER APPROVED MEMBER REMOVALS', '-' * 78]
    for key in sorted(grouped):
        rr, name = key
        p = candidates.pools.get(key, {})
        n = p.get('Member count')
        remaining, note = pool_status[key]
        lines.append(f'# {rr.upper()} {name}: BEFORE={n if isinstance(n,int) else "UNKNOWN"} '
                     f'REMOVE={len(removed[key])} AFTER={remaining} | {note}')
        if key in candidates.empty_pool_candidates and remaining == '0':
            lines.append('# RESULT: EMPTY AFTER PLANNED REMOVALS - POOL APPROVAL/DEPENDENCIES REQUIRED')
        elif remaining == '0':
            lines.append('# RESULT: EMPTY - CHECK APPROVAL AND REFERENCES')
        else:
            lines.append('# RESULT: KEEP / REVIEW - DO NOT AUTO-DELETE')

    lines += ['', 'PHASE 4 | DELETE EMPTY POOLS (SEPARATELY APPROVED ONLY)', '-' * 78]
    for key in sorted(candidates.empty_pool_candidates):
        rr, name = key
        if key in delete_pools:
            lines.append('# REVIEW-READY: ' + name + ' (re-check all live dependencies first)')
            lines.append(_not_run(f'tmsh delete gtm pool {rr} {name}'))
        else:
            lines.append('# BLOCKED: ' + name + ' | ' + '; '.join(pool_blockers.get(key, ['REVIEW REQUIRED'])))
            lines.append('NOT RUN: # NO POOL DELETE COMMAND EMITTED')
    if not candidates.empty_pool_candidates:
        lines.append('# No pools become empty by removing all IP-matched members.')

    lines += ['', 'PHASE 5 | POSTCHECKS / CHANGE VALIDATION', '-' * 78]
    for key in sorted(grouped):
        rr, name = key
        if key in delete_pools:
            lines.append(_not_run(f'tmsh list gtm pool {rr} {name}'))
            lines.append('# Expected not found ONLY after independently authorized pool deletion')
        else:
            lines.append(_not_run(f'tmsh show gtm pool {rr} {name} detail'))
    lines += ['NOT RUN: # Validate authoritative Wide IP DNS answers, health, failover, peers, iQuery.',
              'NOT RUN: # Save sys config only after approved checks and operator authorization.']

    lines += ['', 'PHASE 6 | ROLLBACK (REVERSE ACTUAL CHANGES, NOT A BLIND SCRIPT)', '-' * 78]
    for key in sorted(delete_pools):
        p = candidates.pools[key]
        lines.append(f'# RESTORE WHOLE POOL {key[1]} (includes original member definitions)')
        lines.append(_not_run(p.get('Recreate pool (Rollback)', '')))
        lines.append(_not_run(f'tmsh list gtm pool {key[0]} {key[1]} all-properties'))
    for key in sorted(grouped):
        if key in delete_pools:
            continue  # Restoring whole pool would already restore its original members.
        rows = removed[key]
        if rows:
            lines.append(f'# RESTORE {len(rows)} MEMBERS IN {key[1]} WITH ORIGINAL TMSH ATTRIBUTES')
        for row in rows:
            lines.append(_not_run(row.get('Recreate pool member (Rollback)', '')))
        if rows:
            lines.append(_not_run(f'tmsh list gtm pool {key[0]} {key[1]} all-properties'))
    lines += ['# No automatic changes were executed. Verify restored ordering, monitors, ratios, states,',
              '# authoritative DNS answers, LTM connectivity, iQuery and peer synchronization.',
              '', 'UNMATCHED INPUT IPs: ' + (', '.join(candidates.unmatched_ips) or 'NONE'),
              'FINAL STATUS: MANUAL REVIEW ONLY / NO CONFIGURATION MODIFIED.']
    out.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return out
