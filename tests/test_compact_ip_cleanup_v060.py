"""Safety and compact-output tests for the v0.6 series; synthetic IPs only."""
from __future__ import annotations

from pathlib import Path

import pytest

from f5auditdns.analyzer import Audit, analyze
from f5auditdns.change_plan import Selection, parse_approvals
from f5auditdns.cli import main
from f5auditdns.collector import Snapshot
from f5auditdns.freedip import FreedIPRecord, load_freed_ips
from f5auditdns.ip_cleanup_plan import (build_ip_candidates, write_candidate_manifest,
                                        write_compact_change_plan)
from f5auditdns.rollback_engine import enrich_rollback
from f5auditdns.tmsh_backup import TmshBackup

ROOT=Path(__file__).resolve().parent.parent
RAW=ROOT/'examples'/'raw_cleanup_simulated'
TM=ROOT/'examples'/'tmsh_backup_SIMULATED'


def populated():
    audit=Audit()
    audit.collection_health = [{'Dataset': k, 'Status': 'OK'}
                               for k in ('gtm_rule', 'gtm_topology', 'gtm_distributed_app')]
    # 15 matching members spread across 3 pools; 35 unmatched IPs.
    groups=(('POOL_A',5,5,''),('POOL_B',8,6,''),('POOL_C',4,4,'A /Common/legacy.example.test [DIRECT]'))
    ips=[]
    counter=10
    for pool,n,marked,refs in groups:
        path='/Common/'+pool
        audit.pools.append({'Type':'A','Pool':path,'Member count':n,
                            'Wide IP Reference':refs,
                            'Reference Confidence': ('DIRECT / LAST RESORT' if refs else 'NO STATIC REFS IN COMPLETE SNAPSHOT'),
                            'Rollback Status':'CAPTURED - VERIFY TMSH SYNTAX',
                            'Rollback Source':'gtm_pool_a.txt','Rollback SHA256':'d'*64,
                            'Recreate pool (Rollback)':f'NOT RUN: tmsh create gtm pool a {path} {{ enabled }}'})
        for j in range(n):
            ip=f'192.0.2.{counter}'
            counter+=1
            name=f'/Common/FS-{pool}:/Common/vs_{j:02d}'
            audit.members.append({'Type':'A','Pool':path,'Member':name,'Destination IP':ip,'Port':443,
                                  'Route Domain':None,'Mapping':'MATCHED',
                                  'Rollback Status':'CAPTURED - VERIFY TMSH SYNTAX',
                                  'Recreate pool member (Rollback)': f'NOT RUN: tmsh modify gtm pool a {path} members add {{ {name} {{ ratio 1 }} }}'})
            if j<marked:
                ips.append(FreedIPRecord(ip,443,None,'test'))
    ips.extend(FreedIPRecord(f'198.51.100.{n}',None,None,'test') for n in range(1,36))
    return audit,ips


def approvals_for(cands):
    sels=[Selection('MEMBER',*key,'CHG-12345',True) for key in cands.members]
    sels.extend(Selection('POOL',*key,'','CHG-12345',True) for key in cands.empty_pool_candidates)
    return sels


def test_50_ips_correlate_15_members_and_two_empty_pools():
    a,ips=populated();c=build_ip_candidates(a,ips)
    assert len(c.ips)==50
    assert len(c.members)==15
    assert len(c.unmatched_ips)==35
    assert len(c.empty_pool_candidates)==2
    assert ('a','/Common/POOL_A') in c.empty_pool_candidates
    assert ('a','/Common/POOL_B') not in c.empty_pool_candidates


def test_draft_manifest_is_editable_and_parseable_without_implicit_approval(tmp_path):
    a,ips=populated();c=build_ip_candidates(a,ips)
    out=write_candidate_manifest(c,tmp_path/'candidates.txt')
    sels=parse_approvals(out)
    assert len(sels)==17 and all(not s.approved for s in sels)
    data=out.read_text(encoding='utf-8')
    assert 'Unmatched IPs: 35' in data and 'CHG-REPLACE' in data
    assert 'BLOCKED: Wide IP / Last Resort reference' in data


def test_compact_pending_only_never_generates_member_delete(tmp_path):
    a,ips=populated();c=build_ip_candidates(a,ips)
    content=write_compact_change_plan(a,tmp_path/'draft.txt',c).read_text(encoding='utf-8')
    assert 'Approved member steps passing evidence checks: 0' in content
    assert 'NO APPROVED AND BACKUP-SUPPORTED MEMBER DELETIONS' in content
    assert 'NOT RUN: tmsh delete gtm pool a /Common/POOL_A' not in content


def test_compact_approved_grouped_and_blocked_referenced_pool(tmp_path):
    a,ips=populated();c=build_ip_candidates(a,ips)
    content=write_compact_change_plan(a,tmp_path/'change.txt',c,approvals_for(c)).read_text(encoding='utf-8')
    assert 'Approved member steps passing evidence checks: 11' in content
    assert content.count('NOT RUN: tmsh modify gtm pool a /Common/POOL_A members delete')==1
    assert content.count('NOT RUN: tmsh modify gtm pool a /Common/POOL_B members delete')==1
    assert 'NOT RUN: tmsh modify gtm pool a /Common/POOL_C members delete' not in content
    assert 'POOL_B: BEFORE=8 REMOVE=6 AFTER=2' in content
    assert 'LAST-MEMBER REMOVAL BLOCKED' in content
    assert 'NOT RUN: tmsh delete gtm pool a /Common/POOL_A' in content
    assert 'NOT RUN: tmsh delete gtm pool a /Common/POOL_C' not in content
    assert 'WIDE IP / LAST RESORT REFERENCE EXISTS' in content
    # Pool A recreation includes its members: no duplicate add after whole-pool restore.
    assert 'RESTORE WHOLE POOL /Common/POOL_A' in content
    assert 'RESTORE 5 MEMBERS IN /Common/POOL_A' not in content
    assert 'RESTORE 6 MEMBERS IN /Common/POOL_B' in content


def test_empty_pool_not_deleted_without_its_own_approval(tmp_path):
    a,ips=populated();c=build_ip_candidates(a,ips)
    only_members=[s for s in approvals_for(c) if s.kind=='MEMBER']
    content=write_compact_change_plan(a,tmp_path/'plan.txt',c,only_members).read_text(encoding='utf-8')
    assert 'SEPARATE POOL APPROVAL PENDING' in content
    assert 'NOT RUN: tmsh delete gtm pool a /Common/POOL_A' not in content


def test_member_removal_blocked_if_rollback_missing(tmp_path):
    a,ips=populated();a.members[0]['Rollback Status']='ROLLBACK INCOMPLETE'
    c=build_ip_candidates(a,ips)
    content=write_compact_change_plan(a,tmp_path/'plan.txt',c,approvals_for(c)).read_text(encoding='utf-8')
    assert 'MEMBER BACKUP MISSING' in content
    assert 'POOL_A: BEFORE=5 REMOVE=4 AFTER=1' in content
    assert 'NOT RUN: tmsh delete gtm pool a /Common/POOL_A' not in content


def test_incomplete_member_inventory_prevents_empty_pool_and_member_commands(tmp_path):
    a,ips=populated()
    a.pools[0]['Member count']=None
    c=build_ip_candidates(a,ips)
    assert ('a','/Common/POOL_A') not in c.empty_pool_candidates
    content=write_compact_change_plan(a,tmp_path/'plan.txt',c,approvals_for(c)).read_text(encoding='utf-8')
    assert 'POOL MEMBER INVENTORY INCOMPLETE' in content
    assert 'POOL_A: BEFORE=UNKNOWN REMOVE=0 AFTER=UNKNOWN' in content


def test_out_of_scope_or_placeholder_approval_rejected(tmp_path):
    a,ips=populated();c=build_ip_candidates(a,ips)
    extra=[Selection('MEMBER','a','/Common/POOL_Z','/Common/FS:/Common/V','CHG-12345',True)]
    with pytest.raises(ValueError,match='not in IP candidate'):
        write_compact_change_plan(a,tmp_path/'plan.txt',c,extra)
    with pytest.raises(ValueError,match='CHG-REPLACE'):
        write_compact_change_plan(a,tmp_path/'plan.txt',c,[Selection('MEMBER',*next(iter(c.members)),'CHG-REPLACE',True)])


def test_real_fixture_cli_generates_candidate_and_compact_without_approval(tmp_path):
    ips=ROOT/'examples'/'decommissioned_ips_SIMULATED.txt'
    filename=tmp_path/'candidate.txt';out=tmp_path/'procedure.txt';xlsx=tmp_path/'report.xlsx'
    rc=main(['analyze','--from-raw',str(RAW),'--tmsh-backup-dir',str(TM),
             '--ip-file',str(ips),'--candidates-txt',str(filename),
             '--procedure-txt',str(out),'-o',str(xlsx)])
    assert rc==0 and filename.exists() and out.exists() and xlsx.exists()
    assert all(not x.approved for x in parse_approvals(filename))
    content=out.read_text(encoding='utf-8')
    assert 'Input IPs: 3' in content
    assert 'Approved member steps passing evidence checks: 0' in content


def test_ip_only_shared_pool_members_are_distinct_and_not_approved(tmp_path):
    a,ips=populated()
    a.members[0]['Destination IP']=a.members[1]['Destination IP']
    match_ip=a.members[0]['Destination IP']
    c=build_ip_candidates(a,[FreedIPRecord(match_ip,None,None,'list.txt')])
    assert len(c.members)==2
    assert all('SHARED ENDPOINT' in ' '.join(n) for n in c.flags.values())
    assert all(not s.approved for s in parse_approvals(write_candidate_manifest(c,tmp_path/'m.txt')))


def test_reject_existing_outputs_and_reject_search_only_cleanup(tmp_path):
    a,ips=populated();c=build_ip_candidates(a,ips)
    dest=tmp_path/'out.txt';dest.write_text('OLD')
    with pytest.raises(ValueError,match='overwrite'):
        write_candidate_manifest(c,dest)
    assert dest.read_text()=='OLD'
    ip_file=tmp_path/'ips.txt';ip_file.write_text('192.0.2.20')
    assert main(['analyze','--from-raw',str(RAW),'--ip-file',str(ip_file),
                 '--search-only','-o',str(tmp_path/'a.xlsx')]) != 0


def test_route_domain_specific_endpoint_is_strict():
    a,ips=populated()
    a.members[0]['Route Domain']=20
    explicit=[FreedIPRecord(a.members[0]['Destination IP'],443,19,'src')]
    result=build_ip_candidates(a,explicit)
    assert not result.members and result.unmatched_ips
    explicit=[FreedIPRecord(a.members[0]['Destination IP'],443,20,'src')]
    assert len(build_ip_candidates(a,explicit).members)==1


def test_unresolved_server_virtual_member_is_not_auto_candidate():
    a,ips=populated()
    a.members[0]['Mapping']='UNRESOLVED'
    result=build_ip_candidates(a,[ips[0]])
    assert not result.members
    assert result.unmatched_ips==[ips[0].endpoint]


def test_approval_file_round_trip_compact_with_real_change_id(tmp_path):
    a,ips=populated();c=build_ip_candidates(a,ips)
    draft=write_candidate_manifest(c,tmp_path/'draft.txt',ticket='CHG-2026-555')
    # Explicit operator simulation: PENDING -> APPROVED for every candidate.
    reviewed=tmp_path/'reviewed.txt'
    reviewed.write_text(draft.read_text(encoding='utf-8').replace('PENDING|','APPROVED|'),encoding='utf-8')
    selections=parse_approvals(reviewed)
    assert all(x.approved for x in selections)
    text=write_compact_change_plan(a,tmp_path/'result.txt',c,selections).read_text(encoding='utf-8')
    assert 'Approved member steps passing evidence checks: 11' in text
    assert text.count('NOT RUN: tmsh delete gtm pool a /Common/POOL_A') == 1


def test_cli_file_alias_generates_compact_candidates_and_blocks_path_collision(tmp_path):
    ip_file=ROOT/'examples'/'decommissioned_ips_SIMULATED.txt'
    target=tmp_path/'draft.txt'
    args=['analyze','--from-raw',str(RAW),'--file',str(ip_file),
          '--candidates-txt',str(target),'--procedure-txt',str(target),
          '-o',str(tmp_path/'r.xlsx')]
    assert main(args)==1
    assert not target.exists()
    args[args.index(str(target),args.index('--procedure-txt'))]=str(tmp_path/'p.txt')
    assert main(args)==0
    assert target.exists()



def test_unknown_topology_blocks_last_member_and_pool_delete(tmp_path):
    a,ips=populated()
    a.collection_health = [x for x in a.collection_health if x['Dataset'] != 'gtm_topology']
    c=build_ip_candidates(a,ips)
    assert c.dynamic_reference_uncertain
    output=write_compact_change_plan(a,tmp_path/'plan.txt',c,approvals_for(c)).read_text(encoding='utf-8')
    assert 'TOPOLOGY / DYNAMIC OR INCOMPLETE DEPENDENCY COVERAGE' in output
    assert 'NOT RUN: tmsh delete gtm pool a /Common/POOL_A' not in output
    assert 'NOT RUN: tmsh modify gtm pool a /Common/POOL_A members delete' not in output


def test_existing_topology_records_require_manual_review(tmp_path):
    a,ips=populated()
    a.auxiliary.append({'Dataset':'gtm_topology','Object':'/Common/topology1'})
    c=build_ip_candidates(a,ips)
    assert c.dynamic_reference_uncertain
    contents=write_candidate_manifest(c,tmp_path/'draft.txt').read_text(encoding='utf-8')
    assert 'Topology/iRules or incomplete dynamic reference coverage' in contents
