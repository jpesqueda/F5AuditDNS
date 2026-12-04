"""Regression tests for DEC0: SecureCRT members and --ip-file highlights.

No production names, addresses, or backups are committed.
"""
from f5auditdns.tmsh_backup import TmshBackup
from f5auditdns.search import load_search_terms, matching_columns, make_term


def test_securecrt_member_original_slashes_resolve_rest_fullpath(tmp_path):
    (tmp_path / "gtm_full_config.txt").write_text(
        "gtm pool a Common/demo_pool {\n"
        "    members {\n"
        "        Common/dns01:Common/vs01 {\n"
        "            ratio 7\n"
        "            member-order 0\n"
        "        }\n"
        "    }\n"
        "}\n", encoding="utf-8"
    )
    backup = TmshBackup(tmp_path)
    result = backup.restore(
        "pool", "a", "/Common/demo_pool",
        member="/Common/dns01:/Common/vs01"
    )
    assert result.status == "CAPTURED - VERIFY TMSH SYNTAX"
    assert "ratio 7" in result.command
    assert "members add" in result.command
    assert result.source == "gtm_full_config.txt"


def test_deco_file_can_be_loaded_as_highlight_search(tmp_path):
    path = tmp_path / "IPs_To_Delete.txt"
    path.write_text("192.0.2.101\n198.51.100.7\n", encoding="utf-8")
    found = load_search_terms(files=[path])
    assert {t.ip for t in found} == {"192.0.2.101", "198.51.100.7"}


def test_member_different_server_does_not_match(tmp_path):
    (tmp_path / "gtm_full_config.txt").write_text(
        "gtm pool a Common/demo_pool {\n"
        "    members {\n"
        "        Common/dns01:Common/vs01 { ratio 1 }\n"
        "    }\n"
        "}\n", encoding="utf-8"
    )
    backup = TmshBackup(tmp_path)
    result = backup.restore(
        "pool", "a", "/Common/demo_pool",
        member="/Common/dns02:/Common/vs01"
    )
    assert result.status == "ROLLBACK INCOMPLETE"


def test_ip_embedded_in_gtm_pool_member_is_highlighted():
    term = make_term("192.0.2.101")
    row = {"Member": "/Common/192.0.2.101:/Common/192.0.2.101",
           "Pool": "/Common/testpool"}
    assert "Member" in matching_columns(row, term)


def test_ip_prefix_does_not_highlight_wrong_member():
    term = make_term("192.0.2.10")
    row = {"Member": "/Common/192.0.2.101:/Common/192.0.2.101"}
    assert not matching_columns(row, term)
