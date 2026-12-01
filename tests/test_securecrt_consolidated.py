"""Tests for SecureCRT consolidated TMSH backups (synthetic data only)."""
from pathlib import Path

import pytest

from f5auditdns.tmsh_backup import TmshBackup


def _write_views(path: Path, *, mismatch: bool = False) -> None:
    source = (
        "gtm pool a Common/test_pool {\n"
        "    members {\n"
        "        Common/dns01:Common/vs01 {\n"
        "            member-order 0\n"
        "        }\n"
        "    }\n"
        "}\n"
        "gtm server Common/dns01 {\n"
        "    datacenter Common/dc01\n"
        "}\n"
    )
    (path / "gtm_full_config.txt").write_text(source, encoding="utf-8")
    (path / "gtm_config.txt").write_text(source, encoding="utf-8")
    compact = (
        "gtm pool a Common/test_pool { members { Common/dns01:Common/vs01 { member-order 0 } } }\n"
        "gtm server Common/dns01 { datacenter Common/dc01 }\n"
    )
    if mismatch:
        compact = compact.replace("Common/dns01 { datacenter", "Common/different { datacenter")
    (path / "gtm_one_line.txt").write_text(compact, encoding="utf-8")


def test_consolidated_views_are_not_duplicate_objects(tmp_path):
    _write_views(tmp_path)
    backup = TmshBackup(tmp_path)
    assert len(backup.blocks) == 2
    pool = backup.get("pool", "a", "/Common/test_pool")
    assert pool is not None
    assert pool.source == "gtm_full_config.txt"
    assert pool.definition.startswith("gtm pool a /Common/test_pool")
    assert backup.get("server", "", "/Common/dns01")
    assert not any("AMBIGUOUS DUPLICATE" in x for x in backup.warnings)


def test_mismatched_capture_views_fail_closed(tmp_path):
    _write_views(tmp_path, mismatch=True)
    with pytest.raises(ValueError, match="disagree"):
        TmshBackup(tmp_path)


def test_legacy_per_object_backup_still_supported(tmp_path):
    (tmp_path / "gtm_pool_a.txt").write_text(
        "gtm pool a /Common/test_pool { members none }\n", encoding="utf-8"
    )
    backup = TmshBackup(tmp_path)
    assert backup.get("pool", "a", "/Common/test_pool")
