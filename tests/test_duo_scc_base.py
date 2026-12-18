import json, os, stat
import pytest
import duo_scc as ds
import duo_scc_base as base

KEYS = {"ikey": "DI" + "A" * 18, "skey": "s" * 40, "host": "api-x.duosecurity.com"}


@pytest.fixture
def orgdir(tmp_path, monkeypatch):
    d = tmp_path / "duo"
    monkeypatch.setattr(ds, "ORG_DIR", d)
    return d


def test_record_fields_match_base_set_and_no_binding():
    rec = base.build_record("540", KEYS, "admin-x.duosecurity.com", "", "e")
    assert tuple(rec) == base.BASE_FIELDS
    assert set(rec["admin_api"]) == {"ikey", "skey", "host"}
    assert not any(k.startswith("bound") for k in rec)


def test_record_refuses_incomplete_keys():
    with pytest.raises(ValueError):
        base.build_record("540", {**KEYS, "skey": ""}, "a", "", "e")


def test_write_new_is_600_and_loadable(orgdir):
    p = base.write_new("540", base.build_record("540", KEYS, "admin-x.duosecurity.com", "", "e"))
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert ds.load_org("540")["admin_api"]["skey"] == KEYS["skey"]


def test_write_new_never_overwrites(orgdir):
    base.write_new("540", base.build_record("540", KEYS, "h", "", "e"))
    with pytest.raises(FileExistsError):
        base.write_new("540", base.build_record("540", KEYS, "h2", "", "e"))


def test_other_hosts_skips_own_org(orgdir):
    base.write_new("510", base.build_record("510", KEYS, "admin-a.duosecurity.com", "", "e"))
    base.write_new("540", base.build_record("540", {**KEYS, "host": "api-b"}, "admin-b.duosecurity.com", "", "e"))
    h = base.other_hosts("540")
    assert h["admin-a.duosecurity.com"] == "510" and "admin-b.duosecurity.com" not in h


def test_precheck_refuses_existing_file(orgdir):
    base.write_new("540", base.build_record("540", KEYS, "h", "", "e"))
    with pytest.raises(FileExistsError):
        base.precheck("540")
