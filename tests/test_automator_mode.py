"""automator_mode: which PODs leave iDAC for the automator (no network, no real ~/.one_lab_automator)."""
import json
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import automator_mode as am  # noqa: E402
import automator_sso  # noqa: E402
import duo_scc  # noqa: E402


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "pod_state.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE pods (pod_id TEXT, scc_org TEXT, run_addons TEXT)")
    c.executemany("INSERT INTO pods VALUES (?,?,?)", [
        ("POD-18", "cisco-pseudoco-510--t90nv3.app.us.cdo.cisco.com", ""),
        ("POD-60", "cisco-pseudoco-5001--x.app.us.cdo.cisco.com", ""),
        ("POD-61", "cisco-pseudoco-777--x.app.us.cdo.cisco.com", ""),
        ("POD-45", "cisco-pseudoco-510--x.app.us.cdo.cisco.com", ""),
        ("POD-9", "", ""),
    ])
    c.commit()
    c.close()
    return str(p)


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A fake automator folder: key + envs for 510 and 5001; a Duo file for 510 only."""
    h = tmp_path / "auto"
    (h / "duo").mkdir(parents=True)
    (h / "idp.key").write_text("x")
    (h / "envs.json").write_text(json.dumps({"510": "env-510", "5001": "env-5001"}))
    (h / "duo" / "510.json").write_text(json.dumps({"enterprise_id": "ent-510"}))
    cache = tmp_path / "orgs.json"
    cache.write_text(json.dumps({"5001": "ent-5001"}))
    monkeypatch.setattr(automator_sso, "KEY", h / "idp.key")
    monkeypatch.setattr(automator_sso, "ENVS", h / "envs.json")
    monkeypatch.setattr(am, "DUO_DIR", h / "duo")
    monkeypatch.setattr(am, "ONBOARD_ORGS", cache)
    monkeypatch.setattr(am, "in_container", lambda: False)
    return h


def test_org_with_duo_file(db, home):
    m = am.for_pod("POD-18", db)
    assert (m.org, m.env, m.enterprise_id, m.has_duo) == ("510", "env-510", "ent-510", True)
    assert m.oc() == {"enterprise_id": "ent-510"}


def test_org_without_duo_file_still_automator_for_scc(db, home):
    m = am.for_pod("POD-60", db)
    assert (m.org, m.has_duo, m.enterprise_id) == ("5001", False, "ent-5001")


def test_org_not_onboarded_stays_idac(db, home):
    assert am.for_pod("POD-61", db) is None


def test_pod45_never(db, home):
    assert am.for_pod("POD-45", db) is None


def test_no_org_or_unknown_pod(db, home):
    assert am.for_pod("POD-9", db) is None
    assert am.for_pod("POD-99", db) is None


def test_no_key_on_this_mac_stays_idac(db, home):
    (home / "idp.key").unlink()
    assert am.for_pod("POD-18", db) is None


def test_bad_envs_file_stays_idac(db, home):
    (home / "envs.json").write_text("{not json")
    assert am.for_pod("POD-18", db) is None


def test_container_never_opens_db(home, monkeypatch):
    monkeypatch.setattr(am, "in_container", lambda: True)
    monkeypatch.setattr(am, "org_for_pod", lambda *a: pytest.fail("opened the DB in a container"))
    assert am.for_pod("POD-18", "/nonexistent") is None


def test_enterprise_id_missing_everywhere(db, home, tmp_path, monkeypatch):
    monkeypatch.setattr(am, "ONBOARD_ORGS", tmp_path / "none.json")
    assert am.for_pod("POD-60", db).enterprise_id == ""


def test_duo_scc_uses_the_same_rule(db):
    assert duo_scc.org_for_pod("POD-18", db) == am.org_for_pod("POD-18", db) == "510"
    with pytest.raises(LookupError):
        duo_scc.org_for_pod("POD-9", db)
