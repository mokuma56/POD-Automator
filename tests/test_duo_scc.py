"""DUO-SCC card: scope, ownership guard, keys-file rules, and log masking (no network)."""
import json
import os
import sqlite3
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import duo_scc  # noqa: E402


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "pod_state.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE pods (pod_id TEXT, scc_org TEXT, run_addons TEXT)")
    c.executemany("INSERT INTO pods VALUES (?,?,?)", [
        ("POD-18", "cisco-pseudoco-510--t90nv3.app.us.cdo.cisco.com", ""),
        ("POD-17", "cisco-pseudoco-502--abc.app.us.cdo.cisco.com", "duo"),
        ("POD-9", "", ""),
    ])
    c.commit()
    c.close()
    return str(p)


@pytest.fixture
def orgdir(tmp_path, monkeypatch):
    d = tmp_path / "duo"
    d.mkdir()
    monkeypatch.setattr(duo_scc, "ORG_DIR", d)
    return d


def _write(d, org, data, mode=0o600):
    p = d / f"{org}.json"
    p.write_text(json.dumps(data))
    os.chmod(p, mode)
    return p


def test_org_for_pod(db):
    assert duo_scc.org_for_pod("POD-18", db) == "510"
    with pytest.raises(LookupError):
        duo_scc.org_for_pod("POD-9", db)
    with pytest.raises(LookupError):
        duo_scc.org_for_pod("POD-99", db)


def test_duo_card_conflict_on_run_addons_and_running_duo(db):
    assert duo_scc.duo_card_conflict("POD-18", db) == ""          # no duo_steps table at all is fine
    assert "duo card selected" in duo_scc.duo_card_conflict("POD-17", db)
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE duo_steps (pod_id TEXT, step_name TEXT, status TEXT)")
    c.execute("INSERT INTO duo_steps VALUES ('POD-18','ad_sync','running')")
    c.commit()
    c.close()
    assert "running" in duo_scc.duo_card_conflict("POD-18", db)


def test_load_org_requires_600_and_keys(orgdir):
    with pytest.raises(FileNotFoundError):
        duo_scc.load_org("510")
    _write(orgdir, "510", {"admin_api": {"ikey": "i", "skey": "s", "host": "h"}}, mode=0o644)
    with pytest.raises(PermissionError):
        duo_scc.load_org("510")
    _write(orgdir, "510", {"admin_api": {}})
    with pytest.raises(ValueError):
        duo_scc.load_org("510")
    _write(orgdir, "510", {"admin_api": {"ikey": "i", "skey": "s", "host": "h"}})
    assert duo_scc.load_org("510")["org"] == "510"
    with pytest.raises(ValueError):
        duo_scc.org_file("../x")


def test_owns_pod_only_when_bound_here(db, orgdir):
    assert duo_scc.owns_pod("POD-18", db) == ""                    # no keys file
    _write(orgdir, "510", {"admin_api": {"skey": "s"}, "bound_pod": "POD-3"})
    assert duo_scc.owns_pod("POD-18", db) == ""                    # bound elsewhere
    duo_scc.save_org_field("510", bound_pod="POD-18")
    assert "POD-18" in duo_scc.owns_pod("POD-18", db)
    assert oct(os.stat(orgdir / "510.json").st_mode & 0o777) == "0o600"   # save keeps the mode
    assert duo_scc.owns_pod("POD-9", db) == ""                     # unresolvable org never blocks


def test_step_results_never_hold_integration_keys(db):
    duo_scc.ensure_table(db)
    duo_scc.step_set("POD-18", "ad_connect", "completed", "Connected (ikey=DIABCDEFGHIJKLMNOPQR)", db)
    row = duo_scc.get_steps("POD-18", db)["ad_connect"]
    assert "DIABCDEFGHIJKLMNOPQR" not in row["result"] and "DI…" in row["result"]
    assert row["completed_at"] and row["started_at"] is None
    duo_scc.reset_steps("POD-18", db)
    assert duo_scc.get_steps("POD-18", db) == {}


def test_step_order_matches_the_duo_card_shape():
    assert duo_scc.DUO_SCC_STEPS[:5] == ["scope_check", "admin_access", "release_prev", "ad_connect", "ad_sync"]
    assert duo_scc.DUO_SCC_STEPS[-2:] == ["verify", "proxy_cleanup"]
    assert "proxy_cleanup" in duo_scc.SOFT_STEPS
    assert set(duo_scc.SSO_STEPS) <= set(duo_scc.DUO_SCC_STEPS)
    assert not duo_scc.NOT_BUILT
    assert all(s in duo_scc.DUO_SCC_LABELS for s in duo_scc.DUO_SCC_STEPS)


def test_org_ctx_row_and_save(tmp_path, monkeypatch):
    monkeypatch.setattr(duo_scc, "ORG_DIR", tmp_path)
    f = tmp_path / "510.json"
    f.write_text(json.dumps({"org": "510", "admin_api": {"ikey": "DIABCDEFGHIJKLMNOPQR", "skey": "s", "host": "api-x"},
                             "admin_host": "admin-x", "enterprise_id": "e", "sa_org_id": "8383155"}))
    os.chmod(f, 0o600)
    ctx = duo_scc.OrgCtx("POD-18", "510", duo_scc.load_org("510"))
    row = ctx.row
    assert row["duo_admin_host"] == "admin-x" and row["duo_host"] == "api-x" and row["sa_org_id"] == "8383155"
    assert row["idac_url"] == "" and row["sa_scim_token"] == ""
    ctx.save(sa_scim_token="tok")
    assert ctx.row["sa_scim_token"] == "tok" and json.loads(f.read_text())["sa_scim_token"] == "tok"
    assert stat.S_IMODE(f.stat().st_mode) == 0o600


def test_org_mode_is_per_pod_and_per_thread(tmp_path):
    import threading
    import duo_automation as da

    class Fake:
        pod_id = "POD-18"
        row = {"duo_admin_host": "admin-x"}
    db = str(tmp_path / "x.db")
    assert da._oc_for("POD-18", {"duo_admin_host": "stale"}) == {"duo_admin_host": "stale"}
    with da.org_mode(Fake()):
        assert da._oc_for("POD-18", {"duo_admin_host": "stale"}) == {"duo_admin_host": "admin-x"}
        assert da._oc_for("POD-17", {"duo_admin_host": "stale"}) == {"duo_admin_host": "stale"}
        assert da._duo_scc_owner("POD-18", db) == ""          # DUO-SCC may write its own POD
        seen = []
        t = threading.Thread(target=lambda: seen.append(da._org_mode("POD-18")))
        t.start(); t.join()
        assert seen == [None]                                  # another thread (a duo card) is untouched
    assert da._org_mode("POD-18") is None


def test_cfg_cloud_api_host_decides_release():
    ours = "[cloud]\nikey=x\nskey=y\napi_host=API-ba5aec56.duosecurity.com\n\n[sso]\nrikey=z\n"
    other = "[sso]\napi_host=api-ba5aec56.duosecurity.com\n[cloud]\napi_host=api-other.duosecurity.com\n"
    assert duo_scc.cfg_cloud_api_host(ours) == "api-ba5aec56.duosecurity.com"
    assert duo_scc.cfg_cloud_api_host(other) == "api-other.duosecurity.com"   # [sso] host never counts
    assert duo_scc.cfg_cloud_api_host("; released by DUO-SCC\n") == ""
    assert duo_scc.cfg_cloud_api_host("") == ""


def test_sso_enrollment_command_parser():
    import base64
    import duo_automation as da
    code = base64.b64encode(b"x" * 216).decode()          # 288 chars, like Duo's
    exe = r"C:\Program Files\Duo Security Authentication Proxy\bin\authproxy_update_sso_enrollment_code.exe"
    cmd = f'"{exe}" {code[:100]}\n{code[100:]} & net stop DuoAuthProxy & net start DuoAuthProxy'
    assert da.parse_sso_enrollment_command(cmd) == (exe, code)       # 2026-12 cmd.exe form, wrapped
    assert da.parse_sso_enrollment_command(f'"{exe}" "{code}"') == (exe, code)
    assert da.parse_sso_enrollment_command(f'"{exe}" abc&def') == (exe, "abc")
    assert da.sso_enrollment_code_looks_valid(code) and not da.sso_enrollment_code_looks_valid("abc")
    assert da.parse_sso_enrollment_command("no exe here")[0] == ""


def test_proxy_section_errors_sees_broken_sso():
    tool = ("...\nSUMMARY\nThe following sections have problems:\nSection [sso]:\n  [error] cannot reach Duo SSO\n"
            "Section [ad_client]:\n  [error] irrelevant\n")
    assert duo_scc.proxy_section_errors(tool, "") == ["sso"]
    old_401 = "Invalid signature in request credentials\nCloudSSO Connector Module\nsubscribed ok\n"
    assert duo_scc.proxy_section_errors("", old_401) == []           # before the last start: history
    new_401 = "CloudSSO Connector Module\nError: 401 Invalid signature in request credentials\n"
    assert duo_scc.proxy_section_errors("", new_401) == ["sso"]
    assert duo_scc.proxy_section_errors("SUMMARY\nNo issues found\n", "") == []


def test_dead_proxy_ids_only_with_a_connected_record():
    rows = [("PRA", "Authentication Proxy 1 Not connected to Duo Active Directory 6.5.1"),
            ("PRB", "Authentication Proxy 1 Connected to Duo Active Directory 6.5.1"),
            ("PRC", "Authentication Proxy (2) Not connected to Duo Unassigned Unknown")]
    assert duo_scc.dead_proxy_ids(rows) == ["PRA", "PRC"]
    # Ours is down (or the page rendered no status): delete nothing.
    assert duo_scc.dead_proxy_ids([r for r in rows if r[0] != "PRB"]) == []
    assert duo_scc.dead_proxy_ids([("PRX", "Authentication Proxy")]) == []
    assert duo_scc.dead_proxy_ids([]) == []


def test_cleanup_skips_unless_verify_passed_in_this_run(monkeypatch, tmp_path):
    db = str(tmp_path / "s.db")
    called = []
    monkeypatch.setattr(duo_scc, "prune_dead_proxies", lambda page, log: called.append(1) or (True, "x"))
    monkeypatch.setattr(duo_scc, "duo_card_conflict", lambda pod, db: "")
    monkeypatch.setattr(duo_scc, "org_for_pod", lambda pod, db: "510")
    monkeypatch.setattr(duo_scc, "load_org", lambda org: {"org": org, "sa_org_id": "1", "admin_api": {}})
    import duo_automation as da
    monkeypatch.setattr(da, "winrm_sweep_stale", lambda pod, log: None)
    ok, _ = duo_scc.run_card("POD-18", db, from_step=duo_scc.DUO_SCC_STEPS.index("proxy_cleanup"), log=lambda s: None)
    assert not called
    assert duo_scc.get_steps("POD-18", db)["proxy_cleanup"]["status"] == "skipped"


def test_foreign_binding_and_connected_count():
    on = ("PRB", "Authentication Proxy 1 Connected to Duo Active Directory")
    off = ("PRA", "Authentication Proxy Not connected to Duo Unassigned")
    assert duo_scc.connected_count([on, off, on]) == 2
    assert duo_scc.foreign_binding("", [on, off])          # no local binding but Duo is in use: refuse
    assert duo_scc.foreign_binding("POD-18", [on]) == ""   # this Mac bound it: normal release path
    assert duo_scc.foreign_binding("", [off]) == ""        # nothing connected: first bind is fine
    assert duo_scc.foreign_binding("", []) == ""


def test_ad_source_state():
    # an AD auth source link -> ok
    assert duo_scc.ad_source_state("/sso/authsources/DIABC", "Authentication Sources") == "ok"
    # the tab rendered with no AD source (fresh org) -> none: release_prev may skip on a first bind
    assert duo_scc.ad_source_state(None, "Single Sign-On\nAuthentication Sources\nAdd source") == "none"
    # the page did not render -> unknown: never treated as "no binding"
    assert duo_scc.ad_source_state(None, "") == "unknown"
    assert duo_scc.ad_source_state("/somewhere/else", "Loading…") == "unknown"


class _SlowListPage:
    """Duo SSO page whose tab label is there at once but whose AD link appears only on the 4th look."""
    def __init__(self, appear_on=4):
        self.looks, self.appear_on, self.url = 0, appear_on, "https://admin-x.duosecurity.com/sso"
    def goto(self, *a, **k): pass
    def wait_for_timeout(self, ms): pass
    def evaluate(self, js):
        if "innerText" in js and "querySelectorAll('a')" not in js:
            return "Single Sign-On\nAuthentication Sources"
        self.looks += 1
        return "/sso/authsources/DIX" if self.looks >= self.appear_on else None


def test_slow_ad_list_is_not_read_as_no_source():
    assert duo_scc._ad_source_path(_SlowListPage(appear_on=4), "admin-x.duosecurity.com") == "/sso/authsources/DIX"


def test_ad_list_that_never_shows_is_no_source():
    import pytest
    with pytest.raises(duo_scc.NoAdSource):
        duo_scc._ad_source_path(_SlowListPage(appear_on=999), "admin-x.duosecurity.com")
