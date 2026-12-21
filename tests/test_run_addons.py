"""Run-mode add-ons: the dropdown values the dashboard accepts and refuses."""
import pytest

import dashboard as d


def test_clean_addons_orders_and_filters():
    assert d._clean_addons(["ise", "duoscc"]) == ["duoscc", "ise"]
    assert d._clean_addons(["ise", "bogus", "duo"]) == ["duo", "ise"]
    assert d._clean_addons([]) == [] and d._clean_addons(None) == []


def test_duo_and_duoscc_never_together():
    with pytest.raises(ValueError):
        d._clean_addons(["duo", "duoscc"])


def test_every_dropdown_value_is_accepted():
    html = d.DASHBOARD_HTML
    for v in ("duo", "ise", "duo,ise", "duoscc", "duoscc,ise"):
        assert f'value="{v}"' in html
        assert d._clean_addons(v.split(",")) == v.split(",")


def test_preflight_treats_duoscc_like_duo(monkeypatch):
    seen = {}
    def fake_probe(pod_id, targets):
        seen["labels"] = {t[0] for t in targets}
        return {t[0]: "" for t in targets}, ""
    monkeypatch.setattr(d, "_preflight_probe", fake_probe)
    monkeypatch.setattr(d, "_dashboard_fav_check", lambda *a, **k: ("ok", ""))
    d._preflight_gate("POD-X", ["duoscc"], log_fn=lambda m: None)
    assert {"AD1 WinRM", "AD1 LDAP"} <= seen["labels"]


def test_duoscc_summary_drives_the_duo_dot():
    import duo_scc
    want = list(duo_scc.DUO_SCC_STEPS)
    allok = {k: ("completed", "ok") for k in want}
    allok["release_prev"] = ("skipped", "nothing to release")
    s = d._duoscc_summary(allok, want)
    assert s["duo_configured"] == "yes" and s["duo_done"] == len(want) and not s["duo_failed"]
    part = dict(allok, sso_test=("failed", "Invalid credentials"))
    s = d._duoscc_summary(part, want)
    assert s["duo_configured"] == "" and s["duo_failed"] and s["duo_done"] == len(want) - 1
    s = d._duoscc_summary({"scope_check": ("completed", "ok")}, want)
    assert s["duo_configured"] == "" and s["duo_done"] == 1 and not s["duo_failed"]


class _Mode:
    def __init__(self, org, has_duo):
        self.org, self.has_duo = org, has_duo


def test_duo_card_refused_on_one_lab_org_with_duo_scc(monkeypatch):
    import automator_mode
    monkeypatch.setattr(automator_mode, "for_pod", lambda pod, db, log=None: _Mode("510", True))
    why = d._one_lab_duo_conflict("POD-18", ["duo", "ise"])
    assert "PseudoCo-510" in why and "DUO-SCC" in why
    assert d._one_lab_duo_conflict("POD-18", ["duoscc", "ise"]) == ""
    assert d._one_lab_duo_conflict("POD-18", ["ise"]) == ""


def test_duo_card_allowed_without_duo_scc_keys_or_off_one_lab(monkeypatch):
    import automator_mode
    monkeypatch.setattr(automator_mode, "for_pod", lambda pod, db, log=None: _Mode("5001", False))
    assert d._one_lab_duo_conflict("POD-60", ["duo"]) == ""
    monkeypatch.setattr(automator_mode, "for_pod", lambda pod, db, log=None: None)
    assert d._one_lab_duo_conflict("POD-45", ["duo"]) == ""


def test_run_addons_endpoint_returns_the_reason(monkeypatch):
    import automator_mode
    monkeypatch.setattr(automator_mode, "for_pod", lambda pod, db, log=None: _Mode("510", True))
    r = d.app.test_client().post("/api/pods/POD-18/run-addons", json={"addons": ["duo"]})
    assert r.status_code == 409 and "DUO-SCC" in r.get_json()["message"]


@pytest.fixture
def tmpdb(tmp_path, monkeypatch):
    import sqlite3
    p = tmp_path / "p.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE pods (pod_id TEXT, run_addons TEXT, scc_org TEXT)")
    c.execute("INSERT INTO pods VALUES ('POD-1', '', '')")
    c.commit(); c.close()
    def _db():
        conn = sqlite3.connect(p); conn.row_factory = sqlite3.Row; return conn
    monkeypatch.setattr(d, "_db", _db)
    return p


def _full_run(monkeypatch, scc_org, load_ok=True):
    import duo_scc
    monkeypatch.setattr(d, "_pod_scc_org", lambda pod: scc_org)
    monkeypatch.setattr(duo_scc, "duo_card_conflict", lambda pod, db: "")
    monkeypatch.setattr(duo_scc, "org_for_pod", lambda pod, db: "510")
    def load(org):
        if not load_ok:
            raise FileNotFoundError("no DUO-SCC keys")
        return {}
    monkeypatch.setattr(duo_scc, "load_org", load)
    monkeypatch.setattr(d, "_preflight_gate", lambda *a, **k: (False, "preflight stop"))
    monkeypatch.setattr(d, "_preflight_remember", lambda *a, **k: None)
    return d.app.test_client().post("/api/run-pod-full/POD-1", json={"addons": ["duoscc", "ise"]}).get_json()


def test_fresh_pod_without_scc_org_may_ask_for_duoscc(monkeypatch, tmpdb):
    r = _full_run(monkeypatch, "", load_ok=False)
    assert r.get("preflight") == "blocked"           # got past the DUO-SCC check to the pre-check


def test_known_org_without_duoscc_keys_is_refused(monkeypatch, tmpdb):
    r = _full_run(monkeypatch, "cisco-pseudoco-510--x", load_ok=False)
    assert "DUO-SCC not set up" in r["message"]
