"""_host_scc_open in automator mode: automator first, iDAC only as fallback (no browser, no network)."""
import pytest

import dashboard as d
import automator_mode
import duo_scc


class Page:
    def __init__(self, body="PseudoCo-510 Dashboard", ls="ent-510"):
        self.body, self.ls = body, ls
    def set_default_timeout(self, ms): pass
    def inner_text(self, sel): return self.body
    url = "https://security.cisco.com/dashboard"
    def evaluate(self, js): return [self.ls, self.url]
    def wait_for_load_state(self, *a, **k): pass
    def wait_for_timeout(self, ms): pass


class Ctx:
    closed = False
    def close(self): self.closed = True


class Browser:
    def __init__(self): self.ctxs = []
    def new_context(self, **kw):
        c = Ctx(); self.ctxs.append(c); return c


def mode(org="510", eid="ent-510"):
    return automator_mode.Mode("POD-18", org, "env", eid, True)


@pytest.fixture
def logs():
    return []


def test_automator_path_used_and_no_idac_read(monkeypatch, logs):
    monkeypatch.setattr(automator_mode, "for_pod", lambda *a, **k: mode())
    monkeypatch.setattr(duo_scc, "enter_scc", lambda ctx, org, oc, log: (Page(), oc["enterprise_id"]))
    monkeypatch.setattr(d.subprocess, "run", lambda *a, **k: pytest.fail("read the jump host"))
    ctx, page, eid = d._host_scc_open(Browser(), "POD-18", logs.append)
    assert eid == "ent-510" and not ctx.closed
    assert any("as the automator" in m for m in logs)


def test_wrong_org_page_is_refused(monkeypatch, logs):
    b = Browser()
    monkeypatch.setattr(duo_scc, "enter_scc", lambda ctx, org, oc, log: (Page("PseudoCo-506"), "x"))
    with pytest.raises(RuntimeError, match="PseudoCo-506"):
        d._host_scc_open_automator(b, mode(), logs.append)
    assert b.ctxs[0].closed


def test_enterprise_id_from_local_storage_when_not_on_file(monkeypatch, logs):
    monkeypatch.setattr(duo_scc, "enter_scc", lambda ctx, org, oc, log: (Page(ls="ent-ls"), ""))
    _, _, eid = d._host_scc_open_automator(Browser(), mode(eid=""), logs.append)
    assert eid == "ent-ls"


def test_automator_failure_falls_back_to_idac(monkeypatch, logs):
    monkeypatch.setattr(automator_mode, "for_pod", lambda *a, **k: mode())
    def boom(*a, **k): raise RuntimeError("Security did not open SCC")
    monkeypatch.setattr(duo_scc, "enter_scc", boom)
    class Stop(Exception): pass
    def no_db(): raise Stop()
    monkeypatch.setattr(d, "_db", no_db)   # the iDAC path starts with a DB read: reaching it is the fallback
    with pytest.raises(Stop):
        d._host_scc_open(Browser(), "POD-18", logs.append)
    assert any("falling back to iDAC" in m for m in logs)


def test_not_automator_mode_goes_straight_to_idac(monkeypatch, logs):
    monkeypatch.setattr(automator_mode, "for_pod", lambda *a, **k: None)
    monkeypatch.setattr(duo_scc, "enter_scc", lambda *a, **k: pytest.fail("automator used off One Lab"))
    class Stop(Exception): pass
    def no_db(): raise Stop()
    monkeypatch.setattr(d, "_db", no_db)
    with pytest.raises(Stop):
        d._host_scc_open(Browser(), "POD-45", logs.append)


def test_other_enterprise_is_refused(monkeypatch, logs):
    b = Browser()
    monkeypatch.setattr(duo_scc, "enter_scc", lambda ctx, org, oc, log: (Page(body="", ls="ent-506"), oc["enterprise_id"]))
    with pytest.raises(RuntimeError, match="enterprise"):
        d._host_scc_open_automator(b, mode(), logs.append)
    assert b.ctxs[0].closed


def test_unreadable_enterprise_is_refused(monkeypatch, logs):
    monkeypatch.setattr(duo_scc, "enter_scc", lambda ctx, org, oc, log: (Page(body="", ls=""), "ent-510"))
    with pytest.raises(RuntimeError, match="could not read"):
        d._host_scc_open_automator(Browser(), mode(), logs.append)


def test_enterprise_from_url_when_local_storage_empty(monkeypatch, logs):
    pg = Page(body="", ls="")
    pg.url = "https://security.cisco.com/dashboard?enterpriseId=0123abcd-0000-0000-0000-000000000000"
    monkeypatch.setattr(duo_scc, "enter_scc", lambda ctx, org, oc, log: (pg, ""))
    _, _, eid = d._host_scc_open_automator(Browser(), mode(eid=""), logs.append)
    assert eid.startswith("0123abcd")
