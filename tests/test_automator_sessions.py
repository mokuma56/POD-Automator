"""The automator ends its own old Cloud Control sessions before Cisco's 650 limit locks it out (2026-12-31)."""
import datetime as dt
import types

import pytest

import automator_sessions as a
import duo_scc

NOW = dt.datetime(2026, 12, 31, 21, 0, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setitem(a._last, "t", 0.0)


def _s(i, when, client=a.CLIENT):
    return {"token_id": i, "create_time": when, "client_name": client}


def test_only_old_cloud_control_sessions_are_picked():
    L = [_s("old", "2026-12-31 19:59:59"), _s("recent", "2026-12-31 20:30:00"), _s("week", "2026-12-20 01:00:00"),
         _s("other-app", "2026-12-01 01:00:00", "Webex"), _s("nodate", ""), _s("", "2026-12-01 01:00:00")]
    assert a.stale_ids(L, 60, NOW) == ["old", "week"]


def test_runs_at_most_every_half_hour_but_always_at_the_limit(monkeypatch):
    ages = []
    monkeypatch.setattr(a, "_end_old", lambda b, f, age, log: ages.append(age) or 3)
    assert a.housekeeping(None, "f", print) == 3
    assert a.housekeeping(None, "f", print) == 0
    assert a.housekeeping(None, "f", print, at_limit=True) == 3
    assert ages == [a.MAX_AGE_MIN, a.FULL_AGE_MIN]


def test_a_failure_never_stops_the_run(monkeypatch):
    def boom(*x):
        raise ValueError("no page")
    monkeypatch.setattr(a, "_end_old", boom)
    log = []
    assert a.housekeeping(None, "f", log.append) == 0 and "no page" in log[0]


class Page:
    def __init__(self, outcomes):
        self.outcomes, self.url, self.cb = outcomes, "about:blank", None

    def on(self, ev, cb):
        self.cb = cb

    def remove_listener(self, ev, cb):
        self.cb = None

    def set_content(self, form):
        self.now = self.outcomes.pop(0)

    def wait_for_timeout(self, ms):
        if self.now == "limit":
            self.cb(types.SimpleNamespace(url="https://cloud.cisco.com/cui/login/callback?error=tokenlimit_reached&x=1"))
            self.url = "https://cloud.cisco.com/login"
        elif self.now == "ok":
            self.url = duo_scc.CC_HOME

    def __getattr__(self, n):
        raise AttributeError(n)


def _enter(monkeypatch, outcomes):
    pg, calls, log = Page(outcomes), [], []
    monkeypatch.setattr(duo_scc, "_mint_form", lambda org: "form")
    monkeypatch.setattr(duo_scc, "_open_security", lambda ctx, p, org, lg: p)
    monkeypatch.setattr(a, "housekeeping", lambda b, f, lg, at_limit=False: calls.append(at_limit) or 0)
    ctx = types.SimpleNamespace(browser=None, new_page=lambda: pg)
    return calls, log, lambda: duo_scc.enter_scc(ctx, "540", {"enterprise_id": "e"}, log.append)


def test_at_the_limit_it_clears_and_signs_in_again(monkeypatch):
    calls, log, go = _enter(monkeypatch, ["limit", "ok"])
    assert go()[1] == "e" and calls == [False, True] and "limit" in log[0]


def test_still_at_the_limit_says_so(monkeypatch):
    calls, _, go = _enter(monkeypatch, ["limit", "limit"])
    with pytest.raises(RuntimeError, match="too many open sessions"):
        go()


def test_other_sign_in_failures_keep_their_message(monkeypatch):
    calls, _, go = _enter(monkeypatch, ["stuck"])
    with pytest.raises(RuntimeError, match="did not reach Cloud Control home"):
        go()
    assert calls == [False]
