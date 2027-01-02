"""The lab pre-check starts by itself when a POD's VPN comes up."""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import auto_precheck as ap  # noqa: E402
import dashboard as d  # noqa: E402
import pytest  # noqa: E402


class Lab:
    def __init__(self):
        self.t, self.live, self.stored, self.busy, self.healthy, self.checks = 1000.0, {}, {}, False, True, []
        self.auto = ap.AutoPrecheck(lambda: self.live, self._check, self.stored.get, lambda pod: self.busy,
                                    now=lambda: self.t)

    def _check(self, pod, fresh):
        self.checks.append((pod, fresh))
        return self.healthy

    def tick(self, seconds=0):
        self.t += seconds
        for f in self.auto.poll():
            f.result(5)
        return self.checks


def test_runs_once_when_the_vpn_comes_up_and_again_when_it_comes_back():
    lab = Lab()
    assert lab.tick() == []
    lab.live = {"POD-1": 1005.0}
    assert lab.tick(10) == [("POD-1", True)]
    assert len(lab.tick(5000)) == 1                       # healthy: no repeats
    lab.live = {}
    lab.tick(10)
    lab.live = {"POD-1": 1005.0}                          # same container, tunnel dropped and came back
    assert lab.tick(10)[1:] == [("POD-1", True)]
    lab.live = {"POD-1": 9000.0}                          # reconnected: new container
    assert len(lab.tick(10)) == 3


def test_repeats_while_the_lab_boots_then_stops():
    lab = Lab()
    lab.live, lab.healthy = {"POD-1": 1000.0}, False
    assert lab.tick() == [("POD-1", True)]
    assert len(lab.tick(60)) == 1
    assert lab.tick(60)[1:] == [("POD-1", False)]         # a repeat keeps "down since"
    lab.healthy = True
    lab.tick(120)
    assert len(lab.tick(5000)) == 3
    lab = Lab()
    lab.live, lab.healthy = {"POD-1": 1000.0}, False
    for _ in range(40):
        lab.tick(120)
    assert len(lab.checks) == ap.RETRY_FOR // ap.RETRY_EVERY + 1


def test_a_run_in_progress_is_left_alone():
    lab = Lab()
    lab.live, lab.busy = {"POD-1": 1000.0}, True
    assert lab.tick() == [] and lab.tick(500) == []
    lab.auto.again("POD-1")                               # after a switch repair: still waits for the run
    assert lab.tick(1) == []
    lab.busy = False
    assert lab.tick(ap.WAIT_BUSY) == [("POD-1", True)] and len(lab.tick(5000)) == 1
    lab.auto.again("POD-1")
    assert lab.tick(1)[1:] == [("POD-1", False)]


@pytest.mark.parametrize("state,age,expected", [
    ("created", 20, True), ("created", 3600, False), ("running", 20, False), ("exited", 20, False), ("", 0, False)])
def test_a_run_waiting_for_its_vpn_counts_as_started(monkeypatch, state, age, expected):
    from datetime import datetime, timedelta, timezone
    at = (datetime.now(timezone.utc) - timedelta(seconds=age)).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")
    out = f"{state} {at}" if state else ""
    monkeypatch.setattr(d.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": out})())
    assert d._pipeline_starting("POD-1") is expected


@pytest.mark.parametrize("where", ["_FULL_INFLIGHT", "_DUO_INFLIGHT", "_DUO_SCC_INFLIGHT"])
def test_cards_hold_back_the_automatic_check(monkeypatch, where):
    monkeypatch.setattr(d, "_pipeline_running", lambda pod: False)
    monkeypatch.setattr(d, "_card_already_running", lambda pod, table: "")
    assert d._pod_active("POD-9") is False
    getattr(d, where).add("POD-9")
    try:
        assert d._pod_active("POD-9") is True
    finally:
        getattr(d, where).discard("POD-9")


@pytest.mark.parametrize("stored,expected", [
    ((1500.0, True), 0), ((1500.0, False), 0), ((900.0, True), 1), (None, 1)])
def test_dashboard_restart_does_not_recheck_every_pod(stored, expected):
    lab = Lab()
    lab.t, lab.live = 9000.0, {"POD-1": 1000.0}
    if stored:
        lab.stored["POD-1"] = stored
    assert len(lab.tick()) == expected


def test_docker_not_answering_is_not_vpn_down():
    lab = Lab()
    lab.live = {"POD-1": 1000.0}
    lab.tick()
    lab.live = None
    lab.tick(10)
    lab.live = {"POD-1": 1000.0}
    assert len(lab.tick(10)) == 1


def test_one_failing_check_does_not_stop_the_others():
    lab = Lab()
    lab.live = {"POD-1": 1.0, "POD-2": 1.0}
    real = lab._check

    def check(pod, fresh):
        if pod == "POD-1":
            raise OSError("boom")
        return real(pod, fresh)
    lab.auto.check = check
    assert lab.tick() == [("POD-2", True)] and not lab.auto._busy


# ── what is stored, and what the page says ────────────────────────────────────

@pytest.fixture
def store(monkeypatch, tmp_path):
    path = tmp_path / "t.db"

    def conn():
        c = sqlite3.connect(path)
        c.row_factory = sqlite3.Row
        return c
    c = conn()
    c.execute("CREATE TABLE preflight_results (pod_id TEXT PRIMARY KEY, ok INT, at REAL, message TEXT, phases TEXT, "
              "degraded INT, dash_fail TEXT, switches_down TEXT)")
    c.commit()
    c.close()
    monkeypatch.setattr(d, "_db", conn)
    monkeypatch.setattr(d, "log", lambda *a: None)
    monkeypatch.setattr(d, "_dashboard_fav_check", lambda pod, log: ("ok", ""))
    down = set()
    monkeypatch.setattr(d, "_preflight_probe", lambda pod, t: ({x[0]: "Timeout" if x[0] in down else "" for x in t}, ""))
    return down


def test_down_since_survives_rechecks_but_not_a_new_vpn(store, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(d.time, "time", lambda: clock[0])
    tags = lambda: d._preflight_load("POD-1")["switches_down"]  # noqa: E731
    store.add("leaf1")
    d._precheck("POD-1", ["pipeline"])
    clock[0] = 2000.0
    store.add("border spine")
    d._precheck("POD-1", ["pipeline", "duo"])
    assert tags() == {"leaf1": 1000.0, "border_spine": 2000.0}
    d._precheck("POD-1", ["duo"])                         # does not probe the switches
    assert tags() == {"leaf1": 1000.0, "border_spine": 2000.0}
    d._precheck("POD-1", ["pipeline"], fresh=True)
    assert tags() == {"leaf1": 2000.0, "border_spine": 2000.0}
    store.clear()
    d._precheck("POD-1", ["pipeline"])
    assert tags() == {} and not d._PRECHECK_RUNNING


@pytest.mark.parametrize("pod,status,down,auto", [
    ("POD-1", "pending", ["leaf1"], True), ("POD-1", "ready", ["leaf1"], False),
    ("POD-45", "pending", ["leaf1"], False), ("POD-1", "pending", ["leaf1", "leaf2", "border_spine"], False)])
def test_the_badge_promises_a_repair_only_when_one_will_happen(pod, status, down, auto):
    tag = d._switch_tag({"pod_id": pod, "status": status}, {"switches_down": dict.fromkeys(down, 1)})
    assert tag["auto"] is auto and tag["count"] == len(down)


def test_no_tag_when_the_switches_answer():
    assert d._switch_tag({"pod_id": "POD-1"}, None) is None
    assert d._switch_tag({"pod_id": "POD-1"}, {"switches_down": {}}) is None


def test_auto_check_result_drives_the_repeat(store):
    assert d._auto_precheck_run("POD-1", True) is True
    store.add("leaf2")
    assert d._auto_precheck_run("POD-1", False) is False
