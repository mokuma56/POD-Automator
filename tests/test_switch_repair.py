"""Switch repair: rules, DB state, console identity and the host coordinator.

No docker and no lab: FakeDeps stands in for everything external. The cases are
the ones that would hurt: resetting the wrong POD's switch, two consoles at once,
wiping a POD a student is using, and a POD that never becomes READY.

Run: uv run --with pytest python3 -m pytest tests/test_switch_repair.py -q
"""
import re
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import db_ops              # noqa: E402
import switch_console as sc  # noqa: E402
import switch_repair as sr   # noqa: E402
import switch_rules as rules  # noqa: E402

LEAF_OK = "MODEL: X | PASS: VRF OK | PASS: Version 17.12.01 | PASS: VLAN | PASS: AAA clean | PASS: base config clean"
SPINE_OK = "MODEL: X | PASS: 2 OSPF neighbors | " + LEAF_OK.split(" | ", 1)[1]
SPINE_1 = SPINE_OK.replace("PASS: 2 OSPF neighbors", "FAIL: 1 OSPF neighbors (expected 2)")
DEAD = "SSH FAILED: timed out"
LEFT = LEAF_OK.replace("PASS: VLAN", "FAIL: VLAN check (extra: ['101'])")


# ── rules ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text,kind", [
    (LEAF_OK, "ok"), (DEAD, "unreachable"), ("WARN: " + DEAD, "unreachable"), ("", "unreachable"),
    ("CHECK ERROR: Socket is closed", "unreachable"), (SPINE_1, "neighbors"), (LEFT, "config"),
    (LEAF_OK.replace("PASS: Version", "FAIL: Version"), "version"),
    (LEFT.replace("PASS: Version", "FAIL: Version"), "config"),
])
def test_classify(text, kind):
    assert rules.classify(text)["kind"] == kind


def _running(role, extra=""):
    """A running config rebuilt from the clean copy."""
    out, last = ["Building configuration...", "version 17.12"], None
    for l in rules.load_clean(role):
        top, _, sub = l.partition(" >> ")
        if top != last:
            out.append(top)
            last = top
        if sub:
            out.append(" " + sub)
    return "\n".join(out) + f"\n{extra}\nend\nSite_105#"


@pytest.mark.parametrize("role", list(rules.ROLES))
def test_clean_switch_is_not_flagged(role):
    assert rules.load_clean(role), "clean copy missing"
    assert rules.base_config_verdict(role, _running(role), enforce=True) == "PASS: base config clean"


def test_leftovers_are_named_and_report_only_does_not_fail():
    rc = _running("leaf1", "router bgp 65001\n bgp log-neighbor-changes\ndescription x|FAILED")
    off, on = (rules.base_config_verdict("leaf1", rc, enforce=e) for e in (False, True))
    assert "router bgp 65001" in off and "FAIL" not in off and "|" not in off
    assert on.startswith("FAIL: leftover config") and "router bgp 65001" in on


@pytest.mark.parametrize("extra", ["interface nve1\n no shutdown", "dot1x system-auth-control"])
def test_known_leftovers_fail_even_in_report_only_mode(extra):
    assert rules.base_config_verdict("leaf2", _running("leaf2", extra), enforce=False).startswith("FAIL")


def test_wrong_hostname_fails_and_a_cut_off_config_does_not():
    rc = _running("leaf1")
    assert rules.base_config_verdict("leaf1", rc.replace("Site_105-Leaf1", "Student-SW")).startswith("FAIL")
    assert rules.base_config_verdict("leaf1", rc[: len(rc) // 2]).startswith("PASS: config compare not run")


def test_clean_copies_hold_no_secret():
    for role in rules.ROLES:
        for l in rules.load_clean(role):
            if re.search(r"(password|secret|community) ", l):
                assert l.rstrip().endswith("<masked>") or "password-encryption" in l


# ── console ───────────────────────────────────────────────────────────────────

XML = ("<s><anycpwd>gw-pass-1</anycpwd><devices><device><id>4626</id><name>EN-SDA-C9300-1-P02</name></device>"
       "<device><id>4651</id><name>EN-SDA-C9300-2-P02</name></device><device><id>8551</id>"
       "<name>EN-SDA-C9300-3-P02</name></device><device><id>9</id><name>EN-SDA-ISR4331-P02</name></device></devices></s>")


def test_session_xml_maps_devices_and_masks_the_password():
    ids, pw = sc.parse_session("\ufeff" + XML)
    assert ids == {"leaf1": "4626", "leaf2": "4651", "border_spine": "8551"}
    assert pw == "gw-pass-1" and "gw-pass-1" not in sc.mask("x gw-pass-1 y")


@pytest.mark.parametrize("serial,device,known,near,seen,verdict", [
    ("AAA", "1", {"1": "AAA"}, set(), set(), "ok"),
    ("BBB", "1", {"1": "AAA"}, {"m"}, {"m"}, "wrong_device"),      # the crossing seen on 2027-01-01
    ("BBB", "1", {"2": "BBB"}, {"m"}, {"m"}, "wrong_device"),      # known to be another POD's
    ("CCC", "1", {}, {"m"}, {"m", "n"}, "ok"),
    ("CCC", "1", {}, {"m"}, {"n"}, "unproven"),
    ("", "1", {"1": "AAA"}, set(), set(), "unproven"),
])
def test_identity(serial, device, known, near, seen, verdict):
    assert sc.judge_identity(serial, device, known, near, seen)[0] == verdict


class FakeConsole:
    """Answers each thing typed with the next scripted text."""
    def __init__(self, first, *answers):
        self.out, self.answers, self.sent = [first, ""], list(answers), []

    def send(self, text):
        self.sent.append(text)
        self.out = [self.answers.pop(0) if self.answers else ""]

    def read(self, *_a, **_k):
        return self.out.pop(0) if self.out else ""

    def cmd(self, text, *_a, **_k):
        self.send(text + "\r")
        return self.read()


@pytest.fixture
def labpass(monkeypatch):
    monkeypatch.setattr(sc, "LAB_PASS", "lab-pw")


def test_login_types_the_password_only_at_a_password_prompt(labpass):
    c = FakeConsole("", "Username: ", "Password: ", "SW>", "Password: ", "SW#", "SW#")
    sc.reach_exec(c)
    assert c.sent == ["\r", "netadmin\r", "lab-pw\r", "enable\r", "lab-pw\r", "terminal length 0\r"]


@pytest.mark.parametrize("screen,outcome", [
    ("rommon 1 > ", "failed"), ("switch: ", "failed"), ("Something else?", "retry"), ("", "retry")])
def test_unknown_prompts_never_get_the_password(labpass, screen, outcome):
    c = FakeConsole("", *[screen] * 6)
    with pytest.raises(sc.Stop) as e:
        sc.reach_exec(c)
    assert e.value.outcome == outcome and "lab-pw\r" not in c.sent and "netadmin\r" not in c.sent


def test_wrong_console_password_means_manual_recovery(labpass):
    c = FakeConsole("", "Username: ", "Password: ", "% Login invalid\r\nUsername: ")
    with pytest.raises(sc.Stop) as e:
        sc.reach_exec(c)
    assert e.value.outcome == "no_login"


def test_setup_dialog_is_declined(labpass):
    c = FakeConsole("", "Would you like to enter the initial configuration dialog? [yes/no]: ",
                    "Press RETURN to get started", "Switch>", "Switch#", "Switch#")
    sc.reach_exec(c)
    assert "no\r" in c.sent and "lab-pw\r" not in c.sent


MENU = ("[0] Go to the IOS command prompt without saving this config.\r\n"
        "[2] Save this configuration to nvram and exit.\r\n\r\nEnter your selection [2]: ")
SECRET = "\r\n% No defaulting allowed\r\n  Enter enable secret: "


def test_first_boot_setup_dialog_is_left_without_saving(labpass):
    """Real screens from POD-2 Leaf 2 after a console erase (17.12.01)."""
    c = FakeConsole("", "Would you like to enter the initial configuration dialog? [yes/no]: ",
                    SECRET + "\r\nAutoinstall trying DHCPv4 on GigabitEthernet0/0,Vlan1",
                    "****\r\n  Confirm enable secret: ", "****\r\n" + MENU,
                    "\r\n*Jan  1 21:33:01.077: %PNP-6-PNP_DISCOVERY_STOPPED: stopped\r\n",
                    "\r\nSwitch>", "Switch#", "Switch#")
    sc.reach_exec(c)
    assert c.sent == ["\r", "no\r", sc.SETUP_SECRET + "\r", sc.SETUP_SECRET + "\r", "0\r", "\r",
                      "enable\r", "terminal length 0\r"]


@pytest.mark.parametrize("screen,first_typed", [(MENU, "0\r"), (SECRET, sc.SETUP_SECRET + "\r")])
def test_a_half_finished_dialog_never_gets_a_bare_enter(labpass, screen, first_typed):
    """Enter at the menu would save the temporary secret."""
    c = FakeConsole(screen, *(["\r\nSwitch>", "\r\nSwitch>", "Switch#", "Switch#"]))
    sc.reach_exec(c)
    assert c.sent[0] == first_typed


def test_setup_secret_meets_the_switch_rules_and_is_masked():
    t = sc.SETUP_SECRET
    assert 10 <= len(t) <= 32 and re.search("[A-Z]", t) and re.search("[a-z]", t) and re.search(r"\d", t)
    assert "x" not in t and "cisco" not in t.lower() and t not in sc.mask("a " + t)


def test_nothing_is_written_to_the_wrong_switch(labpass, monkeypatch):
    c = FakeConsole("", "SW#", "", "System Serial Number : OTHER\r\nSW#")
    c.close = lambda: None
    monkeypatch.setattr(sc, "Console", lambda *_: c)
    with pytest.raises(sc.Stop) as e:
        sc.connect("leaf1", "4626", "x", {"4626": "MINE"}, set())
    assert e.value.outcome == "wrong_device"
    assert all(s.startswith(("\r", "terminal", "show")) for s in c.sent)


def test_a_reconnect_is_checked_again(labpass, monkeypatch):
    c = FakeConsole("", "SW#", "", "System Serial Number : OTHER\r\nSW#")
    c.close = lambda: None
    monkeypatch.setattr(sc, "Console", lambda *_: c)
    with pytest.raises(sc.Stop) as e:
        sc.connect("leaf1", "4626", "x", {}, set(), expect_serial="MINE")
    assert e.value.outcome == "wrong_device"


def test_a_dropped_session_resumes_at_the_same_block(labpass, monkeypatch):
    done, first = [], {"fail": True}

    def block(c, lines):
        if len(done) == 2 and first.pop("fail", False):
            raise sc.Stop("dropped", "x")
        done.append(lines[0])
    monkeypatch.setattr(sc, "_config_block", block)
    new = FakeConsole("")
    old = FakeConsole("")
    old.close = lambda: None
    assert sc.give_access("leaf1", old, lambda: new) is new
    assert done == [b[0] for b in sc.access_blocks("leaf1")]


def test_the_time_limit_is_never_taken_for_a_dropped_session(labpass, monkeypatch):
    def late(*_):
        raise sc.Stop("late", "out of time")
    monkeypatch.setattr(sc, "_config_block", late)
    with pytest.raises(sc.Stop) as e:
        sc.give_access("leaf1", FakeConsole(""), lambda: pytest.fail("must not reconnect"))
    assert e.value.outcome == "late"


# ── DB state ──────────────────────────────────────────────────────────────────

SCHEMA = """
CREATE TABLE pods (pod_id TEXT PRIMARY KEY, status TEXT, sdwan_online TEXT, router_serial TEXT, notes TEXT,
    updated_at TEXT, scc_org TEXT, pod_number TEXT, pod_site TEXT);
CREATE TABLE pipeline_steps (pod_id TEXT, step_name TEXT, status TEXT, started_at TEXT, completed_at TEXT,
    result TEXT DEFAULT '', PRIMARY KEY (pod_id, step_name));
"""
FAIL1 = {"leaf1": {"kind": "unreachable", "reason": "SSH FAILED"}}


class DB:
    def __init__(self, path, pods=("POD-1",)):
        self.path = str(path)
        c = sqlite3.connect(self.path)
        c.executescript(SCHEMA)
        c.executemany("INSERT INTO pods (pod_id, status) VALUES (?, 'pending')", [(p,) for p in pods])
        c.commit()
        c.close()

    def __call__(self, op, **kw):
        c = sqlite3.connect(self.path, timeout=20)
        try:
            return db_ops.run(op, c, **kw)
        finally:
            c.close()

    def q(self, sql, *a):
        c = sqlite3.connect(self.path, timeout=20)
        try:
            r = c.execute(sql, a).fetchall()
            c.commit()
            return r
        finally:
            c.close()

    def pod(self, pod="POD-1"):
        return self.q("SELECT status, notes FROM pods WHERE pod_id=?", pod)[0]

    def state(self, pod="POD-1"):
        return {r["role"]: r["state"] for r in self("switch_repair_list", pod_id=pod)}


@pytest.fixture
def db(tmp_path):
    return DB(tmp_path / "t.db")


def _step(db, role, ok, pod="POD-1"):
    db("pipeline_step_set", pod_id=pod, step_name=f"verify_{role}", status="completed" if ok else "skipped")


def test_ready_when_the_repair_closes_last(db):
    db("switch_repair_run_begin", pod_id="POD-1")
    db("switch_repair_request", pod_id="POD-1", failures=FAIL1)
    assert db("switch_repair_pipeline_done", pod_id="POD-1") == "repairing"
    assert db.pod() == ("pending", "Repairing Leaf 1")
    _step(db, "leaf1", True)
    db("switch_repair_close", pod_id="POD-1", role="leaf1", state="ok")
    assert db("switch_repair_settle", pod_id="POD-1") == "ready" and db.pod() == ("ready", "POD READY")


def test_ready_when_the_pipeline_finishes_last(db):
    db("switch_repair_run_begin", pod_id="POD-1")
    db("switch_repair_request", pod_id="POD-1", failures=FAIL1)
    db("switch_repair_close", pod_id="POD-1", role="leaf1", state="ok")
    assert db("switch_repair_settle", pod_id="POD-1") == "running" and db.pod()[0] == "pending"
    assert db.pod()[1] == "Switches OK"
    assert db("switch_repair_pipeline_done", pod_id="POD-1") == "ready"


def test_failed_repair_holds_ready_until_a_recheck_passes(db):
    db("switch_repair_run_begin", pod_id="POD-1")
    db("switch_repair_request", pod_id="POD-1", failures=FAIL1)
    db("switch_repair_close", pod_id="POD-1", role="leaf1", state="failed", detail="ROMMON")
    assert db("switch_repair_pipeline_done", pod_id="POD-1") == "failed" and db.pod()[0] == "pending"
    _step(db, "leaf1", True)
    assert db("switch_repair_settle", pod_id="POD-1") == "ready" and db.state() == {}


def test_a_ready_pod_is_only_offered_a_repair(db):
    db.q("UPDATE pods SET status='ready'")
    assert db("switch_repair_run_begin", pod_id="POD-1")["was_ready"]
    db("switch_repair_request", pod_id="POD-1", failures=FAIL1, was_ready=True)
    assert db.state() == {"leaf1": "offered"}
    assert db("switch_repair_pipeline_done", pod_id="POD-1") == "ready"


def test_protected_and_unknown_pods_are_refused(db):
    db.q("INSERT INTO pods (pod_id) VALUES ('POD-45')")
    for pod in ("POD-45", "POD-99"):
        with pytest.raises(ValueError):
            db("switch_repair_request", pod_id=pod, failures=FAIL1, manual=True)


def test_history_and_serials_outlive_the_session_tables():
    src = (ROOT / "dashboard.py").read_text()
    block = src[src.index("SESSION_TABLES = ("):].split(")")[0]
    assert '"switch_repairs"' in block and '"switch_repair_gate"' in block
    assert "switch_repair_history" not in block and "switch_serials" not in block


# ── coordinator ───────────────────────────────────────────────────────────────

GW_OK, GW_NO = "Success rate is 100 percent (3/3)", "Success rate is 0 percent (0/3)"


class PortConsole:
    def __init__(self, pings, link="GigabitEthernet0/0 198.18.128.22 YES manual up    up"):
        self.pings, self.link = list(pings), link

    def cmd(self, text, *_a):
        if text.startswith("ping"):
            return self.pings.pop(0) if len(self.pings) > 1 else self.pings[0]
        return self.link


@pytest.fixture
def port(monkeypatch):
    """Fake clock: every SSH try takes 7 s. `ssh` holds the results, False when used up."""
    now, ssh = [0.0], []
    monkeypatch.setattr(sc.time, "time", lambda: now[0])

    def works(role, tries):
        now[0] += 7
        return ssh.pop(0) if ssh else False
    monkeypatch.setattr(sc, "ssh_works", works)
    vpn = type("S", (), {"close": lambda self: None})
    monkeypatch.setattr(sc.socket, "create_connection", lambda *a: vpn())
    return ssh


def test_slow_management_port_is_never_erased(port):
    """POD-2 Leaf 1, 2027-01-01: the port was still coming up and the turn went to erase."""
    port += [False] * 5 + [True]
    assert sc.ssh_blocked("leaf1", PortConsole([GW_NO] * 5 + [GW_OK])) is False


def test_ssh_refused_with_a_working_gateway_is_blocked(port):
    assert sc.ssh_blocked("leaf1", PortConsole([GW_NO, GW_OK])) is True


def test_linked_port_that_reaches_nothing_is_blocked(port):
    assert sc.ssh_blocked("leaf1", PortConsole([GW_NO])) is True


def test_no_link_stops_without_an_erase(port):
    with pytest.raises(sc.Stop) as e:
        sc.ssh_blocked("leaf1", PortConsole([GW_NO], "GigabitEthernet0/0 198.18.128.22 YES manual down  down"))
    assert e.value.outcome == "failed" and "nothing was erased" in e.value.detail


@pytest.mark.parametrize("ping", [GW_OK, GW_NO])
def test_pod_vpn_down_is_a_retry_not_an_erase(port, monkeypatch, ping):
    def down(*_a):
        raise OSError("unreachable")
    monkeypatch.setattr(sc.socket, "create_connection", down)
    with pytest.raises(sc.Stop) as e:
        sc.ssh_blocked("leaf1", PortConsole([ping]))
    assert e.value.outcome == "retry"


@pytest.mark.parametrize("closed,outcome", [(True, "dropped"), (False, "failed")])
def test_erase_that_loses_the_session_is_retried(monkeypatch, closed, outcome):
    monkeypatch.setattr(sc.signal, "alarm", lambda s: None)
    c = type("C", (), {"ch": type("Ch", (), {"closed": closed}), "send": lambda *a: None,
                       "read": lambda *a: ""})()
    with pytest.raises(sc.Stop) as e:
        sc.wipe(c)
    assert e.value.outcome == outcome


def test_nothing_typed_on_the_console_contains_a_lowercase_x(monkeypatch):
    """The gateway hangs up on the second line with an x in it."""
    sent = []

    class C:
        ch = type("Ch", (), {"closed": False})

        def send(self, text):
            sent.append(text)

        def read(self, *_a):
            return "Save? [yes/no]: " if sent[-1].startswith("reload") else "[confirm]"

        def cmd(self, text, *_a):
            sent.append(text)
            return "[OK] Success rate is 100 percent GigabitEthernet0/0 x up up"
    monkeypatch.setattr(sc.signal, "alarm", lambda s: None)
    monkeypatch.setattr(sc, "ssh_works", lambda *a: False)
    monkeypatch.setattr(sc.socket, "create_connection", lambda *a: C())
    monkeypatch.setattr(C, "close", lambda self: None, raising=False)
    for role in rules.ROLES:
        c = sc.give_access(role, C(), None)
        sc.console_macs(c, role)
        assert sc.ssh_blocked(role, c)
        sc.wipe(c)
    assert len(sent) > 60 and not [l for l in sent if "x" in l.replace(sc.LAB_PASS, "")]


def test_console_turn_fits_inside_the_host_wait():
    assert sc.TURN_LIMIT < sr.TURN_WAIT and sc.WIPE_LIMIT < sr.WIPE_WAIT


class FakeTurn:
    def __init__(self, d, pod, role, allow_wipe):
        self.d, self.key, self.allow_wipe, self.serial = d, (pod, role), allow_wipe, "SER"

    def wait_ready(self):
        return None

    def go(self):
        d = self.d
        with d.mx:
            d.consoles += 1
            d.max_consoles = max(d.max_consoles, d.consoles)
            d.turns.append((*self.key, self.allow_wipe))
        time.sleep(d.hold)
        with d.mx:
            d.consoles -= 1
        out = d.outcomes.get(self.key) or ["access"]
        res = out.pop(0) if len(out) > 1 else out[0]
        if res == "access":
            d.ssh.add(self.key)
        return res, res

    def close(self):
        pass


class FakeDeps:
    """A lab where a switch is healthy once it has been reset, and a dead one can
    only be reset after the console has restored access."""

    def __init__(self, db, bad, hold=0.0):
        self.dbh, self.bad, self.hold = db, dict(bad), hold     # bad[(pod, role)] = check text
        self.mx, self.consoles, self.max_consoles = threading.Lock(), 0, 0
        self.turns, self.resets, self.calls, self.lines, self.outcomes = [], [], [], [], {}
        self.ssh, self.fixable, self.clock = set(), True, 0.0
        self.busy, self.addons, self.vpn, self.left = "", False, True, []
        self.routes_ok, self.done = True, []

    def db(self, op, **kw):
        return self.dbh(op, **kw)

    def log(self, pod, line):
        self.lines.append(line)

    def sleep(self, s):
        with self.mx:
            self.clock += s
        time.sleep(0.001)

    def now(self):
        return self.clock

    def pod_busy(self, pod):
        return self.busy

    def addons_running(self, pod):
        return self.addons

    def vpn_up(self, pod):
        return self.vpn

    def on_done(self, pod):
        self.done.append(pod)

    def containers(self, prefix):
        return [n for n in self.left if n.startswith(prefix)]

    def remove(self, name):
        self.left.remove(name)

    def check_text(self, pod, role):
        if (pod, role) in self.bad:
            return self.bad[(pod, role)]
        if role == "border_spine" and any((pod, l) in self.bad for l in rules.LEAVES):
            return SPINE_1
        return SPINE_OK if role == "border_spine" else LEAF_OK

    def console_json(self, pod, mode, timeout=0):
        self.calls.append(mode)
        if mode == "routes":
            return {"complete": self.routes_ok, "text": "PASS|found=13/13|reloaded=no" if self.routes_ok else "WARN|found=9/13"}
        return {"checks": {r: [rules.classify(t := self.check_text(pod, r))["kind"] == "ok", t] for r in rules.ROLES}}

    def function(self, pod, call, timeout=0):
        self.calls.append(call)
        return True, "PASS: a | PASS: b"

    def turn(self, pod, role, allow_wipe):
        return FakeTurn(self, pod, role, allow_wipe)

    def reset(self, pod, role, on_line):
        if self.bad.get((pod, role)) == DEAD and (pod, role) not in self.ssh:
            return False, "FAILED: Could not SSH"
        on_line("Erasing NVRAM (write erase)...")
        with self.mx:
            self.resets.append((pod, role))
        if self.fixable:
            self.bad.pop((pod, role), None)
        return True, "OK"


def _go(db, d, requests, was_ready=False, manual=False, wait=10):
    for pod, roles in requests.items():
        db("switch_repair_run_begin", pod_id=pod)
        for r in roles:
            _step(db, r, False, pod)
        db("switch_repair_request", pod_id=pod, was_ready=was_ready, manual=manual,
           failures={r: rules.classify(d.check_text(pod, r)) for r in roles})
    co = sr.Coordinator(d)
    co.poll()
    _join(co, wait)
    return co


def _join(co, wait=10):
    for t in list(co._pods.values()):
        t.join(wait)
        assert not t.is_alive(), "repair thread hangs"


def test_dead_leaf_goes_over_the_console_and_the_spine_is_left_alone(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    _go(db, d, {"POD-1": ["leaf1", "border_spine"]})
    assert d.turns == [("POD-1", "leaf1", True)] and d.resets == [("POD-1", "leaf1")]
    assert db.state() == {"leaf1": "ok", "border_spine": "ok"}
    assert db("switch_repair_pipeline_done", pod_id="POD-1") == "ready"
    detail = {r["role"]: r["detail"] for r in db("switch_repair_list", pod_id="POD-1")}
    assert detail["leaf1"].startswith("Reset to base config") and "not reset" in detail["border_spine"]
    steps = dict(db.q("SELECT step_name, status FROM pipeline_steps"))
    assert steps["verify_leaf1"] == steps["verify_border_spine"] == steps["connectivity_test"] == "completed"
    assert not any("phase_route_verification" in c for c in d.calls), "a leaf repair must not reload the HQ router"


def test_leftover_config_needs_no_console(db):
    d = FakeDeps(db, {("POD-1", "leaf2"): LEFT})
    _go(db, d, {"POD-1": ["leaf2"]})
    assert d.turns == [] and d.resets == [("POD-1", "leaf2")] and db.state() == {"leaf2": "ok"}


def test_one_console_at_a_time_over_all_pods(tmp_path):
    pods = [f"POD-{i}" for i in range(1, 9)]
    db = DB(tmp_path / "m.db", pods)
    d = FakeDeps(db, {(p, r): DEAD for p in pods for r in ("leaf1",)}, hold=0.03)
    _go(db, d, {p: ["leaf1"] for p in pods}, wait=40)
    assert d.max_consoles == 1 and len(d.turns) == 8 and sorted(d.resets) == sorted((p, "leaf1") for p in pods)
    assert all(db.state(p) == {"leaf1": "ok"} for p in pods)


def test_fifo_order_and_places():
    lock, order, places = sr.FifoLock(), [], []
    assert lock.acquire("first")
    ts = []
    for n in range(3):
        t = threading.Thread(target=lambda n=n: (lock.acquire(n, on_place=lambda p: places.append((n, p))),
                                                 order.append(n), lock.release()))
        t.start()
        ts.append(t)
        while len(lock.snapshot()) < n + 2:
            time.sleep(0.001)
    time.sleep(0.05)
    lock.release()
    for t in ts:
        t.join(10)
    assert order == [0, 1, 2] and {(0, 1), (1, 2), (2, 3)} <= set(places) and lock.snapshot() == []


def test_wrong_switch_is_retried_then_given_up_without_a_reset(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    d.outcomes[("POD-1", "leaf1")] = ["wrong_device"]
    _go(db, d, {"POD-1": ["leaf1", "border_spine"]})
    assert len(d.turns) == sr.MAX_TURNS and d.resets == []
    assert db.state() == {"leaf1": "failed", "border_spine": "failed"}
    assert "Leaf 1" in db("switch_repair_list", pod_id="POD-1")[0]["detail"] + db("switch_repair_list", pod_id="POD-1")[1]["detail"]


@pytest.mark.parametrize("outcome", ["unproven", "no_login", "failed"])
def test_final_console_outcomes_are_not_retried(db, outcome):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    d.outcomes[("POD-1", "leaf1")] = [outcome]
    _go(db, d, {"POD-1": ["leaf1"]})
    assert len(d.turns) == 1 and d.resets == [] and db.state() == {"leaf1": "failed"}


def test_console_wipe_happens_once_then_access_then_reset(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    d.outcomes[("POD-1", "leaf1")] = ["retry", "wiped", "access"]
    _go(db, d, {"POD-1": ["leaf1"]})
    assert [t[2] for t in d.turns] == [True, True, False] and db.state() == {"leaf1": "ok"}


def test_still_failing_after_one_reset_is_left_for_a_person(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): LEFT})
    d.fixable = False
    _go(db, d, {"POD-1": ["leaf1"]})
    assert d.resets == [("POD-1", "leaf1")] and db.state() == {"leaf1": "failed"}
    assert db("switch_repair_pipeline_done", pod_id="POD-1") == "failed"


def test_passing_on_recheck_resets_nothing(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    db("switch_repair_run_begin", pod_id="POD-1")
    db("switch_repair_request", pod_id="POD-1", failures=FAIL1)
    d.bad.clear()
    co = sr.Coordinator(d)
    co.poll()
    _join(co)
    assert d.resets == d.turns == [] and db.state() == {"leaf1": "ok"}


def test_every_switch_dead_is_an_outage_unless_a_person_asks(db):
    bad = {("POD-1", r): DEAD for r in rules.ROLES}
    d = FakeDeps(db, bad)
    _go(db, d, {"POD-1": list(rules.ROLES)})
    assert d.resets == d.turns == [] and set(db.state().values()) == {"failed"}
    _go(db, d, {"POD-1": list(rules.ROLES)}, manual=True)
    assert len(d.resets) == 3 and set(db.state().values()) == {"ok"}
    assert d.resets[-1] == ("POD-1", "border_spine"), "leaves first"


def test_offered_and_protected_are_never_started(tmp_path):
    db = DB(tmp_path / "p.db", ("POD-1", "POD-45"))
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    _go(db, d, {"POD-1": ["leaf1"]}, was_ready=True)
    assert d.resets == d.turns == [] and db.state() == {"leaf1": "offered"}
    # even a row written behind the op's back
    db.q("INSERT INTO switch_repairs (pod_id, role, state) VALUES ('POD-45','leaf1','requested')")
    co = sr.Coordinator(d)
    co.poll()
    _join(co)
    assert d.resets == d.turns == [] and db.state("POD-45") == {"leaf1": "failed"}


def test_vpn_down_changes_nothing(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    d.vpn = False
    _go(db, d, {"POD-1": ["leaf1"]})
    assert d.calls == [] and db.state() == {"leaf1": "failed"}


def test_spine_reset_waits_for_duo_and_ise_before_the_route_step(db):
    d = FakeDeps(db, {("POD-1", "border_spine"): SPINE_OK.replace("PASS: VLAN", "FAIL: VLAN extra")})
    d.routes_ok, d.addons = False, True
    threading.Timer(0.3, lambda: (d.calls.append("addons-done"), setattr(d, "addons", False))).start()
    _go(db, d, {"POD-1": ["border_spine"]})
    assert d.calls.index("addons-done") < d.calls.index("phase_route_verification()")
    assert db.state() == {"border_spine": "ok"}


def test_restart_waits_for_leftover_consoles_and_resumes(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    db("switch_repair_run_begin", pod_id="POD-1")
    db("switch_repair_request", pod_id="POD-1", failures=FAIL1)
    db("switch_repair_stage", pod_id="POD-1", role="leaf1", stage="Queued for the console (place 2)")
    d.left = ["switch-console-POD-1-leaf1"]
    co = sr.Coordinator(d)
    co._recover()
    assert d.left == [] and d.clock >= sr.TURN_WAIT, "a live console gets its full time before removal"
    assert db.state() == {"leaf1": "requested"}
    co.poll()
    _join(co)
    assert db.state() == {"leaf1": "ok"} and len(d.resets) == 1


def test_a_reset_interrupted_by_a_restart_is_not_repeated(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): LEFT})
    db("switch_repair_run_begin", pod_id="POD-1")
    db("switch_repair_request", pod_id="POD-1", failures=FAIL1)
    db("switch_repair_stage", pod_id="POD-1", role="leaf1", stage="Connecting over SSH", attempt=True)
    co = sr.Coordinator(d)
    co._recover()
    co.poll()
    _join(co)
    assert d.resets == [] and db.state() == {"leaf1": "failed"}


def test_cancel_works_while_queued_and_not_later(tmp_path):
    db = DB(tmp_path / "c.db", ("POD-1", "POD-2"))
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD, ("POD-2", "leaf1"): DEAD})
    co = sr.Coordinator(d)
    co.console.acquire("someone")
    db("switch_repair_run_begin", pod_id="POD-1")
    db("switch_repair_request", pod_id="POD-1", failures=FAIL1)
    co.poll()
    for _ in range(3000):
        if "Queued" in db("switch_repair_list", pod_id="POD-1")[0]["stage"]:
            break
        time.sleep(0.002)
    assert co.cancel("POD-1", "leaf1")[0]
    co.console.release()
    _join(co)
    assert d.turns == d.resets == [] and db.state() == {"leaf1": "cancelled"} and co.console.snapshot() == []
    db("switch_repair_request", pod_id="POD-2", failures=FAIL1)
    db("switch_repair_stage", pod_id="POD-2", role="leaf1", stage="Erasing old config")
    assert not co.cancel("POD-2", "leaf1")[0]


def test_deleting_the_pod_stops_the_repair_and_writes_nothing_back(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    real = d.reset

    def reset(pod, role, on_line):
        for t in ("switch_repairs", "switch_repair_gate", "pipeline_steps", "pods"):
            db.q(f"DELETE FROM {t}")
        return real(pod, role, on_line)
    d.reset = reset
    _go(db, d, {"POD-1": ["leaf1"]})
    assert db.q("SELECT COUNT(*) FROM pipeline_steps")[0][0] == 0


def test_a_crash_never_leaves_a_repair_open(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    d.console_json = lambda *a, **k: 1 / 0
    _go(db, d, {"POD-1": ["leaf1"]})
    assert db.state() == {"leaf1": "failed"}


@pytest.mark.parametrize("broken", ["on_place", "still_wanted"])
def test_an_error_while_queueing_does_not_jam_the_console(broken):
    lock = sr.FifoLock()
    lock.acquire("holder")
    with pytest.raises(ZeroDivisionError):
        lock.acquire("bad", **{broken: lambda *_: 1 / 0})
    lock.release()
    assert lock.acquire("next") and lock.snapshot() == ["next"]


def test_an_error_while_closing_a_console_still_frees_the_queue(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    real = d.turn

    def turn(*a):
        t = real(*a)
        t.close = lambda: 1 / 0
        return t
    d.turn = turn
    co = _go(db, d, {"POD-1": ["leaf1"]})
    assert co.console.snapshot() == [] and db.state() == {"leaf1": "failed"}


def test_an_erase_is_waited_for_not_cut_short(monkeypatch):
    monkeypatch.setattr(sr, "TURN_WAIT", 0.05)
    t = sr.ConsoleTurn.__new__(sr.ConsoleTurn)
    t.critical, t._result, t._done = True, ("wiped", "x"), threading.Event()
    t.p = type("P", (), {"stdin": type("I", (), {"write": lambda *_: 0, "flush": lambda *_: 0})()})()
    t.close = lambda: pytest.fail("killed in the middle of an erase")
    threading.Timer(0.3, t._done.set).start()
    assert t.go() == ("wiped", "x")


def test_recovery_survives_a_database_error(db):
    d = FakeDeps(db, {})
    co, calls = sr.Coordinator(d), []

    def recover():
        calls.append(1)
        if len(calls) < 3:
            raise OSError("db busy")
    co._recover = recover

    class Done(BaseException):
        pass

    def poll():
        raise Done
    co.poll = poll
    with pytest.raises(Done):
        co._loop()
    assert len(calls) == 3


# ── wiring ────────────────────────────────────────────────────────────────────

def test_modules_are_in_the_image_and_labels_match_the_check():
    docker = (ROOT / "docker" / "Dockerfile").read_text()
    assert "switch_rules.py" in docker and "switch_console.py" in docker and "switch_clean_configs/" in docker
    dash = (ROOT / "dashboard.py").read_text()
    block = dash[dash.index("SWITCH_CHECKS = {"):dash.index("# Last preflight result per POD")]
    assert block.count("LEFTOVER_LABEL,\n    ]}") == 3, "the new check is the last part of every result"


def test_request_is_filed_after_the_route_check():
    src = (ROOT / "onboard.py").read_text()
    assert src.index('("route_verification"') < src.index('("cdfmc_check"')
    assert 'if step_name == "cdfmc_check"' in src


def test_coordinator_starts_only_in_the_real_server():
    src = (ROOT / "dashboard.py").read_text()
    assert src.count("_switch_repairs_coord.start()") == 1
    assert src.index("_switch_repairs_coord.start()") > src.index('if __name__ == "__main__":')


def test_busy_guard_names_exist_in_the_code_that_runs():
    """A misspelt name here would let a repair erase a switch in the middle of an upgrade."""
    dash = (ROOT / "dashboard.py").read_text()
    block = dash[dash.index("_SWITCH_WORK = ("):dash.index("def _switch_other_work")]
    rest = dash.replace(block, "")
    for needle in re.findall(r'\("(\w+)", "a', block):
        assert needle in rest, f"nothing in dashboard.py runs {needle}"
    assert "phase_switch_upgrade" in block


# ── tags from the lab pre-check ───────────────────────────────────────────────

def _tag(db, down, at=0, pod="POD-1"):
    """down = {role: seconds ago it was first seen down}."""
    import json
    now = time.time()
    conn = sqlite3.connect(db.path)
    conn.execute("CREATE TABLE IF NOT EXISTS preflight_results (pod_id TEXT PRIMARY KEY, at REAL, switches_down TEXT)")
    conn.execute("INSERT OR REPLACE INTO preflight_results VALUES (?,?,?)",
                 (pod, now - at, json.dumps({r: now - s for r, s in down.items()})))
    conn.commit()
    conn.close()


@pytest.mark.parametrize("down,at,ready,filed", [
    ({"leaf1": 600}, 5, False, ["leaf1"]),
    ({"leaf1": 600, "leaf2": 60}, 5, False, ["leaf1"]),                       # leaf2 may still be booting
    ({"leaf1": 600, "border_spine": 600}, 5, False, ["leaf1"]),               # the spine waits for its step
    ({"leaf1": 600, "leaf2": 600, "border_spine": 600}, 5, False, []),        # looks like an outage
    ({"leaf1": 600}, 3600, False, []),                                        # old evidence
    ({"leaf1": 600}, 5, True, []),                                            # READY: a student may be on it
    ({}, 5, False, [])])
def test_what_a_run_repairs_from_the_precheck(db, down, at, ready, filed):
    _tag(db, down, at)
    assert db("switch_repair_from_precheck", pod_id="POD-1", was_ready=ready) == filed


def test_precheck_tags_never_touch_pod_45_or_a_dashboard_without_prechecks(db):
    assert db("switch_repair_from_precheck", pod_id="POD-1") == []
    _tag(db, {"leaf1": 600}, pod="POD-45")
    assert db("switch_repair_from_precheck", pod_id="POD-45") == []


def test_tagged_leaf_is_repaired_while_the_pipeline_runs_and_the_spine_only_rechecked(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): DEAD})
    d.addons = True                                        # the pipeline is running
    d.function = lambda pod, call, timeout=0: (True, "FAIL: router not onboarded yet")
    db("switch_repair_run_begin", pod_id="POD-1")
    _tag(db, {"leaf1": 600})
    db("switch_repair_from_precheck", pod_id="POD-1")
    co = sr.Coordinator(d)
    co.poll()
    _join(co)
    assert db.state() == {"leaf1": "ok"} and d.done == ["POD-1"]
    conn = sqlite3.connect(db.path)
    steps = {r[0] for r in conn.execute("SELECT step_name FROM pipeline_steps")}
    conn.close()
    assert "verify_leaf1" in steps and "connectivity_test" not in steps, "the pipeline has not reached that step yet"
    # the pipeline's own spine check ran while the leaf was away; OSPF needs two more looks
    looks = iter([SPINE_1, SPINE_1, SPINE_OK])
    real = d.check_text
    d.check_text = lambda pod, r: next(looks, SPINE_OK) if r == "border_spine" else real(pod, r)
    db("switch_repair_request", pod_id="POD-1", failures={"border_spine": {"kind": "neighbors", "reason": "1"}})
    co.poll()
    _join(co)
    assert db.state()["border_spine"] == "ok" and d.resets == [("POD-1", "leaf1")]


def test_a_leaf_is_reset_once_per_run(db):
    d = FakeDeps(db, {("POD-1", "leaf1"): LEAF_OK.replace("PASS: VLAN", "FAIL: VLAN extra")})
    d.fixable = False
    _go(db, d, {"POD-1": ["leaf1"]})
    assert db.state() == {"leaf1": "failed"}
    bad = {"leaf1": {"kind": "config", "reason": "x"}}
    assert db("switch_repair_request", pod_id="POD-1", failures=bad) == []
    assert db("switch_repair_request", pod_id="POD-1", failures=bad, manual=True) == ["leaf1"]
