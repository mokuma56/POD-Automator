"""SGT verify passes on the three tags the lab needs, and flags their duplicates.

History: "more than zero" passed PODs 3, 12 and 14 on 2 tags (2026-10-11); a
16-24 count window followed, then (2026-12-07, user) the real rule: Production,
Main and IoT must each be in Secure Access exactly once. A duplicate of one of
them is a leftover from an earlier session's ISE and must be reported.

Run: uv run --with pytest python3 -m pytest tests/ -q
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dashboard as d  # noqa: E402

# POD-22's org, 2026-12-07: healthy, 24 tags.
HEALTHY = ["ANY", "Admins", "Auditors", "BYOD", "Coinforge", "Contractors",
           "Developers", "Development_Servers", "Employees", "Executive",
           "Extranet", "Guests", "IoT", "Machine_Auth_AD", "Main",
           "Network_Services", "PCI_Servers", "Point_of_Sale_Systems",
           "Production", "Production_Servers", "Quarantine", "Test_Servers",
           "TrustSec_Devices", "Unknown"]


def test_healthy_org_passes_cleanly():
    ok, msg = d._sgt_evaluate(HEALTHY)
    assert ok is True
    assert d._result_contradicts_success(msg) is False
    assert "24 SGTs" in msg


def test_only_the_leftover_three_is_not_a_pass():
    """POD-25 / POD-24 earlier: BYOD, Employees, Quarantine and nothing else."""
    ok, msg = d._sgt_evaluate(["BYOD", "Employees", "Quarantine"])
    assert ok is False
    assert "Production" in msg and "Main" in msg and "IoT" in msg


def test_empty_org_is_not_a_pass():
    ok, msg = d._sgt_evaluate([])
    assert ok is False and "0 SGT" in msg


def test_one_missing_must_have_is_named():
    ok, msg = d._sgt_evaluate([x for x in HEALTHY if x != "Main"])
    assert ok is False
    assert msg.startswith("missing Main")


def test_production_servers_is_not_production():
    ok, msg = d._sgt_evaluate([x for x in HEALTHY if x != "Production"])
    assert ok is False and "missing Production" in msg


def test_duplicate_must_have_passes_but_is_degraded():
    ok, msg = d._sgt_evaluate(HEALTHY + ["Main"])
    assert ok is True
    assert msg.startswith(d.SGT_DUP_MARK)
    assert "Main ×2" in msg and "report this" in msg
    assert d._result_contradicts_success(msg) is True


def test_other_duplicates_are_reported_but_not_degraded():
    """POD-18, 2026-12-07: 27 tags = 24 + a second BYOD, Employees, Quarantine."""
    ok, msg = d._sgt_evaluate(HEALTHY + ["BYOD", "Employees", "Quarantine"])
    assert ok is True
    assert d._result_contradicts_success(msg) is False
    assert "other duplicates (not must-haves): BYOD ×2, Employees ×2, Quarantine ×2" in msg


def test_label_match_ignores_case_and_spaces():
    ok, _ = d._sgt_evaluate(["production ", "MAIN", "iot"])
    assert ok is True


def test_container_waits_longer_than_the_host_window():
    import ise_integrations as ise
    assert d.SGT_VERIFY_WINDOW_S == 40 * 60
    assert ise.SGT_IPC_DEADLINE_S > d.SGT_VERIFY_WINDOW_S


def test_literal_waits_match_their_constants():
    """test_host_ipc_contracts / test_host_capacity parse these lines as
    literals; keep them equal to the named constants the rest of the code uses."""
    import ise_integrations as ise
    root = Path(__file__).resolve().parent.parent
    dash = (root / "dashboard.py").read_text()
    isrc = (root / "ise_integrations.py").read_text()
    m = re.search(r"MAX_WAIT\s*=\s*(\d+)\s*\*\s*60", dash)
    assert int(m.group(1)) * 60 == d.SGT_VERIFY_WINDOW_S
    after = isrc[isrc.index("ise_sgt_trigger_"):]
    m = re.search(r"_deadline = _t\.time\(\) \+ (\d+)", after)
    assert int(m.group(1)) == ise.SGT_IPC_DEADLINE_S


class _Resp:
    def __init__(self, status, body):
        self.status, self._b = status, body

    def json(self):
        return self._b


class _Req:
    """Fake ctx.request: 27 labels served 10 per call regardless of limit."""
    def __init__(self, labels, status=200):
        self.labels, self.status, self.urls = labels, status, []

    def get(self, url, headers=None):
        self.urls.append((url, headers))
        off = int(re.search(r"offset=(\d+)", url).group(1))
        page = self.labels[off:off + 10]
        return _Resp(self.status, {"total": len(self.labels),
                                   "data": [{"label": x} for x in page]})


class _Ctx:
    def __init__(self, req):
        self.request = req


def test_fetch_pages_through_the_whole_list():
    labels = HEALTHY + ["BYOD", "Employees", "Quarantine"]
    req = _Req(labels)
    got = d._sgt_fetch_labels(_Ctx(req),
                              "https://x/identity/v2/organizations/1/security_group_tag?limit=10&offset=0",
                              "Bearer t")
    assert got == labels
    assert all("limit=100" in u for u, _ in req.urls)
    assert req.urls[0][1] == {"authorization": "Bearer t"}


def test_fetch_raises_on_http_error():
    import pytest
    with pytest.raises(RuntimeError):
        d._sgt_fetch_labels(_Ctx(_Req(HEALTHY, status=401)),
                            "https://x/security_group_tag?limit=10&offset=0", "")


def test_js_degraded_check_mirrors_python_markers():
    """The dashboard colours a step orange via JS stepIsDegraded; it must flag
    the same 'completed but wrong' texts as Python's _GREEN_BUT_WRONG."""
    src = (Path(__file__).resolve().parent.parent / "dashboard.py").read_text()
    js = src[src.index("function stepIsDegraded("):]
    js = js[:js.index("\n}\n")]
    for marker in d._GREEN_BUT_WRONG:
        assert marker in js, marker
