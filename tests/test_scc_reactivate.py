"""ISE→SCC step 3 picks the right instance, proves it, retries, and self-heals.

POD-30, 2026-12-07: step 3 reached an Inactive instance with an empty
"Select instance" dropdown, matched li:has-text("ISE") (case-insensitive
substring — a sidebar item, not the option), clicked Activate with nothing
selected and reported "ISE instance pending". The card moved on, so Production,
Main and IoT never reached Secure Access and SGT verify degraded after 40 min.
A rerun repeated it exactly.

Run: uv run --with pytest python3 -m pytest tests/ -q
"""
import inspect
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dashboard as d  # noqa: E402
import ise_integrations as ise  # noqa: E402

# What POD-30's dropdown really held (read-only probe, 2026-12-07).
POD30_OPTS = [{"text": "ISE-POD-POD-30-6869", "value": "cscmi-9lv53xuzs"}]


# ── instance choice ──────────────────────────────────────────────────────────

def test_picks_own_instance():
    opts = [{"text": "ISE-POD-POD-18-0047", "value": "a"},
            {"text": "ISE-POD-POD-30-6869", "value": "b"}]
    assert ise._pick_scc_instance(opts, "POD-30")["value"] == "b"


def test_pod3_does_not_match_pod30():
    opts = [{"text": "ISE-POD-POD-30-6869", "value": "b"},
            {"text": "ISE-POD-POD-31-1111", "value": "c"}]
    assert ise._pick_scc_instance(opts, "POD-3") is None


def test_single_option_is_used():
    assert ise._pick_scc_instance(POD30_OPTS, "POD-30")["text"] == "ISE-POD-POD-30-6869"
    assert ise._pick_scc_instance([{"text": "ISE-other", "value": "x"}], "POD-30")["value"] == "x"


def test_several_foreign_or_none_is_refused():
    opts = [{"text": "ISE-POD-POD-18-0047", "value": "a"},
            {"text": "ISE-POD-POD-19-0048", "value": "b"}]
    assert ise._pick_scc_instance(opts, "POD-30") is None
    assert ise._pick_scc_instance([], "POD-30") is None
    assert ise._pick_scc_instance(None, "POD-30") is None


def test_selection_read_back():
    want = POD30_OPTS[0]
    empty = {"value": None, "label": "Select instance"}
    assert ise._scc_instance_selected(empty, want) is False
    assert ise._scc_instance_selected({"value": "cscmi-9lv53xuzs", "label": ""}, want) is True
    assert ise._scc_instance_selected({"value": None, "label": "ISE-POD-POD-30-6869"}, want) is True
    assert ise._scc_instance_selected(empty, None) is False


def test_step3_no_longer_uses_loose_ise_match():
    src = inspect.getsource(ise._phase_ise_scc_deactivate_reactivate_async)
    assert 'li:has-text("ISE")' not in src
    assert "_ise_select_scc_instance" in src
    # never Activate on an empty dropdown
    assert src.index("_ise_select_scc_instance") < src.index("Clicking Activate")
    assert "Activate not clicked" in src


def test_poll_reopens_configuration_after_reload():
    src = inspect.getsource(ise._phase_ise_scc_deactivate_reactivate_async)
    poll = src[src.index("Polling for Active confirmation"):]
    assert poll.index("page.reload()") < poll.index("_ise_open_scc_configuration")
    assert "_ise_scc_app_status" in poll


# ── retry with a fresh browser ───────────────────────────────────────────────

PENDING = (True, "ISE → SCC Deactivate+Reactivate completed — ISE instance pending: x")
ACTIVE = (True, "ISE → SCC Deactivate+Reactivate completed — ISE instance Active (x)")


def _fake_phase(monkeypatch, results):
    calls = []

    async def fake(pod_id, creds, session_path, log):
        calls.append(pod_id)
        return results[min(len(calls), len(results)) - 1]
    monkeypatch.setattr(ise, "_phase_ise_scc_deactivate_reactivate_async", fake)
    return calls


def test_retries_until_active(monkeypatch):
    calls = _fake_phase(monkeypatch, [PENDING, PENDING, ACTIVE])
    ok, msg = ise._run_scc_reactivate_with_retries("POD-30", {}, "", lambda s: None)
    assert len(calls) == 3
    assert ok and "instance Active" in msg and "[after 3 attempts]" in msg
    assert d._result_contradicts_success(msg) is False


def test_gives_up_after_three_and_stays_degraded(monkeypatch):
    calls = _fake_phase(monkeypatch, [PENDING])
    ok, msg = ise._run_scc_reactivate_with_retries("POD-30", {}, "", lambda s: None)
    assert len(calls) == ise.SCC_REACTIVATE_ATTEMPTS == 3
    assert ise._scc_reactivate_pending(ok, msg)
    assert d._result_contradicts_success(msg) is True     # card shows degraded


def test_active_first_time_no_retry(monkeypatch):
    calls = _fake_phase(monkeypatch, [ACTIVE])
    ok, msg = ise._run_scc_reactivate_with_retries("POD-30", {}, "", lambda s: None)
    assert len(calls) == 1 and "attempts" not in msg


def test_hard_failure_is_not_retried_here(monkeypatch):
    calls = _fake_phase(monkeypatch, [(False, "ISE login failed")])
    ok, _ = ise._run_scc_reactivate_with_retries("POD-30", {}, "", lambda s: None)
    assert ok is False and len(calls) == 1


def test_card_uses_the_retry_wrapper():
    src = inspect.getsource(ise.ise_run_card)
    assert "_run_scc_reactivate_with_retries" in src


def test_select_failure_message_is_degraded_marker():
    """An unselectable dropdown must still read as degraded, and be retried."""
    src = inspect.getsource(ise._phase_ise_scc_deactivate_reactivate_async)
    i = src.index("Activate not clicked")
    assert "instance pending" in src[i - 200:i]


# ── SGT verify self-heal ─────────────────────────────────────────────────────

def test_heal_runs_at_15_min_once():
    assert d.SGT_HEAL_AT_CHECK * 5 == 15
    src = inspect.getsource(d._host_sgt_verify)
    assert "heal_fn and heal is None and check_num >= SGT_HEAL_AT_CHECK" in src
    assert "_sgt_fail_reason(heal)" in src


def test_verify_job_wires_the_heal():
    src = inspect.getsource(d._sgt_verify_job)
    assert "heal_fn=lambda: _run_ise_reactivate_blocking" in src


def test_heal_container_runs_step3_only():
    src = inspect.getsource(d._run_ise_reactivate_blocking)
    assert "ise_reactivate_scc" in src and "ise_run_card" not in src


def test_fail_reason_names_the_broken_link():
    assert "propagation is incomplete" in d._sgt_fail_reason(None)
    r = d._sgt_fail_reason((False, "ISE instance pending: ..."))
    assert "not Active" in r
    r = d._sgt_fail_reason((True, "ISE instance Active"))
    assert "Connected" in r
