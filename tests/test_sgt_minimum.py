"""SGT verify must require the lab's full tag set, not "more than zero".

On 2026-10-11 PODs 3, 12 and 14 passed ise_sgt_verify with 2 tags while the
lab pushes 16 (counts above 16 are duplicates and fine).

Run: uv run --with pytest python3 -m pytest tests/ -q
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dashboard as d  # noqa: E402


def test_two_tags_is_not_a_pass():
    assert d._sgt_count_ok(2) is False


def test_exactly_the_lab_set_passes():
    assert d._sgt_count_ok(16) is True


def test_duplicates_above_the_set_pass():
    assert d._sgt_count_ok(28) is True


def test_none_is_not_a_pass():
    assert d._sgt_count_ok(0) is False


# ── 2026-12-07: duplicates are flagged, empty tables count as 0, longer window ──

def test_24_is_the_top_of_the_healthy_range():
    assert d._sgt_has_duplicates(24) is False
    assert d._result_contradicts_success(d._sgt_pass_message(24, "after 20m01s")) is False


def test_more_than_24_passes_but_reads_as_degraded():
    """POD-25 showed 27 tags: duplicate SGTs. The step passes (the tags are
    there) but its text must carry a WARN so the card marks it degraded."""
    msg = d._sgt_pass_message(27, "in Secure Access")
    assert d._sgt_count_ok(27) is True
    assert d._sgt_has_duplicates(27) is True
    assert d._result_contradicts_success(msg) is True
    assert "27" in msg and "duplicate" in msg.lower() and "Report this" in msg


def test_zero_total_is_zero_not_the_empty_row():
    """POD-24 logged '1 of 16' over a page that said '0 total': the fallback
    counted the 'No matches found' row."""
    body = "Security Group Tags\nSearch\n0 total\nName\nTag\nNo matches found"
    assert d._sgt_count_from_page(body, row_count=1) == 0


def test_total_label_wins_over_visible_rows():
    # 27 tags paginate 10 per page; the label is the real count.
    assert d._sgt_count_from_page("27 total\nBYOD 15", row_count=10) == 27


def test_no_label_and_no_matches_is_zero():
    assert d._sgt_count_from_page("Name Tag No matches found", row_count=1) == 0


def test_no_label_falls_back_to_rows():
    assert d._sgt_count_from_page("Name Tag BYOD 15 Employees 4", row_count=2) == 2


def test_container_waits_longer_than_the_host_window():
    import ise_integrations as ise
    assert d.SGT_VERIFY_WINDOW_S == 40 * 60
    assert ise.SGT_IPC_DEADLINE_S > d.SGT_VERIFY_WINDOW_S


def test_literal_waits_match_their_constants():
    """test_host_ipc_contracts / test_host_capacity parse these lines as
    literals; keep them equal to the named constants the rest of the code uses."""
    import re
    import ise_integrations as ise
    root = Path(__file__).resolve().parent.parent
    dash = (root / "dashboard.py").read_text()
    isrc = (root / "ise_integrations.py").read_text()
    m = re.search(r"MAX_WAIT\s*=\s*(\d+)\s*\*\s*60", dash)
    assert int(m.group(1)) * 60 == d.SGT_VERIFY_WINDOW_S
    after = isrc[isrc.index("ise_sgt_trigger_"):]
    m = re.search(r"_deadline = _t\.time\(\) \+ (\d+)", after)
    assert int(m.group(1)) == ise.SGT_IPC_DEADLINE_S
