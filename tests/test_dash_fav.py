"""Classification of dCloud's dashboard automation (the iDAC 'dashboard' favorite)."""
import pytest

dashboard = pytest.importorskip("dashboard")
classify = dashboard._dash_fav_classify


def test_named_favorite_passes():
    assert classify({"bookmarks": [{"name": "Cisco SD-WAN", "idac": False},
                                   {"name": "Dashboard", "idac": False}]}) == ""


def test_idac_url_under_another_name_passes():
    assert classify({"bookmarks": [{"name": "Lab", "idac": True}]}) == ""


def test_single_bookmark_collapsed_to_dict_is_handled():
    # PowerShell 5 ConvertTo-Json turns a 1-item array into a bare object.
    assert classify({"bookmarks": {"name": "dashboard", "idac": False}}) == ""


def test_idac_request_failed_names_dcloud_error_without_urls():
    msg = classify({"bookmarks": [{"name": "Cisco SD-WAN", "idac": False}],
                    "log_exists": True, "log_has_idac": False,
                    "error": "2026-12-06 02:29:40,529 ERROR Failed to start session "
                             "automation. see https://example.invalid/x?k=secret"})
    assert msg.startswith("DASHBOARD AUTOMATION FAILED")
    assert "iDAC request failed" in msg
    assert "Failed to start session automation" in msg
    assert "secret" not in msg and "https://" not in msg


def test_url_in_log_but_not_copied():
    msg = classify({"bookmarks": [], "log_exists": True, "log_has_idac": True})
    assert "never copied" in msg


def test_missing_log():
    assert "never ran" in classify({"bookmarks": [], "log_exists": False})


def _gate(monkeypatch, fav, **kw):
    monkeypatch.setattr(dashboard, "_preflight_probe",
                        lambda pod, targets: ({t[0]: "" for t in targets}, ""))
    monkeypatch.setattr(dashboard, "_dashboard_fav_check", lambda pod, log: fav)
    detail = {}
    ok, msg = dashboard._preflight_gate("POD-TEST", ["pipeline"], log_fn=lambda m: None,
                                        detail=detail, **kw)
    return ok, msg, detail


def test_missing_favorite_blocks_even_with_every_host_up(monkeypatch):
    ok, msg, det = _gate(monkeypatch, ("failed", "DASHBOARD AUTOMATION FAILED — x"))
    assert ok is False
    assert msg.startswith("DASHBOARD AUTOMATION FAILED")
    assert det["dash_fail"] and det["degraded"]


def test_missing_favorite_can_be_overridden(monkeypatch):
    ok, msg, det = _gate(monkeypatch, ("failed", "DASHBOARD AUTOMATION FAILED — x"),
                         allow_override=True)
    assert ok is True and "dashboard automation FAILED" in msg
    assert det["dash_fail"]     # badge still shows it after an override


def test_unreadable_jump_host_does_not_block(monkeypatch):
    ok, msg, det = _gate(monkeypatch, ("unknown", "could not read the jump host (X)"))
    assert ok is True and "NOT checked" in msg
    assert det["dash_fail"] == "" and det["degraded"]


def test_exempt_pod_passes_clean(monkeypatch):
    ok, msg, det = _gate(monkeypatch, ("exempt", "exempt"))
    assert ok is True and det["dash_fail"] == "" and not det["degraded"]


def test_pod45_is_exempt_by_default():
    assert dashboard._dashboard_fav_check("POD-45", lambda m: None)[0] == "exempt"
