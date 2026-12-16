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
