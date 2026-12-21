from duo_automation import _mask_key


def test_mask_key_keeps_only_a_prefix():
    assert _mask_key("DIABCDEFGHIJKLMNOPQR") == "DIAB…"
    assert "EFGH" not in _mask_key("DIABCDEFGHIJKLMNOPQR")


def test_mask_key_empty_is_na():
    assert _mask_key("") == "n/a"
    assert _mask_key(None) == "n/a"
