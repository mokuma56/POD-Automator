"""Tests for new-session detection on the Duo card.

Regression cover for the bug that would have broken every POD on the first lab
session after rollout: a new session maps fresh PODs onto the SAME SCC orgs but
gives each pod a BRAND NEW Duo org. org_credentials is keyed by the SCC org
number, so the previous session's Duo credentials survive under a key that is
still valid — and duo_passkey_bootstrap's presence check read that as "already
has Admin API credentials — nothing to do". The card went green having
configured nothing, or worse configured the previous session's tenant.

The two directions both matter, so both are covered here:
  - a rotated session MUST clear the stale Duo credentials, and
  - an unreachable jump host MUST NOT, because wiping good credentials on a
    WinRM blip turns a transient outage into a full rebuild.

Run: uv run --with pytest python3 -m pytest tests/ -q
"""
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import duo_automation as da  # noqa: E402

OLD_URL = "https://idac.cat-dcloud.com/?id=SESSION-ONE&token=aaaaaaaaaaaaaaaa"
NEW_URL = "https://idac.cat-dcloud.com/?id=SESSION-TWO&token=bbbbbbbbbbbbbbbb"

# Populated by the previous session; every one describes that session's Duo org.
STALE_DUO = {
    "duo_ikey": "DIOLDOLDOLDOLDOLDOLD",
    "duo_skey": "oldsecret",
    "duo_host": "api-old1234.duosecurity.com",
    "duo_admin_email": "x-arch-duo-old@corp.pseudoco.com",
    "duo_admin_password": "oldpw",
    "duo_admin_host": "admin-old1234.duosecurity.com",
    "duo_passkey_cred": '[{"rpId": "admin-old1234.duosecurity.com"}]',
    "duo_passkey_hwm": 7,
    "duo_admin_totp_secret": "OLDTOTPSECRET",
    "duo_saml_app_ikey": "DIOLDSAMLAPPOLDSAMLA",
    "authproxy_ikey": "DIOLDPROXYOLDPROXYOL",
    "authproxy_skey": "oldproxysecret",
    "authproxy_cfg": "[cloud]\nikey=DIOLDPROXYOLDPROXYOL\n",
    "authproxy_enroll_blob": "b64oldblob",
    "authproxy_blob_saved_at": "2026-08-30T10:00:00Z",
    "authproxy_sso_cfg": "[sso]\nold\n",
}

# Stable across sessions — the SCC/SA orgs are reused, so these must SURVIVE.
STABLE = {
    "scc_api_key": "scc-key",
    "scc_api_secret": "scc-secret",
    "sa_org_id": "9999999",
    "sa_api_key": "sa-key",
    "sa_api_secret": "sa-secret",
    "cdfmc_host": "cisco-pseudoco-518.app.us.cdo.cisco.com",
    "cdfmc_api_token": "cdfmc-token",
    "pxgrid_cloud_email": "px@example.com",
    "meraki_org_id": "123456",
    # Secure Access owns these and its org is stable, so they are deliberately
    # NOT in DUO_SESSION_SCOPED_COLUMNS — the token has its own validity probe.
    "sa_scim_token": "sa-scim-token",
    "sa_scim_url": "https://api.sse.cisco.com/scim/v2",
}


def _make_db(tmp_path, *, stored_url):
    db = tmp_path / "pod_state.db"
    cols = sorted(set(STALE_DUO) | set(STABLE) | {"idac_url"})
    conn = sqlite3.connect(db)
    # duo_passkey_hwm is INTEGER in the real schema (data/pod_state.db), every
    # other session-scoped column is TEXT. Mirroring that mixed typing here is
    # what exposed the 2026-09-27 bug: (prev[c] or "").strip() crashed with
    # "'int' object has no attribute 'strip'" on this one column, on every
    # single call that reached it in production — an all-TEXT synthetic schema
    # here would never have caught it.
    coldefs = ", ".join(
        f"{c} INTEGER DEFAULT 0" if c == "duo_passkey_hwm" else f"{c} TEXT DEFAULT ''"
        for c in cols)
    conn.execute(
        "CREATE TABLE org_credentials (org_number TEXT PRIMARY KEY, "
        "updated_at TEXT, " + coldefs + ")")
    conn.execute("CREATE TABLE pods (pod_id TEXT PRIMARY KEY, scc_org TEXT)")
    conn.execute("INSERT INTO pods VALUES ('POD-5', 'cisco-pseudoco-518--x.app.us.cdo.cisco.com')")
    values = {**STALE_DUO, **STABLE, "idac_url": stored_url}
    conn.execute(
        "INSERT INTO org_credentials (org_number, " + ", ".join(values) + ") "
        "VALUES (?" + ", ?" * len(values) + ")",
        ["518"] + list(values.values()))
    conn.commit()
    conn.close()
    return str(db)


def _row(db_path):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        return dict(conn.execute(
            "SELECT * FROM org_credentials WHERE org_number='518'").fetchone())
    finally:
        conn.close()


@pytest.fixture(autouse=True)
def no_retry_waits(monkeypatch):
    """The session-log retries wait 10s/20s in production; not in tests."""
    monkeypatch.setattr(da, "_SESSION_READ_RETRY_WAITS", (0, 0))


def _reads(monkeypatch, *results):
    """Make read_idac_url_from_session return these in order; count calls."""
    calls = []
    seq = list(results)

    def _fake(pod_id, log=None):
        calls.append(pod_id)
        return seq.pop(0) if seq else results[-1]
    monkeypatch.setattr(da, "read_idac_url_from_session", _fake)
    monkeypatch.setattr(da, "idac_duo_admin_email",
                        lambda idac_url, log=None: STALE_DUO["duo_admin_email"])
    return calls


@pytest.fixture
def fake_session(monkeypatch):
    """Control what the jump host's session log and the iDAC card appear to say.

    The card defaults to listing the SAME admin as the stored row, so tests
    that are only about the URL keep their meaning (and never open a browser).
    """
    def _set(url, card_admin=STALE_DUO["duo_admin_email"]):
        monkeypatch.setattr(da, "read_idac_url_from_session",
                            lambda pod_id, log=None: url)
        monkeypatch.setattr(da, "idac_duo_admin_email",
                            lambda idac_url, log=None: card_admin)
    return _set


def test_same_url_but_new_admin_on_the_card_clears(tmp_path, fake_session):
    """POD-2 / POD-6, 2026-09-28: the iDAC URL survived a dCloud reset while the
    card listed a new, never-activated Duo admin. Returning "unchanged" drove
    the previous org and hit POD-2's locked admin."""
    db = _make_db(tmp_path, stored_url=OLD_URL)
    fake_session(OLD_URL, card_admin="x-arch-duo-sjc059e41@corp.pseudoco.com")

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "rotated"

    row = _row(db)
    for col in STALE_DUO:
        expected = 0 if col == "duo_passkey_hwm" else ""
        assert row[col] == expected, f"{col} still holds the previous org's value"
    for col, expected in STABLE.items():
        assert row[col] == expected


def test_same_url_and_unreadable_card_stops_and_changes_nothing(tmp_path, fake_session):
    """Unknown is not "different": clearing an activated admin in the same
    session is what locked two admins out on 2026-08-31. But unknown is not
    "same" either — see the POD-23 test below — so the card must stop."""
    db = _make_db(tmp_path, stored_url=OLD_URL)
    fake_session(OLD_URL, card_admin="")

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "unreadable"
    row = _row(db)
    for col, val in STALE_DUO.items():
        assert row[col] == val, f"{col} was changed on an unreadable card"


def test_pod23_slow_card_retries_then_stops(tmp_path, monkeypatch):
    """POD-23, 2026-12-07: the iDAC card timed out once, the check returned
    "unchanged" on the matching URL, and the whole card ran against an old RTP
    session's Duo org. Now the card is re-read, and if it stays unreadable the
    check stops instead of trusting the stored admin."""
    db = _make_db(tmp_path, stored_url=OLD_URL)
    monkeypatch.setattr(da, "read_idac_url_from_session",
                        lambda pod_id, log=None: OLD_URL)
    reads = []
    monkeypatch.setattr(da, "idac_duo_admin_email",
                        lambda idac_url, log=None: reads.append(1) or "")
    logs = []

    assert da.duo_refresh_session_scope("POD-23", db, "518", log=logs.append) == "unreadable"
    assert len(reads) == 1 + len(da._SESSION_READ_RETRY_WAITS)
    assert any("could not read the Duo admin from the iDAC card" in m for m in logs)
    assert _row(db)["duo_admin_email"] == STALE_DUO["duo_admin_email"]


def test_slow_card_that_answers_on_retry_still_detects_new_admin(tmp_path, monkeypatch):
    db = _make_db(tmp_path, stored_url=OLD_URL)
    monkeypatch.setattr(da, "read_idac_url_from_session",
                        lambda pod_id, log=None: OLD_URL)
    seq = ["", "x-arch-duo-sjcc9c3b9@corp.pseudoco.com"]
    monkeypatch.setattr(da, "idac_duo_admin_email",
                        lambda idac_url, log=None: seq.pop(0) if seq else "")

    assert da.duo_refresh_session_scope("POD-23", db, "518", log=lambda m: None) == "rotated"
    assert _row(db)["duo_admin_email"] == ""


def test_admin_comparison_ignores_case(tmp_path, fake_session):
    db = _make_db(tmp_path, stored_url=OLD_URL)
    fake_session(OLD_URL, card_admin=STALE_DUO["duo_admin_email"].upper())

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "unchanged"


# Leaf text blocks as POD-2's iDAC page rendered them, 2026-09-28.
POD2_BLOCKS = ["ThousandEyes", "Login details", "Email", "te@corp.pseudoco.com",
               "Cisco Duo", "Login details", "Email",
               "x-arch-duo-sjc059e41@corp.pseudoco.com", "Suggested Password", "pw",
               "IOT User Email", "lee@sjc16.corp.pseudoco.com",
               "PROD User Email", "kit@sjc16.corp.pseudoco.com", "Activate Account"]


def test_card_email_is_the_duo_admin_not_thousandeyes_or_a_user():
    assert da._idac_duo_email_from_blocks(POD2_BLOCKS) == \
        "x-arch-duo-sjc059e41@corp.pseudoco.com"


def test_card_without_a_duo_section_reads_as_unknown():
    assert da._idac_duo_email_from_blocks(["ThousandEyes", "Email", "te@x.com"]) == ""
    assert da._idac_duo_email_from_blocks([]) == ""


def test_new_session_clears_stale_duo_credentials(tmp_path, fake_session):
    """The whole point: a changed iDAC URL means a new Duo org."""
    db = _make_db(tmp_path, stored_url=OLD_URL)
    fake_session(NEW_URL)

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "rotated"

    row = _row(db)
    for col in STALE_DUO:
        expected = 0 if col == "duo_passkey_hwm" else ""
        assert row[col] == expected, f"{col} still holds the previous session's value"
    assert row["idac_url"] == NEW_URL


def test_new_session_preserves_the_stable_orgs(tmp_path, fake_session):
    """Clearing must be surgical — SCC/SA/cdFMC/Meraki orgs are reused."""
    db = _make_db(tmp_path, stored_url=OLD_URL)
    fake_session(NEW_URL)

    da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None)

    row = _row(db)
    for col, expected in STABLE.items():
        assert row[col] == expected, f"{col} was cleared but its org is stable"


def test_same_session_changes_nothing(tmp_path, fake_session):
    db = _make_db(tmp_path, stored_url=OLD_URL)
    fake_session(OLD_URL)

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "unchanged"

    row = _row(db)
    for col, expected in STALE_DUO.items():
        assert row[col] == expected


def test_unreachable_jump_host_never_wipes_credentials(tmp_path, fake_session):
    """A WinRM blip must not be mistaken for a rotated session.

    read_idac_url_from_session returns "" for every failure mode it has — no
    jump host, no log file, no match — so an empty result proves nothing about
    the session and must leave working credentials in place.
    """
    db = _make_db(tmp_path, stored_url=OLD_URL)
    fake_session("")

    # Stored Duo state that cannot be tied to this session: the callers stop.
    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "unreadable"

    row = _row(db)
    for col, expected in STALE_DUO.items():
        assert row[col] == expected
    assert row["idac_url"] == OLD_URL


def test_no_stored_url_also_clears(tmp_path, fake_session):
    """An empty stored URL is NOT a safe case — it must clear too.

    A new session remaps PODs onto different SCC orgs from the pool, so a POD can
    land on an org carrying duo_ikey/skey/host from some older run with no iDAC
    URL beside them. Org 507 was in exactly that state on 2026-09-01. Treating it
    as "rotation unproven" left the stale credentials in place, and if the old Duo
    org still answers /admin/v1/info/summary the card configures the WRONG tenant.

    Stored Duo credentials are trustworthy only when the stored URL EXACTLY
    matches the live one; absent counts as not matching.
    """
    db = _make_db(tmp_path, stored_url="")
    fake_session(NEW_URL)

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "rotated"

    row = _row(db)
    assert row["idac_url"] == NEW_URL
    for col in STALE_DUO:
        expected = 0 if col == "duo_passkey_hwm" else ""
        assert row[col] == expected, f"{col} survived with no matching iDAC URL"
    for col, expected in STABLE.items():
        assert row[col] == expected, f"{col} was cleared but its org is stable"


def test_nothing_to_clear_reports_stored(tmp_path, fake_session):
    """A genuinely fresh org has no Duo state, so say so rather than crying
    rotation — the distinction is what makes the log line meaningful."""
    db = _make_db(tmp_path, stored_url="")
    conn = sqlite3.connect(db)
    conn.execute("UPDATE org_credentials SET "
                 + ", ".join(f"{c}=''" for c in STALE_DUO)
                 + " WHERE org_number='518'")
    conn.commit()
    conn.close()
    fake_session(NEW_URL)

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "stored"
    assert _row(db)["idac_url"] == NEW_URL


def test_scoped_columns_all_exist_in_the_real_schema():
    """A typo in DUO_SESSION_SCOPED_COLUMNS would silently narrow the clear —
    the UPDATE filters to columns that exist, so a misspelling is not an error.
    """
    db = Path(__file__).resolve().parent.parent / "data" / "pod_state.db"
    if not db.exists():
        pytest.skip("no local pod_state.db")
    conn = sqlite3.connect(db)
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(org_credentials)")}
    finally:
        conn.close()
    missing = [c for c in da.DUO_SESSION_SCOPED_COLUMNS if c not in cols]
    assert not missing, f"not real columns: {missing}"


# ── Unreadable session log (POD-3, 2026-11-30) ───────────────────────────────
# One timed-out read made the card keep org 5001's stored credentials, which
# belonged to a PREVIOUS session's Duo org, and configure that org end to end.
# The jump host answered a second later. So: retry, and if it stays unreadable
# while stored Duo state exists, stop instead of using it. Never clear.

def test_a_blip_then_a_good_read_is_handled_normally(tmp_path, monkeypatch):
    db = _make_db(tmp_path, stored_url=OLD_URL)
    calls = _reads(monkeypatch, "", OLD_URL)

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "unchanged"
    assert len(calls) == 2


def test_a_blip_then_a_new_session_still_clears(tmp_path, monkeypatch):
    db = _make_db(tmp_path, stored_url=OLD_URL)
    _reads(monkeypatch, "", "", NEW_URL)

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "rotated"
    assert _row(db)["duo_ikey"] == ""


def test_still_unreadable_after_retries_stops_and_keeps_everything(tmp_path, monkeypatch):
    db = _make_db(tmp_path, stored_url=OLD_URL)
    calls = _reads(monkeypatch, "")

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "unreadable"
    assert len(calls) == 1 + len(da._SESSION_READ_RETRY_WAITS)
    row = _row(db)
    for col, expected in STALE_DUO.items():
        assert row[col] == expected


def test_unreadable_with_nothing_stored_does_not_block(tmp_path, monkeypatch):
    """A fresh org has no stale state to misuse, so the card may carry on."""
    db = _make_db(tmp_path, stored_url="")
    conn = sqlite3.connect(db)
    conn.execute("UPDATE org_credentials SET " + ", ".join(
        f"{c}=" + ("0" if c == "duo_passkey_hwm" else "''") for c in STALE_DUO)
        + " WHERE org_number='518'")
    conn.commit(); conn.close()
    _reads(monkeypatch, "")

    assert da.duo_refresh_session_scope("POD-5", db, "518", log=lambda m: None) == "unavailable"


def test_duo_run_card_stops_before_any_step_when_unreadable(tmp_path, monkeypatch):
    db = _make_db(tmp_path, stored_url=OLD_URL)
    _reads(monkeypatch, "")

    def _must_not_run(*a, **k):
        raise AssertionError("a Duo step ran against unproven credentials")
    monkeypatch.setattr(da, "duo_passkey_bootstrap", _must_not_run)

    ok, msg = da.duo_run_card("POD-5", db, log=lambda m: None)

    assert ok is False
    assert msg == da._SESSION_UNREADABLE_MSG
    conn = sqlite3.connect(db)
    steps = dict(conn.execute("SELECT step_name, status FROM duo_steps").fetchall())
    conn.close()
    assert steps.get("bootstrap") == "failed"
    assert all(v != "completed" for v in steps.values())
