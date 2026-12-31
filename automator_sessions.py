"""Keep the automator under Cisco's limit on open sign-in sessions.

Every automator sign-in leaves a Cloud Control session behind that lives for weeks. At 650 of them Cisco answers
the next sign-in with error=tokenlimit_reached and Cloud Control just shows its login page again: every card
is locked out (2026-12-31). So the automator ends its own old sessions, on its own Cisco account page.

SCC keeps working after the Cloud Control session it was opened from has ended (checked 2026-12-31), so a cut-off by
age is safe for other PODs, and for other proctors' Macs that sign in as the same automator.
"""
from __future__ import annotations

import datetime as _dt
import threading
import time
from urllib.parse import quote

PROFILE = "https://idbroker-b-us.webex.com/idb/profile#/tokens"
TOKENS = "https://idbroker-b-us.webex.com/idb/oauth2/v1/tokens/user"
CLIENT = "Cloud-Control"
EVERY_S = 30 * 60       # housekeeping at most this often per process
MAX_AGE_MIN = 60        # routine: end sessions older than this
FULL_AGE_MIN = 15       # at the limit: free as much as possible
BATCH = 6

_LOCK = threading.Lock()
_last = {"t": 0.0}


def stale_ids(sessions: list, max_age_min: int, now: _dt.datetime | None = None) -> list:
    """Ids of the Cloud Control sessions created more than max_age_min ago. An unreadable date is left alone."""
    now = now or _dt.datetime.now(_dt.timezone.utc)
    out = []
    for s in sessions:
        try:
            made = _dt.datetime.strptime(str(s.get("create_time", ""))[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        old = now - made.replace(tzinfo=_dt.timezone.utc) > _dt.timedelta(minutes=max_age_min)
        if old and s.get("client_name") == CLIENT and s.get("token_id"):
            out.append(s["token_id"])
    return out


def _end_old(browser, form: str, max_age_min: int, log) -> int:
    ctx = browser.new_context()
    try:
        pg = ctx.new_page()
        pg.set_content(form)
        for _ in range(25):  # signed in at the identity service once it hands over to Cloud Control
            pg.wait_for_timeout(1000)
            if pg.url.startswith("https://cloud.cisco.com/"):
                break
        else:
            raise RuntimeError("automator sign-in did not get past the identity service")
        with pg.expect_response(lambda r: r.url == TOKENS and r.request.method == "GET", timeout=45_000) as got:
            pg.goto(PROFILE, timeout=45_000)
        resp = got.value
        if not resp.ok:
            raise RuntimeError(f"session list answered {resp.status}")
        sessions = resp.json().get("data") or []
        ids = stale_ids(sessions, max_age_min)
        auth = resp.request.headers.get("authorization", "")
        ended = 0
        for i in range(0, len(ids), BATCH):
            codes = pg.evaluate("""([urls, auth]) => Promise.all(urls.map(u =>
                fetch(u, {method: 'DELETE', headers: {authorization: auth}}).then(r => r.status).catch(() => 0)))""",
                                [[f"{TOKENS}?refreshtokens={quote(t, safe='')}" for t in ids[i:i + BATCH]], auth])
            ended += codes.count(204)
            bad = [c for c in codes if c != 204]
            if bad:
                log(f"automator sessions: ending some failed ({sorted(set(bad))}); the rest wait for next time")
                break
        log(f"automator sessions: {len(sessions)} open, ended {ended} older than {max_age_min} min")
        return ended
    finally:
        ctx.close()


def housekeeping(browser, form: str, log, at_limit: bool = False) -> int:
    """End the automator's old sessions when due (or now, at the limit). Never raises: a run must not die of it."""
    if not at_limit and (time.time() - _last["t"] < EVERY_S or _LOCK.locked()):
        return 0
    with _LOCK:
        if not at_limit and time.time() - _last["t"] < EVERY_S:
            return 0
        _last["t"] = time.time()
        try:
            return _end_old(browser, form, FULL_AGE_MIN if at_limit else MAX_AGE_MIN, log)
        except Exception as e:  # noqa: BLE001  Playwright has its own error types; this is best effort
            log(f"automator sessions: housekeeping failed ({type(e).__name__}: {str(e).splitlines()[0][:100]})")
            return 0
