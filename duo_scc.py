"""DUO-SCC add-on: a persistent Duo inside a PseudoCo SCC org, bound each session to one POD's AD.

Not the "duo" card. That one builds a brand-new Duo org per dCloud session from the iDAC card (passkey
bootstrap, session-scoped org_credentials columns). Here the Duo account was enabled once inside the
PseudoCo SCC org and survives sessions; each run only binds it to the POD in front of it:

  scope_check   POD -> PseudoCo org; org keys file present; refuse if the duo card owns this POD
  admin_access  Admin API keys answer; automator opens the Duo Admin Panel through Cloud Control -> SCC
  release_prev  if the org was bound to a different POD last time, stop that POD's Auth Proxy
  ad_connect    AD connection in Duo (created once, reused) + its [cloud] keys written to this POD's AD1
  ad_sync       Sync Now
  sa_scim       Secure Access SCIM token + Duo "Cisco Secure Access" app (org-once), users land, stale pruned
  sso_saml      SAML trust Duo <-> Secure Access (org-once; re-checked each bind)
  sso_authsource  AD auth source, permitted domain, routing rule; Auth Proxy enrolled with Duo SSO (per bind)
  mfa_policy    Global Policy: no MFA for the lab (org-once)
  sso_test      Secure Access -> DuoSSO -> Test Configuration as a lab user
  verify        Duo users == AD members of IoT/MAIN/PROD, DuoAuthProxy Running with [cloud] + [sso]

Steps sa_scim..sso_test reuse the duo card's functions under duo_automation.org_mode(OrgCtx): keys come
from and go to the org json, and sign-ins are the automator's (no passkey, no iDAC).

Org keys live only in ~/.one_lab_automator/duo/<org>.json (mode 600), never in pod_state.db: the
org_credentials row for the same org holds the duo card's session-scoped keys and gets wiped. The automator
SAML key stays in ~/.one_lab_automator; the sign-in form is minted by one_lab_proctor/sso/automator_login.py
--form and read through a pipe. Mac only: never deploy this to node2 or another host.
"""
from __future__ import annotations

import contextlib
import datetime as _dt
import json
import os
import re
import sqlite3
import stat
from pathlib import Path

DUO_SCC_STEPS = ["scope_check", "admin_access", "release_prev", "ad_connect", "ad_sync",
                 "sa_scim", "sso_saml", "sso_authsource", "mfa_policy", "sso_test", "verify", "proxy_cleanup"]
DUO_SCC_LABELS = {
    "scope_check": "Scope Check (POD ↔ Org)",
    "admin_access": "Duo Admin Access",
    "release_prev": "Release Previous POD",
    "ad_connect": "AD Connection + Auth Proxy",
    "ad_sync": "AD Directory Sync",
    "sa_scim": "SA SCIM + Users",
    "sso_saml": "SAML Metadata Exchange",
    "sso_authsource": "Duo SSO Auth Source",
    "mfa_policy": "Lab MFA Policy",
    "sso_test": "SSO Login Test",
    "verify": "Verify Users + Proxy",
    "proxy_cleanup": "Clean Up Old Proxies",
}
NOT_BUILT: set = set()
# Phase-2 failures are reported but do not stop the card (same policy as the duo card): each is independent
# enough that the next one still tells you something.
# proxy_cleanup is housekeeping: the POD is already bound and verified when it runs.
SOFT_STEPS = {"sa_scim", "sso_saml", "sso_authsource", "mfa_policy", "sso_test", "proxy_cleanup"}
SSO_STEPS = ("sa_scim", "sso_saml", "sso_authsource", "mfa_policy", "sso_test")
AD_GROUPS = ("IoT", "MAIN", "PROD")

ORG_DIR = Path.home() / ".one_lab_automator" / "duo"
_DI = re.compile(r"DI[A-Z0-9]{18}")


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mask(s) -> str:
    """Integration keys out of anything that reaches a log line or a step result."""
    return _DI.sub("DI…", str(s))


# ── steps table ──────────────────────────────────────────────────────────────

def ensure_table(db_path: str) -> None:
    with contextlib.closing(sqlite3.connect(db_path)) as c, c:
        c.execute("""CREATE TABLE IF NOT EXISTS duo_scc_steps (
            pod_id TEXT, step_name TEXT, status TEXT DEFAULT 'pending', result TEXT DEFAULT '',
            started_at TEXT, completed_at TEXT, PRIMARY KEY (pod_id, step_name))""")


def step_set(pod_id: str, step: str, status: str, result: str, db_path: str) -> None:
    now = _now()
    with contextlib.closing(sqlite3.connect(db_path)) as c, c:
        c.execute("""INSERT INTO duo_scc_steps (pod_id, step_name, status, result, started_at, completed_at)
            VALUES (?,?,?,?,?,?) ON CONFLICT(pod_id, step_name) DO UPDATE SET
              status=excluded.status, result=excluded.result,
              started_at=COALESCE(excluded.started_at, started_at), completed_at=excluded.completed_at""",
                  (pod_id, step, status, mask(result)[:1000],
                   now if status == "running" else None,
                   now if status in ("completed", "failed", "skipped") else None))


def get_steps(pod_id: str, db_path: str) -> dict:
    ensure_table(db_path)
    with contextlib.closing(sqlite3.connect(db_path)) as c:
        c.row_factory = sqlite3.Row
        rows = c.execute("SELECT * FROM duo_scc_steps WHERE pod_id=?", (pod_id,)).fetchall()
    return {r["step_name"]: dict(r) for r in rows}


def reset_steps(pod_id: str, db_path: str) -> None:
    ensure_table(db_path)
    with contextlib.closing(sqlite3.connect(db_path)) as c, c:
        c.execute("DELETE FROM duo_scc_steps WHERE pod_id=?", (pod_id,))


# ── org keys file ────────────────────────────────────────────────────────────

def org_file(org: str) -> Path:
    if not re.fullmatch(r"\d{3,4}", str(org)):
        raise ValueError(f"bad org {org!r}")
    return ORG_DIR / f"{org}.json"


def load_org(org: str) -> dict:
    p = org_file(org)
    if not p.exists():
        raise FileNotFoundError(f"no DUO-SCC keys for org {org} ({p} missing): run the base setup for this "
                                "org first (Duo enabled in SCC + Admin API application)")
    mode = stat.S_IMODE(p.stat().st_mode)
    if mode & 0o077:
        raise PermissionError(f"{p} is mode {oct(mode)}; must be 600")
    oc = json.loads(p.read_text())
    if not (oc.get("admin_api") or {}).get("skey"):
        raise ValueError(f"{p} has no Admin API keys")
    oc["org"] = str(org)
    return oc


def save_org_field(org: str, **fields) -> None:
    """Update non-secret bookkeeping (bound_pod, ...) without loosening the file mode."""
    p = org_file(org)
    oc = json.loads(p.read_text())
    oc.update(fields)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(oc, f, indent=1)
    os.replace(tmp, p)


def org_for_pod(pod_id: str, db_path: str) -> str:
    """POD -> PseudoCo org number; one rule for every card (automator_mode)."""
    import automator_mode
    return automator_mode.org_for_pod(pod_id, db_path)


def duo_card_conflict(pod_id: str, db_path: str) -> str:
    """Non-empty when the old duo card owns this POD (both would point AD1's proxy at their own Duo)."""
    with contextlib.closing(sqlite3.connect(db_path)) as c:
        row = c.execute("SELECT run_addons FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        addons = [a.strip() for a in ((row[0] if row else "") or "").split(",")]
        if "duo" in addons:
            return f"{pod_id} has the duo card selected (run_addons={row[0]!r})"
        try:
            run = c.execute("SELECT step_name FROM duo_steps WHERE pod_id=? AND status='running'",
                            (pod_id,)).fetchone()
        except sqlite3.OperationalError:
            run = None
        if run:
            return f"the duo card is running on {pod_id} (step {run[0]})"
    return ""


def owns_pod(pod_id: str, db_path: str) -> str:
    """Non-empty when DUO-SCC has this POD's org bound to this POD (the duo card must not run there)."""
    try:
        org = org_for_pod(pod_id, db_path)
        p = org_file(org)
        bound = json.loads(p.read_text()).get("bound_pod", "") if p.exists() else ""
    except (LookupError, ValueError, OSError, sqlite3.Error, json.JSONDecodeError):
        return ""
    if bound == pod_id:
        return (f"DUO-SCC has PseudoCo-{org}'s persistent Duo bound to {pod_id} (AD1's Auth Proxy points at it); "
                f"the duo card would bootstrap a session Duo and repoint the proxy. Use the DUO-SCC tab")
    return ""


# ── automator → Duo Admin Panel ──────────────────────────────────────────────

def _mint_form(org: str) -> str:
    import automator_sso  # this Mac's ~/.one_lab_automator (imported from the encrypted bundle on a proctor's Mac)
    try:
        return automator_sso.form_html(org)
    except automator_sso.NotSetUp as e:
        raise RuntimeError(f"automator sign-in not available: {e}") from None


def _topbar_click(page, label: str, wait_s: int = 45) -> None:
    """Click a Cloud Control top-bar item. The bar renders late (seen: 'Security' absent ~5 s after
    home loaded, 2026-12-16), so poll for it rather than failing on the first look."""
    import time
    deadline = time.time() + wait_s
    while True:
        xy = page.evaluate("""l=>{for(const e of document.querySelectorAll('a,button,[role=tab],[role=link],div,span')){
            const r=e.getBoundingClientRect();
            if(r.top<60&&r.height>0&&r.height<60&&(e.innerText||'').trim()===l)return [r.x+r.width/2,r.y+r.height/2]}
            return null}""", label)
        if xy:
            page.mouse.click(*xy)
            return
        if time.time() > deadline:
            raise RuntimeError(f"Cloud Control top bar has no {label!r} after {wait_s}s")
        page.wait_for_timeout(2000)


CC_HOME = "https://cloud.cisco.com/home"


def _open_security(ctx, pg, org: str, log, tries: int = 2):
    """Click Security on Cloud Control's home page pg and return the page SCC opened in.

    Now and then the click does nothing and Cloud Control stays on /home/assistant (POD-2, 2026-12-31: 1 of ~40
    entries that run; the next one worked 18 s later), so reload home and click once more. A screenshot is
    kept when the last try fails too."""
    before = [p for p in ctx.pages if p is not pg]
    mine = lambda: [p for p in ctx.pages if p not in before]
    for attempt in range(1, tries + 1):
        try:
            _topbar_click(pg, "Security")
            # Wait for SCC itself, not the sign-on hop: sign-on.security.cisco.com also contains
            # "security.cisco.com".
            for _ in range(30):
                pg.wait_for_timeout(2000)
                for p in reversed(mine()):
                    if p.url.startswith("https://security.cisco.com/"):
                        return p
            why = f"Security did not open SCC ({mine()[-1].url.split('?')[0][:70]})"
        except RuntimeError as e:  # _topbar_click: no Security item in the bar
            why = str(e)
        if attempt < tries:
            log(f"{why}: reloading Cloud Control and trying again ({attempt + 1} of {tries})")
            for p in mine():
                if p is not pg:
                    p.close()  # a half-open sign-on tab would be mistaken for SCC's
            pg.goto(CC_HOME, timeout=90_000)
            pg.wait_for_timeout(5000)
    shot = Path(os.environ.get("TMPDIR", "/tmp")) / f"duo_scc_{org}_nosecurity.png"
    with contextlib.suppress(Exception):
        mine()[-1].screenshot(path=str(shot))
    raise RuntimeError(f"{why}, {tries} tries (screenshot {shot})")


def _cc_sign_in(pg, org: str) -> str:
    """Post the automator's SAML form in pg and wait for Cloud Control home. "limit" = Cisco refused another
    session; "" = anything else (the caller checks where pg ended up)."""
    refused = []
    watch = lambda r: refused.append(1) if "error=tokenlimit_reached" in r.url else None
    pg.on("request", watch)
    try:
        pg.set_content(_mint_form(org))
        for _ in range(25):
            pg.wait_for_timeout(2000)
            if refused:
                return "limit"
            if pg.url.startswith(CC_HOME):
                break
        return ""
    finally:
        pg.remove_listener("request", watch)


def enter_scc(ctx, org: str, oc: dict, log):
    """Automator, inside an existing browser context: CC (SAML) → top-bar Security → SCC.

    Returns (scc_page, enterprise_id). A direct goto to security.cisco.com lands on Security Cloud
    Sign On, so SCC is entered through the CC top bar.
    """
    import automator_sessions
    automator_sessions.housekeeping(ctx.browser, _mint_form(org), log)
    pg = ctx.new_page()
    if _cc_sign_in(pg, org) == "limit":
        log("the automator is at Cisco's limit of open sign-in sessions: ending old ones and trying again")
        automator_sessions.housekeeping(ctx.browser, _mint_form(org), log, at_limit=True)
        if _cc_sign_in(pg, org) == "limit":
            raise RuntimeError("automator sign-in refused: too many open sessions (tokenlimit_reached), and ending "
                               "the old ones did not help")
    if not pg.url.startswith(CC_HOME):
        raise RuntimeError(f"automator did not reach Cloud Control home ({pg.url.split('?')[0][:70]})")
    pg.wait_for_timeout(5000)
    scc = _open_security(ctx, pg, org, log)
    scc.wait_for_timeout(5000)
    log("SCC open as automator")
    return scc, oc.get("enterprise_id", "")


class OrgCtx:
    """What duo_automation.org_mode needs: the org json as an org_credentials-shaped row, saves back to
    the json, and the automator's sign-ins."""

    def __init__(self, pod_id: str, org: str, oc: dict):
        self.pod_id, self.org, self.oc = pod_id, org, oc

    @property
    def row(self) -> dict:
        a, oc = self.oc.get("admin_api") or {}, self.oc
        return {
            "org_number": self.org, "idac_url": "",
            "duo_admin_host": oc.get("admin_host", ""),
            "duo_ikey": a.get("ikey", ""), "duo_skey": a.get("skey", ""), "duo_host": a.get("host", ""),
            "sa_org_id": str(oc.get("sa_org_id", "")), "scc_org_uuid": oc.get("enterprise_id", ""),
            **{k: oc.get(k, "") for k in ("duo_saml_app_ikey", "sa_scim_token", "sa_scim_url",
                                          "sa_saml_profile_id", "authproxy_sso_cfg")},
        }

    def save(self, **fields) -> None:
        save_org_field(self.org, **fields)
        self.oc.update(fields)

    def duo_login(self, log):
        return open_duo_admin(self.org, self.oc, log)

    def scc_page(self, ctx, log):
        return enter_scc(ctx, self.org, self.oc, log)


def open_duo_admin(org: str, oc: dict, log, headless: bool = True, on_request=None):
    """Automator: CC (SAML) → top-bar Security → SCC org → Duo → Launch Duo Admin Panel.

    Returns (pw, browser, ctx, admin_page); the caller closes browser and stops pw.
    """
    from playwright.sync_api import sync_playwright
    pw = sync_playwright().start()
    br = pw.chromium.launch(headless=headless)
    try:
        ctx = br.new_context(viewport={"width": 1400, "height": 900}, accept_downloads=True)
        if on_request:  # base setup reads the SCC enterprise id off SCC's own API calls
            ctx.on("request", on_request)
        scc, _eid = enter_scc(ctx, org, oc, log)
        eid = oc.get("enterprise_id", "")
        duo_url = "https://security.cisco.com/duo/dashboard/" + (f"?enterpriseId={eid}" if eid else "")
        btn = scc.get_by_role("button", name="Launch Duo Admin Panel")
        for attempt in (1, 2):
            scc.goto(duo_url, timeout=90_000)
            try:
                btn.wait_for(timeout=75_000)
                break
            except Exception:
                if attempt == 2:
                    shot = Path(os.environ.get("TMPDIR", "/tmp")) / f"duo_scc_{org}_nolaunch.png"
                    with contextlib.suppress(Exception):
                        scc.screenshot(path=str(shot))
                    raise RuntimeError(f"no 'Launch Duo Admin Panel' on {scc.url[:80]} (screenshot {shot})")
                log("Launch Duo Admin Panel not shown yet; reloading the SCC Duo page once")
        for t in ("Skip tour", "Close", "Got it", "Dismiss"):
            try:
                scc.get_by_role("button", name=t).first.click(timeout=2500)
                scc.wait_for_timeout(1200)
            except Exception:
                pass
        scc.keyboard.press("Escape")
        with ctx.expect_page(timeout=40_000) as np:
            btn.click(timeout=15_000)
        admin = np.value
        admin.wait_for_load_state("load", timeout=60_000)
        admin.wait_for_timeout(8000)
        want = oc.get("admin_host", "")
        if "duosecurity.com" not in admin.url or (want and want not in admin.url):
            raise RuntimeError(f"Duo Admin Panel did not open for org {org} ({admin.url[:70]})")
        log(f"Duo Admin Panel open as automator: {admin.url.split('/')[2]}")
        return pw, br, ctx, admin
    except Exception:
        br.close()
        pw.stop()
        raise


# ── AD1 helpers ──────────────────────────────────────────────────────────────

def ad_group_members(pod_id: str, log, with_sections: bool = False):
    """(AD members of IoT/MAIN/PROD, DuoAuthProxy status[, authproxy.cfg section names])."""
    import duo_automation as da
    s = da._winrm_connect_for_pod(pod_id, log=log)
    try:
        r = s.run_ps("foreach($g in '" + "','".join(AD_GROUPS) + "'){ Get-ADGroupMember $g -Recursive "
                     "-EA SilentlyContinue | ?{$_.objectClass -eq 'user'} | %{$_.SamAccountName} }; "
                     "'SVC:'+(Get-Service DuoAuthProxy -EA SilentlyContinue).Status; "
                     f"Select-String -Path '{da.AUTHPROXY_CFG_PATH}' -Pattern '^\\[(\\w+)\\]' -EA SilentlyContinue "
                     "| %{ 'SEC:'+$_.Matches[0].Groups[1].Value }")
        out = r.std_out.decode(errors="replace").splitlines()
    finally:
        if hasattr(s, "close"):
            s.close()
    svc = next((l[4:].strip() for l in out if l.startswith("SVC:")), "")
    secs = [l[4:].strip() for l in out if l.startswith("SEC:")]
    users = {l.strip().lower() for l in out if l.strip() and not l.startswith(("SVC:", "SEC:"))}
    return (users, svc, secs) if with_sections else (users, svc)


def proxy_section_errors(conn_tool_out: str, log_tail: str) -> list:
    """Sections ('cloud'/'sso') the Auth Proxy reports broken, from authproxy_connectivity_tool output plus the
    proxy log since its last start. Section names in authproxy.cfg prove nothing: on 2026-12-16 [sso] was
    present while Duo SSO answered 401 "Invalid signature" to every call."""
    bad = set()
    if "SUMMARY" in (conn_tool_out or ""):
        cur = None
        for line in conn_tool_out.split("SUMMARY", 1)[1].splitlines():
            m = re.search(r"Section \[([^\]]+)\]", line)
            if m:
                cur = m.group(1).strip().lower()
            elif cur in ("cloud", "sso") and "[error]" in line.lower():
                bad.add(cur)
    marker = "CloudSSO Connector Module"
    if marker in (log_tail or "") and "Invalid signature in request credentials" in log_tail.rsplit(marker, 1)[1]:
        bad.add("sso")
    return sorted(bad)


def proxy_health(pod_id: str, log) -> list:
    """Run the connectivity tool and read the log tail on this POD's AD1; returns proxy_section_errors()."""
    import duo_automation as da
    s = da._winrm_connect_for_pod(pod_id, log=log)
    try:
        base = r"C:\Program Files\Duo Security Authentication Proxy"
        tool = s.run_ps(f"& '{base}\\bin\\authproxy_connectivity_tool.exe' 2>&1 | Out-String").std_out.decode(
            errors="replace")
        tail = s.run_ps(f"Get-Content '{base}\\log\\authproxy.log' -Tail 400").std_out.decode(errors="replace")
    finally:
        if hasattr(s, "close"):
            s.close()
    return proxy_section_errors(tool, tail)


def cfg_cloud_api_host(cfg_text: str) -> str:
    """api_host of the [cloud] stanza of an authproxy.cfg ('' when there is none)."""
    m = re.search(r"^\[cloud\](.*?)(?=^\[|\Z)", cfg_text or "", re.S | re.M)
    h = re.search(r"^\s*api_host\s*=\s*(\S+)", m.group(1), re.M) if m else None
    return h.group(1).strip().lower() if h else ""


def stop_proxy(pod_id: str, org_api_host: str, log) -> str:
    """Blank [cloud] and stop DuoAuthProxy on a POD's AD1 -- only while it still points at THIS org.

    POD numbers are reused across dCloud events: the POD named in bound_pod may by now be another lab's,
    with its own working proxy. Touch it only if its [cloud] api_host is this org's.
    Returns the service status, or 'not-ours:<host>' when nothing was changed.
    """
    import duo_automation as da
    s = da._winrm_connect_for_pod(pod_id, log=log)
    try:
        cur = s.run_ps(f"Get-Content '{da.AUTHPROXY_CFG_PATH}' -Raw -EA SilentlyContinue").std_out.decode(
            errors="replace")
        host = cfg_cloud_api_host(cur)
        if host != (org_api_host or "").strip().lower():
            return f"not-ours:{host or 'none'}"
        ps = (f"$p='{da.AUTHPROXY_CFG_PATH}'; Stop-Service DuoAuthProxy -Force -EA SilentlyContinue; "
              "if(Test-Path $p){ Copy-Item $p ($p+'.pre-release') -Force; "
              "[IO.File]::WriteAllText($p, \"; released by DUO-SCC`r`n\", [Text.Encoding]::ASCII) }; "
              "'SVC:'+(Get-Service DuoAuthProxy -EA SilentlyContinue).Status")
        out = s.run_ps(ps).std_out.decode(errors="replace")
    finally:
        if hasattr(s, "close"):
            s.close()
    m = re.search(r"SVC:(\w+)", out)
    return m.group(1) if m else "unknown"


# ── Secure Access SCIM (org-once token + app; per bind: users land, stale pruned) ──

def sa_scim_step(pod_id: str, db_path: str, oc: dict, log) -> tuple[bool, str]:
    """Run under duo_automation.org_mode. Mirrors the duo card's saml_scim_config + scim_push_and_prune.

    The SCIM token and the Duo "Cisco Secure Access" app are made once per org and kept in the org json.
    Each bind changes the users (per-POD subdomains), so the previous POD's users are pruned from Secure
    Access once the new ones have landed.
    """
    import time
    import requests
    import duo_automation as da
    tok = oc.get("sa_scim_token", "")
    if tok:
        ok, why = da._scim_token_valid(tok, log)
        if not ok:
            log(f"stored SCIM token {why} — generating a new one")
            tok = ""
        else:
            known, name = da.sa_live_duo_directory(pod_id, db_path, log=log)
            if known and not name:
                log("stored SCIM token works but its Secure Access directory is gone — generating a new one")
                tok = ""
    if not tok:
        ok, msg = da.sa_generate_scim_token_ui(pod_id, db_path, log=log)
        if not ok:
            return False, f"could not generate the SCIM token: {msg}"
        tok = oc.get("sa_scim_token", "")      # OrgCtx.save updated oc
        if not tok:
            return False, "SCIM token generated but not saved to the org file"
    ok, msg = da.duo_setup_secure_access_app(pod_id, db_path, log=log)
    if not ok:
        return False, f"Cisco Secure Access application: {msg}"
    log(f"Cisco Secure Access application: {msg}")
    hdr = {"Authorization": f"Bearer {tok}"}
    sa_users: list = []
    for _ in range(12):
        r = requests.get(da.SA_SCIM_URL + "/Users", headers=hdr, params={"count": 500}, timeout=20)
        if r.status_code == 401:
            return False, "Secure Access SCIM: 401 — token rejected"
        if r.ok:
            sa_users = r.json().get("Resources", [])
            if sa_users:
                break
        time.sleep(10)
    if not sa_users:
        return False, "no users provisioned to Secure Access after ~2 min (Duo app Provisioning tab?)"
    a = oc["admin_api"]
    duo_users = da._paginate(a["ikey"], a["skey"], a["host"], "/admin/v1/users")
    removed = []
    for u in da._stale_sa_scim_users(sa_users, duo_users):
        d = requests.delete(f"{da.SA_SCIM_URL}/Users/{u['id']}", headers=hdr, timeout=20)
        if d.status_code in (200, 204, 404):
            removed.append(u.get("userName", ""))
        else:
            log(f"could not remove stale Secure Access user {u.get('userName')}: HTTP {d.status_code}")
    return True, (f"{len(sa_users) - len(removed)} users in Secure Access"
                  + (f"; removed {len(removed)} from an earlier POD: {', '.join(removed[:8])}" if removed else ""))


# ── runner ───────────────────────────────────────────────────────────────────

# ── dead Auth Proxy records ──────────────────────────────────────────────────
# Every bind enrolls a fresh Auth Proxy under Duo SSO → Active Directory, and the old POD's record stays
# behind as "Not connected to Duo". Only one POD is bound per org, so after a verified bind every record
# that is not connected is dead.

def _connected(t: str) -> bool:
    return bool(re.search(r"\bconnected to duo\b", t, re.I)) and not re.search(r"not connected", t, re.I)


def connected_count(rows: list) -> int:
    return sum(1 for _, t in rows if _connected(t))


def foreign_binding(prev: str, rows: list) -> str:
    """Each Mac holds its own copy of the org file (automator bundle). When this Mac records no binding but Duo
    already has a connected Auth Proxy, another Mac bound the org: binding here would leave two PODs' proxies on
    one Duo. Non-empty = refuse."""
    n = connected_count(rows)
    if prev or not n:
        return ""
    return (f"this Mac's org file records no binding, but Duo already shows {n} connected Auth Proxy record(s): "
            f"the org is probably bound from another proctor's Mac. Re-bind from that Mac, or stop DuoAuthProxy on "
            f"the POD it is bound to, then re-run")


def dead_proxy_ids(rows: list) -> list:
    """rows = [(record_id, row_text)]. The ids to delete: the not-connected ones, and only when at least one
    record is connected (never empty the list on a page that rendered no status, or while ours is down)."""
    if not connected_count(rows):
        return []
    return [i for i, t in rows if re.search(r"not connected to duo", t, re.I)]


_PROXY_ROWS_JS = """() => Array.from(document.querySelectorAll('tr')).map(r => {
  const a = r.querySelector('a[href*="/authproxies/"]');
  return a ? [a.getAttribute('href').split('/').pop(), (r.innerText || '').replace(/\\s+/g, ' ').trim()] : null;
}).filter(Boolean)"""

_CLICK_TEXT_JS = """(label) => {
  const b = Array.from(document.querySelectorAll('button,a,[role=button]'))
    .find(x => (x.innerText || '').trim() === label && x.offsetParent !== null);
  if (!b) return null;
  b.scrollIntoView({block: 'center'});
  const q = b.getBoundingClientRect();
  return [q.x + q.width / 2, q.y + q.height / 2];
}"""


class NoAdSource(RuntimeError):
    """The Duo SSO authentication-sources tab rendered and lists no Active Directory source (a fresh org)."""


def ad_source_state(href, body: str) -> str:
    """'ok' (href is an AD auth source), 'none' (the tab plainly rendered without one), else 'unknown'."""
    if href and "/sso/authsources/" in href:
        return "ok"
    return "none" if re.search(r"authentication sources?", body or "", re.I) else "unknown"


_AD_LINK_JS = """() => { const a = Array.from(document.querySelectorAll('a'))
    .find(x => /^active directory$/i.test((x.innerText || '').trim())); return a ? a.getAttribute('href') : null; }"""


def _ad_source_path(page, host: str, settle_s: int = 20) -> str:
    page.goto(f"https://{host}/sso?selected_tab=authentication_sources", timeout=45000)
    page.wait_for_timeout(6000)
    # The tab label renders before the source list. Keep looking for the AD link for settle_s more
    # seconds, so a slow list is never read as "no AD source" (which would let release_prev skip
    # the foreign-binding check on a Mac with no local binding).
    href = page.evaluate(_AD_LINK_JS)
    for _ in range(settle_s // 2):
        if href:
            break
        page.wait_for_timeout(2000)
        href = page.evaluate(_AD_LINK_JS)
    state = ad_source_state(href, page.evaluate("() => document.body.innerText"))
    if state == "ok":
        return href
    if state == "none":
        raise NoAdSource("Active Directory auth source not listed under Duo SSO")
    raise RuntimeError("Active Directory auth source not listed under Duo SSO (the page did not render)")


def proxy_rows(page) -> tuple:
    """(rows, host, ad_path) from Duo SSO → Active Directory: rows = [(record_id, row_text)]."""
    host = page.url.split("/")[2]
    ad = _ad_source_path(page, host)
    page.goto(f"https://{host}{ad}", timeout=45000)
    page.wait_for_timeout(10000)
    return page.evaluate(_PROXY_ROWS_JS), host, ad


def prune_dead_proxies(page, log) -> tuple:
    """Disconnect every 'Not connected to Duo' Auth Proxy record (Duo's own Disconnect → 'Disconnect proxy').
    Duo's React buttons ignore role locators, so both clicks are coordinate clicks."""
    rows, host, ad = proxy_rows(page)
    dead = dead_proxy_ids(rows)
    if not rows:
        return "skipped", "no Auth Proxy records listed"
    if not dead:
        n_conn = sum(1 for _, t in rows if not re.search(r"not connected", t, re.I))
        return "skipped", f"{len(rows)} record(s), none dead" + ("" if n_conn else " (none connected: left alone)")
    gone, errs = [], []
    for rid in dead:
        page.goto(f"https://{host}{ad}/authproxies/{rid}", timeout=45000)
        page.wait_for_timeout(8000)
        if "Not connected to Duo" not in page.evaluate("() => document.body.innerText"):
            errs.append(f"{rid[:4]}… no longer shows Not connected")
            continue
        xy = page.evaluate(_CLICK_TEXT_JS, "Disconnect")
        if not xy:
            errs.append(f"{rid[:4]}… has no Disconnect")
            continue
        page.wait_for_timeout(600)
        xy = page.evaluate(_CLICK_TEXT_JS, "Disconnect")
        page.mouse.click(*xy)
        page.wait_for_timeout(2500)
        xy = page.evaluate(_CLICK_TEXT_JS, "Disconnect proxy")
        if not xy:
            errs.append(f"{rid[:4]}… no 'Disconnect proxy' confirm")
            continue
        page.mouse.click(*xy)
        page.wait_for_timeout(5000)
        gone.append(rid[:4] + "…")
        log(f"disconnected dead Auth Proxy record {rid[:4]}…")
    page.goto(f"https://{host}{ad}", timeout=45000)
    page.wait_for_timeout(10000)
    left = page.evaluate(_PROXY_ROWS_JS)
    if not any(not re.search(r"not connected", t, re.I) and re.search(r"connected to duo", t, re.I) for _, t in left):
        return False, f"after cleanup no Auth Proxy record shows Connected ({len(left)} left): check this POD's proxy"
    still = [i[:4] + "…" for i in dead if any(r[0] == i for r in left)]
    msg = (f"removed {len(gone)} dead record(s) ({', '.join(gone) or '-'}); {len(left)} left"
           + (f"; still listed: {', '.join(still)}" if still else "")
           + (f"; {'; '.join(errs)}" if errs else ""))
    return (not still and not errs), msg


def run_card(pod_id: str, db_path: str, from_step: int = 0, log=None) -> tuple[bool, str]:
    import duo_automation as da
    _log = log or (lambda s: print(f"  [duo-scc] {s}"))
    lg = lambda s: _log(mask(s))
    ensure_table(db_path)
    st: dict = {"pw": None, "br": None, "page": None, "org": "", "oc": None}

    def close_browser():
        # The reused duo-card functions start their own Playwright; two on one thread do not mix.
        try:
            if st["br"]:
                st["br"].close()
            if st["pw"]:
                st["pw"].stop()
        except Exception as e:  # cleanup only; the step result is already decided
            lg(f"browser cleanup: {type(e).__name__}")
        st.update(pw=None, br=None, page=None)

    def need_page():
        if st["page"] is None:
            st["pw"], st["br"], _ctx, st["page"] = open_duo_admin(st["org"], st["oc"], lg)
        return st["page"]

    def s_scope():
        why = duo_card_conflict(pod_id, db_path)
        if why:
            return False, f"refused: {why}. Never run duo and duo-scc on the same POD."
        st["org"] = org_for_pod(pod_id, db_path)
        st["oc"] = load_org(st["org"])
        if not st["oc"].get("sa_org_id"):
            # The Secure Access org id is org-level and not secret; the iDAC era recorded it per org.
            with contextlib.closing(sqlite3.connect(db_path)) as c:
                r = c.execute("SELECT sa_org_id FROM org_credentials WHERE org_number=?",
                              (st["org"],)).fetchone()
            if r and r[0]:
                save_org_field(st["org"], sa_org_id=str(r[0]))
                st["oc"]["sa_org_id"] = str(r[0])
        prev = st["oc"].get("bound_pod") or "none"
        da.winrm_sweep_stale(pod_id, lg)  # only for a POD that passed scope
        return True, f"{pod_id} → PseudoCo-{st['org']} (keys file ok; last bound to {prev})"

    def s_admin():
        a = st["oc"]["admin_api"]
        ok, msg = da.duo_verify_credentials(a["ikey"], a["skey"], a["host"])
        if not ok:
            return False, f"Admin API: {msg}"
        need_page()
        return True, f"Admin API ok ({msg.split('—')[-1].strip()}); Duo Admin Panel open as automator"

    def s_release():
        prev = st["oc"].get("bound_pod") or ""
        try:
            rows = proxy_rows(need_page())[0]
        except NoAdSource:
            if prev:
                raise
            # A fresh org: no AD auth source yet means no Auth Proxy can be bound anywhere.
            return "skipped", "first bind: no Active Directory auth source in this Duo yet, nothing to release"
        why = foreign_binding(prev, rows)
        if why:
            return False, why
        if not prev or prev == pod_id:
            return "skipped", f"nothing to release (last bound to {prev or 'none'})"
        try:
            svc = stop_proxy(prev, st["oc"]["admin_api"]["host"], lg)
        except Exception as e:
            return False, (f"could not stop the Auth Proxy on {prev} ({type(e).__name__}: {str(e)[:80]}); "
                           f"it still holds this org's directory keys. Stop it by hand or reset the AD "
                           f"connection's secret key in Duo, then re-run from this step")
        reset_steps(prev, db_path)  # its tiles must not stay green: the org is no longer bound there
        if svc.startswith("not-ours:"):
            return "skipped", (f"{prev}'s Auth Proxy no longer points at this org ({svc[9:]}); left untouched")
        return True, f"{prev}: [cloud] blanked, DuoAuthProxy {svc}"

    def s_connect():
        ok, msg = da.duo_setup_external_directory(pod_id, db_path, log=lg, admin_page=need_page(),
                                                  org_creds=st["oc"])
        if ok:
            save_org_field(st["org"], bound_pod=pod_id, bound_at=_now())
        return ok, msg

    def s_sync():
        return da.duo_sync_now(pod_id, db_path, log=lg, admin_page=need_page(), org_creds=st["oc"])

    def org_ctx():
        close_browser()
        return da.org_mode(OrgCtx(pod_id, st["org"], st["oc"]))

    def s_sa_scim():
        with org_ctx():
            return sa_scim_step(pod_id, db_path, st["oc"], lg)

    def s_sso_saml():
        with org_ctx():
            return da.duo_setup_saml_sso(pod_id, db_path, log=lg)

    def s_sso_authsource():
        with org_ctx():
            ok, msg = da.duo_configure_sso_auth_source(pod_id, db_path, log=lg)
            if not ok:
                return False, msg
            ok2, msg2 = da.duo_enroll_sso_authproxy(pod_id, db_path, log=lg)
            return ok2, f"{msg} | {msg2}"

    def s_mfa():
        with org_ctx():
            return da.duo_disable_lab_mfa(pod_id, db_path, log=lg)

    def s_sso_test():
        with org_ctx():
            return da.duo_test_sso_login(pod_id, db_path, log=lg)

    def s_verify():
        a = st["oc"]["admin_api"]
        duo = {u.get("username", "").lower() for u in da._paginate(a["ikey"], a["skey"], a["host"],
                                                                    "/admin/v1/users")}
        ad, svc, sections = ad_group_members(pod_id, lg, with_sections=True)
        missing = sorted(ad - duo)
        extra = sorted(duo - ad)
        msg = (f"AD members of {'/'.join(AD_GROUPS)}: {len(ad)}, Duo users: {len(duo)}, DuoAuthProxy {svc or '?'}"
               + (f"; missing in Duo: {', '.join(missing[:10])}" if missing else "")
               + (f"; in Duo but not in AD groups (earlier POD?): {', '.join(extra[:10])}" if extra else "")
               + f"; authproxy.cfg sections: {', '.join(sections) or 'none'}")
        need = {"cloud", "sso"}
        broken = proxy_health(pod_id, lg) if need <= set(sections) else []
        if broken:
            msg += f"; proxy reports errors in: {', '.join(broken)}"
        ok = (bool(ad) and not missing and svc.lower() == "running" and need <= set(sections) and not broken)
        if ok:
            # Exactly one connected record = only this POD's proxy talks to this Duo. A just-released proxy can
            # read Connected for a little while after its service stopped, so re-read for up to ~3 min.
            n = 0
            for _ in range(7):
                n = connected_count(proxy_rows(need_page())[0])
                if n == 1:
                    break
                st["page"].wait_for_timeout(20000)
            msg += f"; connected Auth Proxy records: {n}"
            if n != 1:
                ok = False
                msg += (" (another POD's proxy still points at this org: bound from another Mac?)" if n > 1
                        else " (Duo does not show this POD's proxy as connected)")
        st["verified"] = ok
        return ok, msg

    def s_cleanup():
        # Deleting is irreversible: only right after THIS run proved our proxy healthy (a from_step run that
        # skipped verify could otherwise remove this POD's own record while some other one reads Connected).
        if not st.get("verified"):
            return "skipped", "verify did not pass in this run; old proxy records left alone"
        return prune_dead_proxies(need_page(), lg)

    fns = {"scope_check": s_scope, "admin_access": s_admin, "release_prev": s_release,
           "ad_connect": s_connect, "ad_sync": s_sync, "sa_scim": s_sa_scim, "sso_saml": s_sso_saml,
           "sso_authsource": s_sso_authsource, "mfa_policy": s_mfa, "sso_test": s_sso_test,
           "verify": s_verify, "proxy_cleanup": s_cleanup}
    soft_failed: list = []
    try:
        for i, name in enumerate(DUO_SCC_STEPS):
            if name in NOT_BUILT:
                step_set(pod_id, name, "skipped", "not built yet (DUO-SCC phase 2)", db_path)
                continue
            if i < from_step and name != "scope_check":
                continue
            step_set(pod_id, name, "running", "", db_path)
            lg(f"── {DUO_SCC_LABELS[name]}")
            try:
                ok, msg = fns[name]()
            except Exception as e:
                ok, msg = False, f"{type(e).__name__}: {e}"
            status = "skipped" if ok == "skipped" else ("completed" if ok else "failed")
            step_set(pod_id, name, status, msg, db_path)
            lg(f"{'✓' if ok else '✗'} {name}: {msg}")
            if not ok and name in SOFT_STEPS:
                soft_failed.append(name)
                continue
            if not ok:
                return False, f"{name}: {mask(msg)}"
        if soft_failed:
            return False, f"bound, but these failed: {', '.join(soft_failed)}"
        return True, "DUO-SCC bound: AD, Secure Access SCIM + SSO, MFA policy, SSO test and verify passed"
    finally:
        close_browser()
