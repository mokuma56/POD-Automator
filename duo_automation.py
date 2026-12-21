"""
Duo Admin API helpers for POD automator.

Handles: org reset, group creation, user creation (with group assignments).
Uses HMAC-SHA1 signed requests per Duo Admin API v1/v3 spec.
"""

from lab_secrets import LAB_PASS, CATC_USER, CATC_PASS  # noqa: E402  (.env, gitignored)
import hashlib
import contextlib
import hmac
import base64
import urllib.parse
import email.utils
import time
import re
import os
import threading
from typing import Optional
import requests

# ──────────────────────────────────────────────────────────────────────────────
# Persistent SCC browser session
# Saved after every successful SCC login; loaded on subsequent runs to skip
# Cisco Okta + Duo MFA entirely.  When the session expires the browser will
# redirect back to sign-on.security.cisco.com and the login flow runs again
# (one Duo push approval), after which the new session is saved.
# ──────────────────────────────────────────────────────────────────────────────
_SCC_SESSION_FILE = os.path.join(
    "/pipeline/host-data" if os.path.exists("/.dockerenv")
    else os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"),
    "scc_session.json",
)


def _mask_key(s) -> str:
    """First 4 characters + "…" for a Duo key or id that reaches a log line or a
    step result; "n/a" when empty."""
    s = str(s or "")
    return f"{s[:4]}…" if s else "n/a"


def _scc_session_kwargs() -> dict:
    """Return storage_state kwarg for Playwright new_context() when a saved
    SCC session file exists.  Passing this skips Okta / Duo MFA on reuse."""
    if os.path.exists(_SCC_SESSION_FILE):
        return {"storage_state": _SCC_SESSION_FILE}
    return {}


def _save_scc_session(ctx, log=None) -> None:
    """Persist the browser session state so future runs skip Okta MFA."""
    try:
        os.makedirs(os.path.dirname(_SCC_SESSION_FILE), exist_ok=True)
        ctx.storage_state(path=_SCC_SESSION_FILE)
        if log:
            log(f"SCC session saved → {_SCC_SESSION_FILE}")
    except Exception as exc:
        if log:
            log(f"WARNING: could not save SCC session: {exc}")


# ──────────────────────────────────────────────────────────────────────────────
# Low-level auth + request helpers
# ──────────────────────────────────────────────────────────────────────────────

def _canon_params(params: dict) -> str:
    """URL-encode and sort params as Duo requires."""
    return "&".join(
        f"{urllib.parse.quote(str(k), safe='~-._')}"
        f"={urllib.parse.quote(str(v), safe='~-._')}"
        for k, v in sorted(params.items())
    )


def _sign_request(ikey: str, skey: str, host: str,
                  method: str, path: str, params: dict) -> dict:
    """Return signed HTTP headers for a Duo Admin API request."""
    date = email.utils.formatdate()
    canon = "\n".join([
        date,
        method.upper(),
        host.lower(),
        path,
        _canon_params(params),
    ])
    sig = hmac.new(skey.encode(), canon.encode(), hashlib.sha1).hexdigest()
    auth = base64.b64encode(f"{ikey}:{sig}".encode()).decode()
    return {"Date": date, "Authorization": f"Basic {auth}"}


def _duo_request(ikey: str, skey: str, host: str,
                 method: str, path: str, params: dict = None,
                 timeout: int = 20) -> dict:
    """
    Make an authenticated Duo Admin API request.
    Returns the parsed JSON body (full response, not just 'response' key).
    Raises on non-2xx or stat != 'OK'.
    """
    params = params or {}
    url = f"https://{host}{path}"
    m = method.upper()
    if m not in ("GET", "POST", "DELETE"):
        raise ValueError(f"Unsupported HTTP method: {method}")

    # GETs are retried on transient failures: on 2026-11-16 Duo's API stalled for
    # a few minutes and two PODs hard-failed their cards on a single 20s read
    # timeout (POD-13 org_setup, POD-8 authproxy_push). POST/DELETE are not
    # retried here — repeating a create can duplicate the object; callers that
    # can check first (duo_create_authproxy_integration) retry themselves.
    attempts = 3 if m == "GET" else 1
    for attempt in range(1, attempts + 1):
        # Re-sign every attempt: the signature covers the Date header.
        headers = _sign_request(ikey, skey, host, method, path, params)
        try:
            if m == "GET":
                r = requests.get(url, params=params, headers=headers, timeout=timeout)
            elif m == "POST":
                r = requests.post(url, data=params, headers=headers, timeout=timeout)
            else:
                r = requests.delete(url, headers=headers, timeout=timeout)
        except (requests.Timeout, requests.ConnectionError):
            if attempt == attempts:
                raise
            time.sleep(5 * attempt)
            continue
        if attempt < attempts and (r.status_code == 429 or r.status_code >= 500):
            time.sleep(5 * attempt)
            continue
        break

    r.raise_for_status()
    body = r.json()
    if body.get("stat") not in ("OK", None):
        raise RuntimeError(f"Duo API error: {body.get('message', body)}")
    return body


def _paginate(ikey: str, skey: str, host: str, path: str, params: dict = None) -> list:
    """
    Fetch all pages of a Duo list endpoint.
    Duo paginates via ?limit=&offset= with metadata.next_offset.
    """
    params = dict(params or {})
    params.setdefault("limit", "500")
    params["offset"] = "0"
    results = []
    while True:
        body = _duo_request(ikey, skey, host, "GET", path, params)
        items = body.get("response", [])
        if isinstance(items, list):
            results.extend(items)
        else:
            results.append(items)
        next_off = (body.get("metadata") or {}).get("next_offset")
        if next_off is None:
            break
        params["offset"] = str(next_off)
    return results


# ──────────────────────────────────────────────────────────────────────────────
# Org reset
# ──────────────────────────────────────────────────────────────────────────────

DUO_ADMIN_API_TYPE = "adminapi"  # integration type to keep (never deleted)

def duo_reset_org(ikey: str, skey: str, host: str,
                  log=None) -> tuple[bool, str]:
    """
    Reset a Duo org for a new lab session:
      - Deletes all users, groups, and permitted domains
      - PRESERVES all integrations (applications) — the authproxy and any
        SSO/SAML apps are org-level config that cannot be recreated via API;
        they must survive across runs.

    Returns (ok, message).
    log: optional callable(str) for progress messages.
    """
    _log = log or (lambda s: print(f"     [duo] {s}"))
    deleted = {"integrations": 0, "users": 0, "groups": 0, "domains": 0}

    try:
        # 1. Users
        users = _paginate(ikey, skey, host, "/admin/v1/users")
        for user in users:
            uid = user.get("user_id")
            if not uid:
                continue
            try:
                _duo_request(ikey, skey, host, "DELETE",
                             f"/admin/v1/users/{uid}")
                deleted["users"] += 1
            except Exception as e:
                _log(f"WARN: could not delete user {uid}: {e}")

        # 3. Delete all groups
        groups = _paginate(ikey, skey, host, "/admin/v1/groups")
        for group in groups:
            gid = group.get("group_id")
            if not gid:
                continue
            try:
                _duo_request(ikey, skey, host, "DELETE",
                             f"/admin/v1/groups/{gid}")
                deleted["groups"] += 1
            except Exception as e:
                _log(f"WARN: could not delete group {gid}: {e}")

        # 4. Delete permitted domains
        try:
            domains = _paginate(ikey, skey, host, "/admin/v1/permitted_domains")
        except Exception:
            domains = []
        for d in domains:
            did = d.get("domain_id") or d.get("id")
            if not did:
                continue
            try:
                _duo_request(ikey, skey, host, "DELETE",
                             f"/admin/v1/permitted_domains/{did}")
                deleted["domains"] += 1
            except Exception as e:
                _log(f"WARN: could not delete domain {did}: {e}")

    except Exception as e:
        return False, f"Duo reset failed: {e}"

    msg = (f"Reset complete — deleted: "
           f"{deleted['integrations']} integrations, "
           f"{deleted['users']} users, "
           f"{deleted['groups']} groups, "
           f"{deleted['domains']} domains")
    _log(msg)
    return True, msg


# ──────────────────────────────────────────────────────────────────────────────
# Group creation
# ──────────────────────────────────────────────────────────────────────────────

DUO_GROUPS = ("IoT", "MAIN", "PROD")


def duo_create_groups(ikey: str, skey: str, host: str,
                      group_names: tuple = DUO_GROUPS,
                      log=None) -> dict:
    """
    Create groups in Duo.
    Returns dict of group_name -> group_id.
    """
    _log = log or (lambda s: print(f"     [duo] {s}"))
    group_map = {}
    for name in group_names:
        resp = _duo_request(ikey, skey, host, "POST", "/admin/v1/groups",
                            {"name": name})
        gid = resp["response"]["group_id"]
        group_map[name] = gid
        _log(f"Created group '{name}' → {gid}")
    return group_map


# ──────────────────────────────────────────────────────────────────────────────
# User creation
# ──────────────────────────────────────────────────────────────────────────────

def duo_create_users(ikey: str, skey: str, host: str,
                     users: list, group_id_map: dict,
                     log=None) -> tuple[bool, str]:
    """
    Create users in Duo and assign them to groups.

    users: list of dicts:
        {
            "username":  str,   # e.g. "kit"    (sAMAccountName)
            "email":     str,   # e.g. "kit@rtp16.corp.pseudoco.com"
            "realname":  str,   # e.g. "Kit"    (display name)
            "groups":    list,  # e.g. ["MAIN"] (names from DUO_GROUPS)
        }

    group_id_map: dict of group_name -> group_id  (from duo_create_groups)
    Returns (ok, summary_string).
    """
    _log = log or (lambda s: print(f"     [duo] {s}"))
    created = 0
    for u in users:
        try:
            resp = _duo_request(ikey, skey, host, "POST", "/admin/v1/users", {
                "username": u["username"],
                "email":    u["email"],
                "realname": u.get("realname", u["username"].capitalize()),
                "status":   "active",
            })
            user_id = resp["response"]["user_id"]
            _log(f"Created user '{u['username']}' ({u['email']}) → {user_id}")

            for gname in u.get("groups", []):
                gid = group_id_map.get(gname)
                if gid:
                    _duo_request(ikey, skey, host, "POST",
                                 f"/admin/v1/users/{user_id}/groups",
                                 {"group_id": gid})
                    _log(f"  → added to group '{gname}'")
                else:
                    _log(f"  WARN: group '{gname}' not found in group_id_map")
            created += 1
        except Exception as e:
            _log(f"ERROR creating user '{u.get('username')}': {e}")
            return False, f"Failed on user '{u.get('username')}': {e}"

    return True, f"Created {created} Duo users with group assignments"


# ──────────────────────────────────────────────────────────────────────────────
# Permitted domain helper
# ──────────────────────────────────────────────────────────────────────────────

def duo_set_permitted_domain(ikey: str, skey: str, host: str,
                              domain: str, log=None) -> tuple[bool, str]:
    """
    Add a permitted self-service domain to the Duo org.
    e.g. domain = "rtp16.corp.pseudoco.com"
    """
    _log = log or (lambda s: print(f"     [duo] {s}"))
    try:
        resp = _duo_request(ikey, skey, host, "POST",
                            "/admin/v1/permitted_domains",
                            {"domain": domain})
        _log(f"Set permitted domain: {domain}")
        return True, f"Permitted domain set: {domain}"
    except Exception as e:
        return False, f"Failed to set permitted domain '{domain}': {e}"


# ──────────────────────────────────────────────────────────────────────────────
# Auth Proxy helpers
# ──────────────────────────────────────────────────────────────────────────────

def duo_get_authproxy_creds(ikey: str, skey: str, host: str):
    """
    Return credentials for the first non-adminapi integration in the org,
    which is assumed to be the Authentication Proxy application.

    Returns {"ikey": ..., "skey": ..., "host": host} or None if none found.
    """
    try:
        integrations = _paginate(ikey, skey, host, "/admin/v1/integrations")
    except Exception:
        return None
    for integ in integrations:
        if integ.get("type") == DUO_ADMIN_API_TYPE:
            continue
        ap_ikey = integ.get("integration_key", "")
        ap_skey = integ.get("secret_key", "")
        if ap_ikey and ap_skey:
            return {"ikey": ap_ikey, "skey": ap_skey, "host": host}
    return None


def duo_create_authproxy_integration(ikey: str, skey: str, host: str,
                                     log=None) -> Optional[dict]:
    """
    Create a new 'radius'-type integration named 'Authentication Proxy'.

    The 'radius' type's credentials work with the DRPC endpoint that Auth
    Proxy uses to connect to the Duo cloud — 'adminapi' type returns 403.

    A failed create is retried once, after checking whether it landed anyway
    (a timed-out POST may still have created it). The error used to be
    swallowed, so the card said only "Could not find or create" (POD-8,
    2026-11-16, a transient Duo API stall).

    Returns {"ikey": ..., "skey": ..., "host": host} or None on failure.
    """
    _log = log or (lambda m: None)
    for attempt in (1, 2):
        try:
            resp = _duo_request(
                ikey, skey, host, "POST", "/admin/v1/integrations",
                params={"type": "radius", "name": "Authentication Proxy"},
            )
            integ = resp.get("response", {})
            ap_ikey = integ.get("integration_key", "")
            ap_skey = integ.get("secret_key", "")
            if ap_ikey and ap_skey:
                return {"ikey": ap_ikey, "skey": ap_skey, "host": host}
            _log(f"create Auth Proxy integration: response had no keys (attempt {attempt})")
        except Exception as e:
            _log(f"create Auth Proxy integration failed (attempt {attempt}): "
                 f"{type(e).__name__}: {str(e)[:150]}")
        existing = duo_get_authproxy_creds(ikey, skey, host)
        if existing:
            _log("…but the integration exists now — using it")
            return existing
        if attempt == 1:
            time.sleep(10)
    return None


AUTHPROXY_CFG_PATH = (
    r"C:\Program Files\Duo Security Authentication Proxy\conf\authproxy.cfg"
)
AD_WINRM_USER = "administrator"
AD_WINRM_PASS = LAB_PASS


def duo_push_authproxy_cfg(
    ap_ikey: str,
    ap_skey: str,
    ap_host: str,
    ad_ip: str = "198.18.5.102",
    winrm_user: str = AD_WINRM_USER,
    winrm_pass: str = AD_WINRM_PASS,
    log=None,
) -> tuple[bool, str]:
    """
    Push authproxy.cfg to AD1 via WinRM, restart the DuoAuthProxy service,
    and verify it reaches Running state.

    Returns (ok, message).
    """
    _log = log or (lambda s: print(f"     [authproxy] {s}"))

    cfg = (
        "[cloud]\n"
        f"ikey={ap_ikey}\n"
        f"skey={ap_skey}\n"
        f"api_host={ap_host}\n"
    )

    try:
        import winrm as _winrm
    except ImportError:
        return False, "pywinrm not installed — run: pip install pywinrm"

    try:
        s = _winrm.Session(
            f"http://{ad_ip}:5985/wsman",
            auth=(winrm_user, winrm_pass),
            transport="ntlm",
        )
    except Exception as e:
        return False, f"WinRM connect failed: {e}"

    # 1. Write authproxy.cfg via base64 decode + WriteAllText(ASCII) — no BOM
    import base64 as _b64
    cfg_b64 = _b64.b64encode(cfg.encode("ascii")).decode()
    write_ps = (
        f"$bytes = [Convert]::FromBase64String('{cfg_b64}'); "
        f"$text = [System.Text.Encoding]::ASCII.GetString($bytes); "
        f"$dest = '{AUTHPROXY_CFG_PATH}'; "
        "$dir = Split-Path -Parent $dest; "
        "if (!(Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }; "
        "[System.IO.File]::WriteAllText($dest, $text, [System.Text.Encoding]::ASCII); "
        "Write-Output 'WRITE_OK'"
    )
    r = s.run_ps(write_ps)
    out = r.std_out.decode(errors="replace").strip()
    if "WRITE_OK" not in out:
        err = r.std_err.decode(errors="replace")[:200]
        return False, f"Failed to write authproxy.cfg: {out} | {err}"
    _log("authproxy.cfg written")

    # 2. Restart service
    restart_ps = (
        "try { Restart-Service DuoAuthProxy -Force -ErrorAction Stop } "
        "catch { try { "
        "Stop-Service DuoAuthProxy -Force -ErrorAction SilentlyContinue; "
        "Start-Sleep 2; "
        "Start-Service DuoAuthProxy -ErrorAction Stop "
        "} catch { Write-Error $_.Exception.Message } }; "
        "Start-Sleep 4; "
        "$svc = Get-Service DuoAuthProxy -ErrorAction SilentlyContinue; "
        "if ($svc) { Write-Output \"STATUS:$($svc.Status)\" } "
        "else { Write-Output 'STATUS:NotFound' }"
    )
    r2 = s.run_ps(restart_ps)
    out2 = r2.std_out.decode(errors="replace").strip()
    _log(f"Service output: {out2[:120]}")

    import re as _re
    m = _re.search(r"STATUS:(\w+)", out2)
    status = m.group(1) if m else "Unknown"
    if status.lower() == "running":
        _log(f"DuoAuthProxy service: Running ✓")
        return True, f"authproxy.cfg pushed ({ap_host}) | service Running"
    else:
        err2 = r2.std_err.decode(errors="replace")
        # CLIXML noise in stderr is PowerShell formatting, not a real error
        # CLIXML noise in stderr is PowerShell formatting, not a real error — but
        # it is present on almost every call, so `clixml_only or ...` meant a
        # DEFINITE "Stopped" was laundered into success. POD-5 reported
        # "service: Stopped ... treating as OK" twice while the proxy was down,
        # and the failure only surfaced four steps later as sso_test "Invalid
        # credentials". Only a genuinely unknown status is inconclusive.
        if status == "Unknown":
            _log(f"DuoAuthProxy service: {status} (status genuinely unknown — cfg written and restart issued)")
            return True, f"authproxy.cfg pushed ({ap_host}) | service restart issued (status={status})"
        return False, (
            f"authproxy.cfg written but service status={status} | {err2[:100]}"
        )


# ──────────────────────────────────────────────────────────────────────────────
# Connectivity test
# ──────────────────────────────────────────────────────────────────────────────

def duo_verify_credentials(ikey: str, skey: str, host: str) -> tuple[bool, str]:
    """
    Quick check: GET /admin/v1/info/summary to verify credentials work.
    Returns (ok, message).
    """
    try:
        body = _duo_request(ikey, skey, host, "GET", "/admin/v1/info/summary")
        summary = body.get("response", {})
        admin_count = summary.get("admin_count", "?")
        user_count  = summary.get("user_count", "?")
        return True, (f"Duo API reachable — "
                      f"admins={admin_count}, users={user_count}, host={host}")
    except Exception as e:
        return False, f"Duo API unreachable ({host}): {e}"


# ──────────────────────────────────────────────────────────────────────────────
# Secure Access (SA) Management API helpers
# Requires management JWT obtained via Okta token exchange (browser session).
# ──────────────────────────────────────────────────────────────────────────────

SA_MGMT_BASE      = "https://management.api.umbrella.com"
SA_SSE_BASE       = "https://api.sse.cisco.com"
SA_OPEN_API_BASE  = "https://api.umbrella.com"  # open API base; also hosts the JWT exchange endpoint

# SA SP metadata (fixed for Cisco SSE — same across all orgs)
SA_SP_ENTITY_ID = "saml.fg.id.sse.cisco.com"
SA_SP_ACS_URL   = "https://fg.id.sse.cisco.com/gw/auth/acs/response"
SA_SCIM_URL     = "https://api.sse.cisco.com/identity/v2/scim"

# SP cert serial — confirmed from org 504 SP metadata; fallback if dynamic fetch fails
SA_SP_CERT_SERIAL_DEFAULT = "40019C6C7762BF3AB89A51B27222F88D"


def sa_refresh_okta_token(session_file: str = None) -> str:
    """Refresh the Okta access token using the refresh_token stored in scc_session.json.

    Returns a fresh access_token string, or '' on any failure.
    The Okta access token is short-lived (~30 min); the refresh_token is long-lived.
    """
    import json as _json, base64 as _b64
    sess = session_file or _SCC_SESSION_FILE
    try:
        with open(sess) as f:
            session = _json.load(f)
    except Exception:
        return ""

    refresh_token = ""
    client_id = ""
    token_url = ""
    scopes = ""
    for origin in session.get("origins", []):
        if "security.cisco.com" not in origin.get("origin", ""):
            continue
        for item in origin.get("localStorage", []):
            if item.get("name") != "okta-token-storage":
                continue
            try:
                val = _json.loads(item.get("value", "{}"))
                rt_obj = val.get("refreshToken", {})
                refresh_token = rt_obj.get("refreshToken", "")
                token_url = rt_obj.get("tokenUrl", "")
                scopes = " ".join(rt_obj.get("scopes", []))
                # Extract client_id from the stored access token claims
                at_raw = val.get("accessToken", {}).get("accessToken", "")
                if at_raw:
                    parts = at_raw.split(".")
                    if len(parts) >= 2:
                        pad = parts[1] + "=="
                        claims = _json.loads(_b64.b64decode(pad))
                        client_id = claims.get("cid", "")
            except Exception:
                pass
            break
        if refresh_token:
            break

    if not refresh_token or not client_id:
        return ""

    if not token_url:
        token_url = "https://sign-on.security.cisco.com/oauth2/ausr5ltkvjT6lODuy357/v1/token"
    if not scopes:
        scopes = "openid security:secure-access offline_access"

    try:
        r = requests.post(
            token_url,
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": client_id,
                "scope": scopes,
            },
            timeout=15,
        )
        r.raise_for_status()
        return r.json().get("access_token", "")
    except Exception:
        return ""


def sa_get_mgmt_jwt(okta_token: str,
                    org_id: str = "",
                    client_id: str = "",
                    client_secret: str = "") -> str:
    """Exchange Okta access token (from SCC localStorage) for SA/Umbrella management JWT.

    Correct endpoint: POST https://api.umbrella.com/auth/v2/oauth2/jwt-bearer/token
    Required body fields:
        grant_type = urn:ietf:params:oauth:grant-type:jwt-bearer
        assertion  = <okta_access_token>
        scope      = org/<org_id>          ← required; omitting it causes 400 invalid_request

    The management JWT has scope=role:root-admin and ~5-min TTL.
    It works against management.api.umbrella.com for SAML/SCIM/apikeys endpoints.
    NOTE: the old endpoint SA_SSE_BASE/auth/v2/jwt-bearer/token (no /oauth2/, wrong host)
    was permanently returning 400/401 — that was the root cause of all prior failures.
    """
    body = {
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": okta_token,
    }
    if org_id:
        body["scope"] = f"org/{org_id}"
    r = requests.post(
        f"{SA_OPEN_API_BASE}/auth/v2/oauth2/jwt-bearer/token",
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        data=body,
        timeout=15,
    )
    r.raise_for_status()
    return r.json()["access_token"]


def sa_get_fresh_okta_token_via_browser(log=None) -> str:
    """Use Playwright with saved SCC session to get a fresh Okta access token.

    The saved scc_session.json contains DT (trusted-device) cookies that should
    enable silent re-authentication to Cisco SSO without a Duo MFA push.
    Navigates to security.cisco.com, waits for Okta JS token renewal, and reads
    the fresh access_token from localStorage.

    Returns access_token string (aud=api://piam), or '' on any failure.
    Saves updated session to scc_session.json if a fresh token is obtained.
    """
    _log = log or (lambda s: print(f"     [sa-browser] {s}"))
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        _log("WARN: Playwright not available — skipping browser token refresh")
        return ""

    if not os.path.exists(_SCC_SESSION_FILE):
        _log("WARN: no saved SCC session — skipping browser token refresh")
        return ""

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        ctx = browser.new_context(**_scc_session_kwargs())
        page = ctx.new_page()
        try:
            _log("opening SCC in headless browser to refresh Okta token ...")
            try:
                page.goto("https://security.cisco.com",
                          timeout=90_000, wait_until="networkidle")
            except Exception:
                # networkidle may never fire on SCC — fall back to domcontentloaded
                page.goto("https://security.cisco.com",
                          timeout=90_000, wait_until="domcontentloaded")
                page.wait_for_timeout(5_000)

            url = page.url
            if "security.cisco.com" not in url or "sign-on" in url:
                _log(f"WARN: redirected to {url[:80]} — SCC session expired; "
                     "unable to refresh Okta token without MFA")
                return ""

            _log("SCC loaded; waiting for Okta token renewal (3s) ...")
            page.wait_for_timeout(3_000)

            token_data = page.evaluate("""() => {
                const raw = localStorage.getItem('okta-token-storage');
                if (!raw) return null;
                try { return JSON.parse(raw); } catch(e) { return null; }
            }""")

            if not token_data:
                _log("WARN: okta-token-storage not found in localStorage")
                return ""

            at_obj = token_data.get("accessToken", {})
            access_token = at_obj.get("accessToken", "")
            expires_at = at_obj.get("expiresAt", 0)

            import time as _time
            if access_token and expires_at > _time.time():
                mins_left = (expires_at - _time.time()) / 60
                _log(f"fresh Okta access_token obtained (expires in {mins_left:.0f}m)")
                _save_scc_session(ctx, _log)
                return access_token

            _log("WARN: Okta token in localStorage is still expired after page load")
            return ""

        except Exception as e:
            _log(f"WARN: browser token refresh failed: {e}")
            return ""
        finally:
            try:
                browser.close()
            except Exception:
                pass


def _sa_mgmt_req(mgmt_jwt: str, method: str, path: str,
                 json_body=None, xml_body: str = None,
                 params: dict = None, timeout: int = 20):
    """Low-level helper for management.api.umbrella.com requests."""
    hdrs = {"Authorization": f"Bearer {mgmt_jwt}"}
    kwargs = {}
    if json_body is not None:
        hdrs["Content-Type"] = "application/json"
        kwargs["json"] = json_body
    elif xml_body is not None:
        hdrs["Content-Type"] = "application/xml"
        kwargs["data"] = xml_body.encode()
    if params:
        kwargs["params"] = params
    r = requests.request(method, f"{SA_MGMT_BASE}{path}",
                         headers=hdrs, timeout=timeout, **kwargs)
    r.raise_for_status()
    return r


def sa_ensure_provisioning_profile(mgmt_jwt: str, org_id: str,
                                    label: str = "Duo",
                                    log=None) -> str:
    """Return existing Duo provisioning profile ID (source=/duo/scimv2), or create one.
    Returns profile_id as string.
    """
    _log = log or (lambda s: print(f"     [sa] {s}"))
    try:
        r = _sa_mgmt_req(mgmt_jwt, "GET",
                         f"/identity/v2/organizations/{org_id}/provisioningProfile")
        profiles = r.json()
        if not isinstance(profiles, list):
            profiles = [profiles]
        for p in profiles:
            if p.get("source") == "/duo/scimv2" or p.get("label") == label:
                pid = str(p.get("id", ""))
                _log(f"provisioning profile '{label}' found (id={pid})")
                return pid
    except Exception as e:
        _log(f"WARN: could not list provisioning profiles: {e}")

    # Create new profile
    r = _sa_mgmt_req(mgmt_jwt, "POST",
                     f"/identity/v2/organizations/{org_id}/provisioningProfile",
                     json_body={"label": label, "source": "/duo/scimv2"})
    pid = str(r.json().get("id", ""))
    _log(f"created provisioning profile '{label}' (id={pid})")
    return pid


def sa_generate_scim_token(mgmt_jwt: str, org_id: str, log=None) -> str:
    """Generate a new SCIM bearer token for the org.
    Returns the raw token string.
    """
    _log = log or (lambda s: print(f"     [sa] {s}"))
    r = _sa_mgmt_req(mgmt_jwt, "POST",
                     f"/auth/v2/organizations/{org_id}/apikeys",
                     json_body={"label": "Duo SCIM Token"})
    data = r.json()
    token = (data.get("auth_key") or data.get("token") or
             data.get("key") or data.get("access_token") or "")
    _log(f"SCIM token generated (len={len(token)})")
    return token


def sa_get_sp_cert_serial(mgmt_jwt: str, org_id: str) -> str:
    """Fetch SA SP cert serial from management API; fall back to known default."""
    try:
        r = _sa_mgmt_req(mgmt_jwt, "GET",
                         f"/samlmetadata/v1/organization/{org_id}/saml/sp",
                         timeout=10)
        xml = r.text
        import re as _re
        # X509SerialNumber or hex serial in the cert element
        m = _re.search(r"SerialNumber[^>]*>([0-9A-Fa-f]+)<", xml, _re.I)
        if m:
            return m.group(1).upper()
    except Exception:
        pass
    return SA_SP_CERT_SERIAL_DEFAULT


def sa_list_saml_profiles(mgmt_jwt: str, org_id: str) -> list:
    """List all IdP SAML metadata profiles for the org."""
    try:
        r = _sa_mgmt_req(mgmt_jwt, "GET",
                         f"/samlmetadata/v1/organization/{org_id}/metadata/all",
                         params={"mediatype": "json"})
        data = r.json()
        if isinstance(data, list):
            return data
        return data.get("results", data.get("data", []))
    except Exception:
        return []


def sa_delete_saml_profile(mgmt_jwt: str, org_id: str,
                            profile_id: str, log=None) -> bool:
    """Delete an existing SA SAML IdP profile."""
    _log = log or (lambda s: print(f"     [sa] {s}"))
    try:
        r = _sa_mgmt_req(mgmt_jwt, "DELETE",
                         f"/samlmetadata/v1/organization/{org_id}/idp/{profile_id}/metadata")
        _log(f"deleted SAML profile id={profile_id} (HTTP {r.status_code})")
        return True
    except Exception as e:
        _log(f"WARN: delete SAML profile {profile_id} failed: {e}")
        return False


def sa_create_saml_profile(mgmt_jwt: str, org_id: str, profile_id: str,
                            idp_metadata_xml: str, cert_serial: str,
                            log=None) -> bool:
    """Upload Duo IdP metadata XML to SA as a new SAML profile."""
    _log = log or (lambda s: print(f"     [sa] {s}"))
    params = {
        "group": "NA",
        "validity": "1",
        "timeunit": "DAYS",
        "idpType": "Duo",
        "multiSP": "false",
        "authenticationProfileName": "Duo SSO",
        "provisionalProfileName": "Duo",
        "isSSEOrg": "true",
        "certSerialNumber": cert_serial,
    }
    try:
        r = _sa_mgmt_req(
            mgmt_jwt, "POST",
            f"/samlmetadata/v1/organization/{org_id}/idp/{profile_id}/metadata",
            xml_body=idp_metadata_xml,
            params=params,
        )
        _log(f"SA SAML profile created (HTTP {r.status_code})")
        return True
    except Exception as e:
        _log(f"ERROR creating SA SAML profile: {e}")
        return False


# ──────────────────────────────────────────────────────────────────────────────
# Duo Admin browser-session API helpers
# Require sid + _xsrf cookies from a playwright-authenticated Duo admin session.
# ──────────────────────────────────────────────────────────────────────────────

DUO_NAMEID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"


def _duo_admin_xsrf_header(xsrf_cookie: str) -> str:
    """Compute x-xsrftoken header value from _xsrf cookie.
    Formula: hex(base64decode(cookie.split('|')[0]))
    """
    segment = xsrf_cookie.split("|")[0]
    pad = (4 - len(segment) % 4) % 4
    raw = base64.b64decode(segment + "=" * pad)
    return raw.hex()


def _duo_admin_session(admin_host: str, sid: str,
                       xsrf_cookie: str,
                       extra_cookies: dict = None) -> requests.Session:
    """Create a requests.Session pre-loaded with Duo admin cookies and XSRF header.

    extra_cookies: optional dict of additional cookies to set (e.g. AWS ALB sticky
    session cookies AWSALB/AWSALBTG extracted from the browser — required for the
    request to hit the same ALB backend that issued the sid).
    """
    sess = requests.Session()
    sess.cookies.set("sid", sid, domain=admin_host)
    sess.cookies.set("_xsrf", xsrf_cookie, domain=admin_host)
    for name, value in (extra_cookies or {}).items():
        sess.cookies.set(name, value, domain=admin_host)
    sess.headers.update({
        "x-xsrftoken": _duo_admin_xsrf_header(xsrf_cookie),
        "origin": f"https://{admin_host}",
        "referer": f"https://{admin_host}/",
        "user-agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
    })
    return sess


def duo_admin_get_or_create_saml_app(
        admin_ikey: str, admin_skey: str, admin_host: str,
        sid: str, xsrf_cookie: str,
        extra_cookies: dict = None,
        log=None) -> str:
    """Return ikey of existing sso_generic app, or create one via browser session.

    Uses the HMAC-signed Admin API to check for an existing app (cheaper),
    then falls back to the browser-session API to create a new one.
    Returns the app ikey string.
    """
    _log = log or (lambda s: print(f"     [duo-admin] {s}"))

    # 1. Check for existing sso_generic integration via Admin API
    try:
        integrations = _paginate(admin_ikey, admin_skey, admin_host,
                                 "/admin/v1/integrations")
        for integ in integrations:
            if integ.get("type") == "sso_generic":
                ikey = integ["integration_key"]
                _log(f"existing SAML SP app found (ikey={_mask_key(ikey)})")
                return ikey
    except Exception as e:
        _log(f"WARN: Admin API integration list failed: {e}")

    # 2. Create via browser session
    _log("creating new SAML SP app via browser session...")
    sess = _duo_admin_session(admin_host, sid, xsrf_cookie, extra_cookies)
    xsrf_hdr = _duo_admin_xsrf_header(xsrf_cookie)
    r = sess.post(
        f"https://{admin_host}/applications/protect/types",
        data={
            "type": "sso-generic",
            "assigned_aukey": "",
            "_xsrf": xsrf_hdr,
        },
        allow_redirects=False,
        timeout=20,
    )
    loc = r.headers.get("Location", "")
    import re as _re2
    m = _re2.search(r"/applications/([A-Z0-9]+)", loc)
    if not m:
        raise RuntimeError(
            f"Could not parse app ikey from redirect Location: {loc!r} "
            f"(HTTP {r.status_code})"
        )
    ikey = m.group(1)
    _log(f"created SAML SP app (ikey={_mask_key(ikey)})")
    return ikey


def duo_admin_configure_saml_app(
        admin_host: str, app_ikey: str,
        sid: str, xsrf_cookie: str,
        entity_id: str = SA_SP_ENTITY_ID,
        acs_url: str = SA_SP_ACS_URL,
        extra_cookies: dict = None,
        log=None) -> bool:
    """Configure Duo SAML SP app with SA entity ID and ACS URL (multipart form)."""
    _log = log or (lambda s: print(f"     [duo-admin] {s}"))
    sess = _duo_admin_session(admin_host, sid, xsrf_cookie, extra_cookies)
    xsrf_hdr = _duo_admin_xsrf_header(xsrf_cookie)
    r = sess.post(
        f"https://{admin_host}/applications/{app_ikey}/modify",
        files={
            "entity_id":       (None, entity_id),
            "acs-url-value-0": (None, acs_url),
            "nameid_format":   (None, DUO_NAMEID_FORMAT),
            "sign_response":   (None, "True"),
            "sign_assertion":  (None, "True"),
            "_xsrf":           (None, xsrf_hdr),
        },
        timeout=20,
    )
    if r.ok or r.status_code in (302, 303):
        _log(f"SAML SP app configured (entity_id={entity_id})")
        return True
    _log(f"ERROR configuring SAML SP app: HTTP {r.status_code} — {r.text[:200]}")
    return False


def duo_admin_configure_scim(
        admin_host: str, app_ikey: str,
        sid: str, xsrf_cookie: str,
        scim_token: str,
        scim_url: str = SA_SCIM_URL,
        extra_cookies: dict = None,
        log=None) -> bool:
    """Configure (or reconfigure) Duo SCIM outbound integration with new SA SCIM token."""
    _log = log or (lambda s: print(f"     [duo-admin] {s}"))
    sess = _duo_admin_session(admin_host, sid, xsrf_cookie, extra_cookies)
    payload = {
        "credentials": {
            "baseUrl": scim_url,
            "credentialType": "Bearer Token",
            "credentialDetail": {"token": scim_token},
        },
        "enabled": True,
    }
    r = sess.post(
        f"https://{admin_host}/admin/scim/outbound-integrations/{app_ikey}",
        json=payload,
        timeout=20,
    )
    if r.ok:
        _log("SCIM outbound integration configured")
        return True
    # 409 may mean integration already exists — treat as warning, not hard failure
    if r.status_code == 409:
        _log("WARN: SCIM outbound integration already exists (409) — treating as success")
        return True
    # 401/403 = auth failure (expired session) — hard failure, not a soft skip
    if r.status_code in (401, 403):
        _log(f"ERROR: SCIM configure auth failure HTTP {r.status_code}: {r.text[:200]}")
        return False
    _log(f"WARN: SCIM configure HTTP {r.status_code}: {r.text[:200]}")
    return r.status_code < 500


def duo_admin_get_saml_metadata_url(duo_host: str, app_ikey: str) -> str:
    """Construct the Duo IdP metadata URL from duo_host and app ikey.

    duo_host: e.g. 'api-2bb9ad3d.duosecurity.com'
    Returns:  'https://sso-2bb9ad3d.sso.duosecurity.com/saml2/sp/{app_ikey}/metadata'
    """
    import re as _re3
    m = _re3.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
    if not m:
        raise ValueError(f"Cannot parse hash from duo_host: {duo_host!r}")
    hash_ = m.group(1)
    return f"https://sso-{hash_}.sso.duosecurity.com/saml2/sp/{app_ikey}/metadata"


# ── SA headless helpers ───────────────────────────────────────────────────────

def sa_get_client_token(sa_api_key: str, sa_api_secret: str, log=None) -> str:
    """Get Cisco Umbrella/SSE OAuth2 bearer token via client_credentials grant.

    Uses api.umbrella.com/auth/v2/token with Basic auth (key:secret).
    NOTE: this token works for api.umbrella.com and api.sse.cisco.com but
    returns 403 on management.api.umbrella.com (which needs mgmt_jwt).
    """
    import base64 as _b64
    _log = log or (lambda s: print(f"     [sa-oauth] {s}"))
    creds = _b64.b64encode(f"{sa_api_key}:{sa_api_secret}".encode()).decode()
    r = requests.post(
        "https://api.umbrella.com/auth/v2/token",
        headers={
            "Authorization": f"Basic {creds}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        data={"grant_type": "client_credentials"},
        timeout=15,
    )
    r.raise_for_status()
    token = r.json().get("access_token", "")
    _log(f"SA client token obtained (len={len(token)})")
    return token


def sa_upload_idp_metadata(token: str, org_id: str,
                            idp_metadata_xml: str, log=None) -> bool:
    """Upload Duo IdP metadata XML to SA as a SAML IdP profile.

    Tries management.api.umbrella.com first (needs mgmt_jwt scope — may 403
    with a plain client token).  Falls back to api.sse.cisco.com SAML endpoint.
    Returns True if either path succeeds.
    """
    _log = log or (lambda s: print(f"     [sa-saml] {s}"))
    hdrs = {"Authorization": f"Bearer {token}",
            "Content-Type": "application/xml"}

    # ── Delete old profile(s) ────────────────────────────────────────────────
    for base in (SA_MGMT_BASE, SA_SSE_BASE):
        try:
            r_list = requests.get(
                f"{base}/samlmetadata/v1/organization/{org_id}/metadata/all",
                headers={"Authorization": f"Bearer {token}"},
                params={"mediatype": "json"},
                timeout=10,
            )
            if r_list.ok:
                profiles = r_list.json()
                if not isinstance(profiles, list):
                    profiles = profiles.get("results", [])
                for p in profiles:
                    pid = str(p.get("idpid") or p.get("id") or "")
                    if pid:
                        requests.delete(
                            f"{base}/samlmetadata/v1/organization/{org_id}/metadata/{pid}",
                            headers={"Authorization": f"Bearer {token}"},
                            timeout=10,
                        )
                        _log(f"deleted existing SAML profile {pid} via {base}")
                break
        except Exception as e:
            _log(f"WARN: list/delete profiles on {base}: {e}")

    # ── Upload new profile ───────────────────────────────────────────────────
    for base in (SA_MGMT_BASE, SA_SSE_BASE):
        try:
            r = requests.post(
                f"{base}/samlmetadata/v1/organization/{org_id}/metadata",
                headers=hdrs,
                data=idp_metadata_xml.encode(),
                timeout=20,
            )
            if r.ok:
                _log(f"SA SAML IdP profile uploaded via {base} (HTTP {r.status_code})")
                return True
            _log(f"WARN: SA SAML upload via {base} returned HTTP {r.status_code}: {r.text[:120]}")
        except Exception as e:
            _log(f"WARN: SA SAML upload via {base}: {e}")

    return False


def sa_generate_scim_token_client(token: str, org_id: str, log=None) -> str:
    """Generate a SA SCIM bearer token using a client OAuth token.

    Tries management.api.umbrella.com first, then api.umbrella.com.
    Returns the raw SCIM token string, or '' if both fail.
    """
    _log = log or (lambda s: print(f"     [sa-scim] {s}"))
    for base in (SA_MGMT_BASE, "https://api.umbrella.com"):
        try:
            r = requests.post(
                f"{base}/auth/v2/organizations/{org_id}/apikeys",
                headers={"Authorization": f"Bearer {token}",
                         "Content-Type": "application/json"},
                json={"label": "Duo SCIM Token"},
                timeout=15,
            )
            if r.ok:
                data = r.json()
                t = (data.get("auth_key") or data.get("token") or
                     data.get("key") or data.get("access_token") or "")
                if t:
                    _log(f"SA SCIM token generated via {base} (len={len(t)})")
                    return t
            _log(f"WARN: SCIM token via {base} returned HTTP {r.status_code}: {r.text[:80]}")
        except Exception as e:
            _log(f"WARN: SCIM token via {base}: {e}")
    return ""


def _load_saved_admin_cookies_for_org(duo_host: str) -> dict:
    """Load saved admin-domain cookies from scc_session.json for the given duo_host.

    Returns dict of {name: value} for the admin-XXXX.duosecurity.com domain,
    or {} if the file doesn't exist or no matching cookies are found.
    """
    import re as _re6, json as _js6
    m = _re6.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
    if not m:
        return {}
    admin_host = f"admin-{m.group(1)}.duosecurity.com"
    try:
        with open(_SCC_SESSION_FILE) as f:
            state = _js6.load(f)
        cookies = state if isinstance(state, list) else state.get("cookies", [])
        return {
            c["name"]: c["value"]
            for c in cookies
            if admin_host in c.get("domain", "")
            or c.get("domain", "").lstrip(".") in admin_host
        }
    except Exception:
        return {}


def _stale_sa_scim_users(sa_users: list, duo_users: list) -> list:
    """Secure Access SCIM users the CURRENT Duo org does not know about.

    Duo's connector names a user by email, or by username when there is no
    email, so a user belongs to this org when its userName matches either.
    Refuses to judge (returns []) unless the Duo list is non-empty AND at least
    one Secure Access user already matches it — without proof the current org
    is provisioning, an empty or failed read would otherwise wipe everyone.
    """
    current = set()
    for u in duo_users or []:
        for k in ("email", "username"):
            v = (u.get(k) or "").strip().lower()
            if v:
                current.add(v)
    if not current:
        return []
    known = [u for u in sa_users or []
             if (u.get("userName") or "").strip().lower() in current]
    if not known:
        return []
    return [u for u in sa_users
            if (u.get("userName") or "").strip().lower() not in current and u.get("id")]


def _push_duo_users_to_sa_scim(
    duo_ikey: str,
    duo_skey: str,
    duo_host: str,
    scim_token: str,
    scim_url: str = SA_SCIM_URL,
    log=None,
) -> int:
    """Push all active Duo users (with email) directly to the SA SCIM endpoint.

    Uses the stored SA SCIM token as a Bearer token.
    Skips users already present in SA (filter by userName).
    Returns the count of newly created users.
    """
    import time as _time
    _log = log or (lambda s: print(f"     [scim-push] {s}"))
    headers = {
        "Authorization": f"Bearer {scim_token}",
        "Content-Type": "application/scim+json",
        "Accept": "application/scim+json",
    }
    # Fetch Duo users
    try:
        users = _paginate(duo_ikey, duo_skey, duo_host, "/admin/v1/users")
    except Exception as e:
        _log(f"WARN: Duo user list failed: {e}")
        return 0

    targets = [u for u in users if u.get("email") and "@" in u.get("email", "")]
    _log(f"Duo users with email: {len(targets)}")
    if not targets:
        return 0

    pushed = 0
    for u in targets:
        email = u.get("email", "").strip()
        realname = u.get("realname", "").strip()
        username = u.get("username", "").strip()
        if not email:
            continue
        parts = realname.split() if realname else [username]
        first = parts[0] if parts else username
        last = parts[-1] if len(parts) > 1 else ""
        # Check existence first
        try:
            check = requests.get(
                f"{scim_url}/Users",
                headers=headers,
                params={"filter": f'userName eq "{email}"'},
                timeout=15,
            )
            if check.ok and check.json().get("totalResults", 0) > 0:
                _log(f"  skip (exists): {email}")
                continue
        except Exception:
            pass
        scim_user = {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": email,
            "name": {"givenName": first, "familyName": last, "formatted": realname or username},
            "emails": [{"value": email, "type": "work", "primary": True}],
            "displayName": realname or username,
            "active": True,
        }
        try:
            r = requests.post(f"{scim_url}/Users", headers=headers, json=scim_user, timeout=15)
            if r.status_code in (200, 201):
                _log(f"  created: {email}")
                pushed += 1
            elif r.status_code == 409:
                _log(f"  already exists: {email}")
            else:
                _log(f"  WARN {email} → {r.status_code}: {r.text[:120]}")
        except Exception as e:
            _log(f"  WARN push error for {email}: {e}")
        _time.sleep(0.25)

    _log(f"SA SCIM push complete: {pushed} new users created")
    return pushed


def duo_sa_configure_headless(
    pod_id: str,
    db_path: str,
    log=None,
) -> tuple[bool, str]:
    """Headless SA SAML + Duo SCIM configuration using only stored credentials.

    Steps (all soft-fail — never blocks the pipeline):
    1.  Get Duo SAML SSO app ikey via HMAC Admin API (list sso_generic integrations)
    2.  Fetch Duo IdP metadata XML from public SSO metadata URL
    3.  Get SA OAuth2 client token (api.umbrella.com client_credentials)
    3.5 Get SA management JWT: try refresh_token → Okta; fallback Playwright DT-cookie
        silent re-auth; needed for management.api.umbrella.com (SAML/SCIM endpoints)
    4.  Upload Duo IdP metadata to SA (management JWT preferred; client token fallback)
    5.  Generate SA SCIM token (management JWT preferred; client token fallback)
    6.  Configure Duo SCIM outbound (browser session cookies from scc_session.json)
    7.  Run authproxy_update_sso_enrollment_code.exe on AD1 via WinRM to enroll proxy
    7.5 Playwright Duo admin portal: enable AD auth source, add permitted domain,
        configure Default routing rule → Active Directory
    8.  Trigger Duo AD directory sync (per-user syncuser calls)

    Always returns ok=True.
    """
    import sqlite3 as _sq6, re as _re7
    _log = log or (lambda s: print(f"     [saml-headless] {s}"))
    results = []

    # ── 0. Load creds ──────────────────────────────────────────────────────────
    try:
        with contextlib.closing(_sq6.connect(db_path)) as conn, conn:
            conn.row_factory = _sq6.Row
            pod_row = conn.execute(
                "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
            ).fetchone()
            if not pod_row:
                return True, "POD not found — SA/SCIM skipped"
            scc_org = pod_row["scc_org"] or ""
            m = _re7.search(r"pseudoco-(\d+)", scc_org)
            if not m:
                return True, "Cannot determine org number — SA/SCIM skipped"
            org_num = m.group(1)
            oc = dict(conn.execute(
                "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
            ).fetchone() or {})
    except Exception as e:
        return True, f"DB read error (non-fatal): {e}"

    duo_ikey      = oc.get("duo_ikey", "").strip()
    duo_skey      = oc.get("duo_skey", "").strip()
    duo_host      = oc.get("duo_host", "").strip()
    sa_org_id     = oc.get("sa_org_id", "").strip()
    sa_api_key    = oc.get("sa_api_key", "").strip()
    sa_api_secret = oc.get("sa_api_secret", "").strip()
    app_ikey      = oc.get("duo_saml_app_ikey", "").strip()
    stored_scim_token = oc.get("sa_scim_token", "").strip()

    if not duo_ikey or not duo_skey or not duo_host:
        return True, "Duo Admin API credentials missing — SA/SCIM skipped"

    # ── 1. Duo SAML app ikey ──────────────────────────────────────────────────
    if not app_ikey:
        _log("searching Duo Admin API for sso_generic integration ...")
        try:
            all_types = []
            for integ in _paginate(duo_ikey, duo_skey, duo_host, "/admin/v1/integrations"):
                t = integ.get("type", "")
                all_types.append(t)
                if t in ("sso_generic", "sso", "generic_sso", "saml_sp"):
                    app_ikey = integ["integration_key"]
                    _log(f"found SAML app ikey={_mask_key(app_ikey)} (type={t})")
                    break
            if not app_ikey:
                _log(f"integration types found: {list(set(all_types))}")
            if app_ikey:
                with contextlib.closing(_sq6.connect(db_path)) as conn, conn:
                    conn.execute(
                        "UPDATE org_credentials SET duo_saml_app_ikey=? WHERE org_number=?",
                        (app_ikey, org_num)
                    )
        except Exception as e:
            _log(f"WARN: Admin API integration list failed: {e}")

    if app_ikey:
        results.append(f"SAML app ikey={_mask_key(app_ikey)}")
    else:
        results.append("WARN: no SAML app found — create sso_generic integration in Duo Admin")

    # ── 2. Duo IdP metadata XML ───────────────────────────────────────────────
    idp_xml = ""
    if app_ikey:
        try:
            meta_url = duo_admin_get_saml_metadata_url(duo_host, app_ikey)
            r_meta = requests.get(meta_url, timeout=15)
            r_meta.raise_for_status()
            idp_xml = r_meta.text
            _log(f"Duo IdP metadata fetched ({len(idp_xml)} bytes)")
            results.append("IdP metadata OK")
        except Exception as e:
            _log(f"WARN: IdP metadata fetch failed: {e}")
            results.append(f"IdP metadata failed: {e}")

    # ── 3. SA client token ────────────────────────────────────────────────────
    sa_token = ""
    if sa_api_key and sa_api_secret:
        try:
            sa_token = sa_get_client_token(sa_api_key, sa_api_secret, log=_log)
            results.append("SA token OK")
        except Exception as e:
            _log(f"WARN: SA client token failed: {e}")
            results.append("SA token failed (no SA API creds?)")
    else:
        _log("WARN: SA API credentials not set — skipping SA SAML/SCIM config")
        results.append("SA SAML/SCIM skipped (no SA creds)")

    # ── 3.5. SA management JWT (needed for SAML upload + SCIM token) ──────────
    # Priority: (1) refresh_token → fresh Okta token; (2) browser (Playwright)
    # → auto-renewed token via DT cookie; (3) skip (soft-fail, API may 403).
    mgmt_jwt = ""
    if sa_api_key and sa_api_secret:
        try:
            fresh_okta = sa_refresh_okta_token()
            if not fresh_okta:
                _log("refresh_token expired — trying browser-based Okta token refresh ...")
                fresh_okta = sa_get_fresh_okta_token_via_browser(log=_log)
            if fresh_okta:
                _log("Okta token obtained; exchanging for SA management JWT ...")
                mgmt_jwt = sa_get_mgmt_jwt(fresh_okta, org_id=sa_org_id)
                _log(f"SA management JWT obtained (len={len(mgmt_jwt)})")
                results.append("SA mgmt JWT OK")
            else:
                _log("WARN: Okta token unavailable (session expired + browser failed) — "
                     "SA SAML/SCIM may 403")
                results.append("SA mgmt JWT skipped (Okta refresh failed)")
        except Exception as e:
            _log(f"WARN: SA management JWT failed ({e}) — SA SAML/SCIM may 403")
            results.append(f"SA mgmt JWT failed: {e}")

    # ── 4. SA SAML IdP profile ────────────────────────────────────────────────
    if (mgmt_jwt or sa_token) and sa_org_id and idp_xml:
        try:
            tok4 = mgmt_jwt or sa_token
            ok4 = sa_upload_idp_metadata(tok4, sa_org_id, idp_xml, log=_log)
            results.append("SA SAML profile " + ("uploaded" if ok4 else "skipped (403 — needs mgmt_jwt)"))
        except Exception as e:
            _log(f"WARN: SA SAML profile error: {e}")
            results.append(f"SA SAML error: {e}")

    # ── 5. SA SCIM token ──────────────────────────────────────────────────────
    scim_token = ""
    if sa_org_id:
        if stored_scim_token:
            scim_token = stored_scim_token
            _log(f"SA SCIM token loaded from DB (len={len(scim_token)})")
            results.append("SA SCIM token loaded from DB")
        else:
            try:
                if mgmt_jwt:
                    scim_token = sa_generate_scim_token(mgmt_jwt, sa_org_id, log=_log)
                elif sa_token:
                    scim_token = sa_generate_scim_token_client(sa_token, sa_org_id, log=_log)
                results.append("SA SCIM token " + ("generated" if scim_token else "failed (403?)"))
            except Exception as e:
                _log(f"WARN: SA SCIM token error: {e}")
                results.append(f"SA SCIM token error: {e}")

    # ── 6. Duo SCIM outbound config ───────────────────────────────────────────
    if scim_token and app_ikey:
        _log("configuring Duo SCIM outbound (using saved browser session) ...")
        try:
            _admin_cookies = _load_saved_admin_cookies_for_org(duo_host)
            sid  = _admin_cookies.get("sid", "")
            xsrf = _admin_cookies.get("_xsrf", "")
            import re as _re8
            _m8 = _re8.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
            admin_host = f"admin-{_m8.group(1)}.duosecurity.com" if _m8 else ""
            if sid and xsrf and admin_host:
                extra = {k: v for k, v in _admin_cookies.items() if k not in ("sid", "_xsrf")}
                ok6 = duo_admin_configure_scim(
                    admin_host, app_ikey, sid, xsrf,
                    scim_token=scim_token, extra_cookies=extra, log=_log,
                )
                results.append("Duo SCIM " + ("configured" if ok6 else "configure failed (session expired?)"))
            else:
                _log("WARN: no saved admin browser session for Duo SCIM config")
                results.append("Duo SCIM skipped (no saved browser session)")
        except Exception as e:
            _log(f"WARN: Duo SCIM configure error: {e}")
            results.append(f"Duo SCIM error: {e}")

    # ── 7. authproxyctl enroll — refresh rikey for [sso] section ─────────────
    # Runs authproxyctl.exe enroll on AD1 via WinRM to get a fresh enrollment
    # key (rikey). Replaces the stale rikey in authproxy_cfg and re-pushes.
    # Soft-fails — never blocks the pipeline.
    try:
        _log("running authproxyctl enroll on AD1 to refresh rikey ...")
        _enroll_ok, _enroll_msg = duo_authproxy_enroll_and_update(
            pod_id, db_path, log=_log
        )
        if _enroll_ok:
            results.append(f"authproxyctl enroll OK (rikey={_mask_key(_enroll_msg)})")
        else:
            _log(f"WARN: authproxyctl enroll failed: {_enroll_msg}")
            results.append(f"authproxyctl enroll failed: {_enroll_msg}")
    except Exception as e:
        _log(f"WARN: authproxyctl enroll error: {e}")
        results.append(f"authproxyctl enroll error: {e}")

    # ── 7.5. Duo Admin Portal: enable auth source, add domain, set routing rule ─
    # Uses Playwright + saved SCC DT cookies. Soft-fails on any error.
    try:
        _log("configuring Duo admin portal (enable auth source, domain, routing rule) ...")
        _portal_ok, _portal_msg = duo_admin_portal_configure(pod_id, db_path, log=_log)
        _log(f"portal configure: {_portal_msg}")
        results.append(_portal_msg)
    except Exception as e:
        _log(f"WARN: duo_admin_portal_configure error: {e}")
        results.append(f"portal configure error: {e}")

    # ── 8. AD directory sync ──────────────────────────────────────────────────
    _sync_ok, sync_msg = duo_trigger_ad_sync(duo_ikey, duo_skey, duo_host, log=_log)
    results.append(sync_msg)

    # ── 9. Push Duo users directly to SA SCIM ────────────────────────────────
    if scim_token and duo_ikey and duo_skey and duo_host:
        try:
            _log("pushing Duo users directly to SA SCIM ...")
            _pushed = _push_duo_users_to_sa_scim(
                duo_ikey, duo_skey, duo_host, scim_token, log=_log
            )
            results.append(f"SA SCIM direct push: {_pushed} users created")
        except Exception as e:
            _log(f"WARN: SA SCIM direct push error: {e}")
            results.append(f"SA SCIM direct push error: {e}")
    else:
        results.append("SA SCIM direct push skipped (no scim_token or Duo creds)")

    return True, " | ".join(results)


# ──────────────────────────────────────────────────────────────────────────────
# Playwright browser session helper
# Launches headless Chromium, authenticates to SCC via iDAC auto-login URL,
# then navigates to Duo admin and extracts session credentials.
# ──────────────────────────────────────────────────────────────────────────────

def _idac_navigate_to_scc(ctx, page, idac_url: str, timeout_ms: int, log):
    """
    Navigate to iDAC URL and follow through to security.cisco.com.

    Handles two iDAC URL formats:
      - Direct auto-login (loaders/loader-*-autologin-saml.php) — browser
        automatically lands on security.cisco.com after one redirect.
      - Adaptive card (requestoutput.php?htmlTemplate=_generic_adaptivecards.php)
        — page shows a grid of service tiles; we must find and click the SCC
        tile to trigger the authenticated redirect.

    Returns the Playwright Page that is now on security.cisco.com.
    Raises RuntimeError if navigation fails at any stage.
    """
    log("navigating to iDAC URL ...")
    # Use "load" (not "networkidle") — adaptive card pages keep background-polling
    # and will never reach networkidle, causing a 90-second timeout.
    try:
        page.goto(idac_url, timeout=timeout_ms, wait_until="load")
    except Exception as e:
        # "load" itself timed out — try just waiting for HTTP headers
        if "networkidle" in str(e) or "load" in str(e).lower():
            log(f"WARN: goto with wait_until=load timed out, retrying with commit: {e}")
            page.goto(idac_url, timeout=timeout_ms, wait_until="commit")
            page.wait_for_timeout(3000)
        else:
            raise

    # Already on SCC — direct auto-login format worked
    if "security.cisco.com" in page.url:
        log(f"iDAC auto-redirected to SCC: {page.url[:80]}")
        return page

    # Adaptive card page — find and click the SCC service tile
    if "requestoutput.php" in page.url or "idac.cat-dcloud.com" in page.url:
        log(f"iDAC adaptive card detected (url={page.url[:80]}); waiting for tiles to load ...")

        # Tiles are populated by an AJAX call to getRequestStatus().
        # Some tiles load quickly; the "Loading data..." placeholder in the last
        # section (session history) may NEVER resolve — use a short timeout and
        # proceed regardless.
        try:
            page.wait_for_function(
                "() => !document.body.textContent.includes('Loading data...')",
                timeout=8_000,
            )
            page.wait_for_timeout(1000)  # let final render settle
            log("tiles loaded (Loading data... gone)")
        except Exception:
            log("tiles partially loaded (Loading data... still present) — proceeding")
            page.wait_for_timeout(2000)

        scc_selectors = [
            # iDAC adaptive card: SCC tile is a <button>View</button>
            "button:has-text('View')",
            # Autologin / loader URLs (iDAC link format for SCC tile)
            "a[href*='security.cisco.com']",
            "a[href*='autologin']",
            "a[href*='loader-cisco']",
            "a[href*='idac.cat-dcloud.com/loaders/']",
            # Text-based selectors
            "a:has-text('Security Cloud')",
            "a:has-text('Cisco Security')",
            "a:has-text('SecureX')",
            "a:has-text('SCC')",
            "a:has-text('Security')",
            "a:has-text('Go to account')",
            "a:has-text('Go to')",
            # Button/div fallbacks
            "button:has-text('Security Cloud')",
            "button:has-text('Cisco Security')",
            "button:has-text('SecureX')",
            "button:has-text('Security')",
            "[onclick*='security.cisco.com']",
            "[data-url*='security.cisco.com']",
            "[href*='security.cisco.com']",
        ]

        scc_link = None
        for sel in scc_selectors:
            try:
                lc = page.locator(sel)
                if lc.count() > 0:
                    scc_link = lc.first
                    log(f"SCC tile found via selector: {sel!r}")
                    break
            except Exception:
                continue

        if scc_link is None:
            # Dump page content to help diagnose selector mismatch
            try:
                html_snippet = page.evaluate(
                    "() => document.body.innerHTML.slice(0, 8000)"
                )
                log(f"SCC tile NOT found. Page HTML (8000 chars):\n{html_snippet}")
                # Also write to a file so it persists after container exit
                try:
                    with open("/tmp/idac_adaptive_card_debug.html", "w") as _fh:
                        _fh.write(f"<!-- URL: {page.url} -->\n{html_snippet}")
                    log("HTML dump written to /tmp/idac_adaptive_card_debug.html")
                except Exception:
                    pass
            except Exception as he:
                log(f"SCC tile NOT found. Could not dump HTML: {he}")
            raise RuntimeError(
                f"Could not find SCC service tile on iDAC adaptive card. "
                f"URL={page.url[:100]}"
            )

        # Click — SCC tile may open in a new tab
        try:
            with ctx.expect_page(timeout=30_000) as new_page_info:
                scc_link.click(timeout=10_000)
            scc_page = new_page_info.value
            scc_page.wait_for_load_state("load", timeout=timeout_ms)
            log(f"SCC opened in new tab: {scc_page.url[:80]}")
        except Exception:
            # No new tab — same-tab navigation
            try:
                page.wait_for_url("*security.cisco.com*", timeout=timeout_ms)
            except Exception:
                if "security.cisco.com" not in page.url:
                    raise RuntimeError(
                        f"After clicking SCC tile, did not land on SCC — got: {page.url[:100]}"
                    )
            scc_page = page
            log(f"SCC loaded in same tab: {scc_page.url[:80]}")

        # Final guard + wait for SCC app to fully load and populate sessionStorage
        if "security.cisco.com" not in scc_page.url:
            try:
                scc_page.wait_for_url("*security.cisco.com*", timeout=30_000)
            except Exception:
                raise RuntimeError(
                    f"iDAC adaptive card SCC navigation failed — final URL: {scc_page.url[:100]}"
                )
        # Give SCC React app time to set okta-token-storage in sessionStorage
        scc_page.wait_for_timeout(5000)
        return scc_page

    # Unknown page — try waiting for SCC redirect (should not normally reach here)
    try:
        page.wait_for_url("*security.cisco.com*", timeout=timeout_ms)
    except Exception:
        current = page.url
        log(f"URL after iDAC goto: {current[:100]}")
        if "security.cisco.com" not in current:
            page.wait_for_timeout(5000)
            if "security.cisco.com" not in page.url:
                raise RuntimeError(
                    f"iDAC did not land on security.cisco.com — got: {page.url[:120]}"
                )
    log(f"SCC loaded: {page.url[:80]}")
    return page


def get_browser_sessions(idac_url: str, duo_host: str,
                         timeout_ms: int = 90_000,
                         log=None) -> dict:
    """
    Launch headless Chromium, authenticate to SCC via iDAC auto-login URL,
    then navigate to the Duo admin panel and extract session credentials.

    Returns dict with keys:
      okta_token  – Okta access token (for sa_get_mgmt_jwt)
      duo_sid     – Duo admin 'sid' cookie value
      duo_xsrf    – Duo admin '_xsrf' cookie value
      admin_host  – Duo admin hostname (e.g. admin-2bb9ad3d.duosecurity.com)

    Raises RuntimeError on failure.
    """
    _log = log or (lambda s: print(f"     [browser] {s}"))

    from playwright.sync_api import sync_playwright
    import re as _re4

    # Derive admin host from duo_host: api-X → admin-X
    m4 = _re4.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
    expected_admin = f"admin-{m4.group(1)}.duosecurity.com" if m4 else None

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled"],
        )
        ctx = browser.new_context(
            ignore_https_errors=True,
            user_agent=(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            viewport={"width": 1400, "height": 900},
        )
        page = ctx.new_page()

        # Step 1: iDAC → SCC (handles direct auto-login and adaptive card formats)
        page = _idac_navigate_to_scc(ctx, page, idac_url, timeout_ms, _log)

        # Step 2: Extract Okta access token from sessionStorage
        def _get_okta_token():
            try:
                return page.evaluate(
                    "(() => { try { "
                    "const raw = sessionStorage.getItem('okta-token-storage'); "
                    "if (!raw) return ''; "
                    "const obj = JSON.parse(raw); "
                    "return (obj.accessToken && obj.accessToken.accessToken) || ''; "
                    "} catch(e) { return ''; } })()"
                )
            except Exception:
                return ""

        okta_token = _get_okta_token()
        if not okta_token:
            page.wait_for_timeout(3000)
            okta_token = _get_okta_token()
        if not okta_token:
            page.wait_for_timeout(5000)
            okta_token = _get_okta_token()
        if not okta_token:
            # Also try localStorage
            try:
                okta_token = page.evaluate(
                    "(() => { try { "
                    "const raw = localStorage.getItem('okta-token-storage'); "
                    "if (!raw) return ''; "
                    "const obj = JSON.parse(raw); "
                    "return (obj.accessToken && obj.accessToken.accessToken) || ''; "
                    "} catch(e) { return ''; } })()"
                )
            except Exception:
                pass
        if not okta_token:
            _log(f"sessionStorage keys: {page.evaluate('() => Object.keys(sessionStorage)')}")
            _log(f"current URL: {page.url[:120]}")
            raise RuntimeError(
                "Could not extract Okta token from SCC sessionStorage — "
                "login or org selection may not have completed"
            )
        _log("Okta token extracted from SCC sessionStorage")

        # Step 3: Navigate to SCC Duo dashboard and click admin link
        _log("navigating to SCC Duo dashboard...")
        duo_page = None
        try:
            page.goto(
                "https://security.cisco.com/duo/dashboard/",
                timeout=timeout_ms,
                wait_until="networkidle",
            )
            page.wait_for_timeout(2000)

            # Find Duo admin link — try several patterns
            admin_link = None
            for sel in [
                f"a[href*='{expected_admin}']" if expected_admin else "",
                "a[href*='admin-'][href*='duosecurity']",
                "a:has-text('Duo Admin')",
                "a:has-text('Admin Panel')",
                "a:has-text('Open Duo')",
            ]:
                if not sel:
                    continue
                try:
                    lc = page.locator(sel)
                    if lc.count() > 0:
                        admin_link = lc.first
                        break
                except Exception:
                    continue

            if admin_link:
                with ctx.expect_page(timeout=30_000) as new_page_info:
                    admin_link.click(timeout=10_000)
                duo_page = new_page_info.value
                duo_page.wait_for_load_state("networkidle", timeout=timeout_ms)
                _log(f"Duo admin opened via link: {duo_page.url[:80]}")
        except Exception as e:
            _log(f"WARN: SCC Duo dashboard approach failed ({e}), trying direct navigation")

        # Fallback: navigate directly to Duo admin host from browser context
        if duo_page is None and expected_admin:
            _log(f"trying direct navigation to https://{expected_admin}/ ...")
            duo_page = ctx.new_page()
            duo_page.goto(
                f"https://{expected_admin}/",
                timeout=timeout_ms,
                wait_until="networkidle",
            )
            # Check if we got a login page or an authenticated session
            if "login" in duo_page.url or "duosecurity.com/login" in duo_page.url:
                raise RuntimeError(
                    f"Direct Duo admin navigation landed on login page — "
                    "SSO did not carry over. Use iDAC URL for Duo dashboard flow."
                )
            _log(f"Direct Duo admin loaded: {duo_page.url[:80]}")

        if duo_page is None:
            raise RuntimeError("Could not open Duo admin panel via any method")

        # Step 4: Extract admin hostname and session cookies
        admin_host_actual = duo_page.url.split("/")[2]
        _log(f"Duo admin host: {admin_host_actual}")

        all_cookies = ctx.cookies()
        # Filter cookies for the Duo admin domain
        duo_cookies = {
            c["name"]: c["value"]
            for c in all_cookies
            if admin_host_actual in c.get("domain", "")
            or c.get("domain", "").lstrip(".") in admin_host_actual
        }
        sid = duo_cookies.get("sid", "")
        xsrf = duo_cookies.get("_xsrf", "")

        if not sid:
            # Try all cookies (domain matching can be loose)
            all_dict = {c["name"]: c["value"] for c in all_cookies}
            sid = all_dict.get("sid", "")
            xsrf = all_dict.get("_xsrf", "")

        browser.close()

        if not sid:
            raise RuntimeError("Could not extract 'sid' cookie from Duo admin session")
        if not xsrf:
            raise RuntimeError("Could not extract '_xsrf' cookie from Duo admin session")

        _log("Duo admin session cookies extracted")
        return {
            "okta_token": okta_token,
            "duo_sid":    sid,
            "duo_xsrf":   xsrf,
            "admin_host": admin_host_actual,
        }


# ──────────────────────────────────────────────────────────────────────────────
# Fetch iDAC auto-login URL from lab jump host dashboard
# ──────────────────────────────────────────────────────────────────────────────

# Jump host IP — WinRM port 5985 is open; has Python 3.11.4 + idac_sdk installed.
import ui_wait                      # wait_for / SETTLE_TIMEOUT, polled waits
from ui_wait import absent_message  # page-state-aware failure messages

JUMP_HOST_IP = "198.18.133.36"
# Jumphost1 authenticates as the DOMAIN user demouser, not administrator.
# Verified on POD-3 (2026-09-02): "administrator" is rejected outright with
# InvalidCredentialsError, while corp.pseudoco.com\\demouser succeeds and
# whoami returns corp-pseudoco\\demouser on jumper1. The name must be domain
# qualified — bare "demouser" is also rejected. AD1 still uses administrator
# (see AD_WINRM_USER); the two hosts differ.
#
# Read from the environment per CLAUDE.md rather than carrying the literal
# forward; the defaults keep existing setups working without a .env.
JUMP_HOST_WINRM_CREDS = (
    os.environ.get("JUMP_HOST_WINRM_USER", "corp.pseudoco.com\\demouser"),
    LAB_PASS,
)

# Python script written to jump host temp file to generate a fresh iDAC URL.
# Reads C:\dcloud\session.xml for DCLOUD_SESSION auth credentials.
_IDAC_SDK_SCRIPT = """\
import asyncio, sys, xml.etree.ElementTree as ET
from idac_sdk import (
    IDACRequestAsync, IDACControllerAsync,
    IDACAuthType, IDACRequestType, SessionData,
)

async def get_url():
    root = ET.parse('C:\\\\dcloud\\\\session.xml')
    device_name = root.find('.//device/name').text
    pod_number = device_name.split('-P')[-1]
    email = 'x-arch-duo-' + pod_number + '@dcloud.cisco.com'
    sd = SessionData(recipeName='cross-arch-sec-main', recipePath='sevt-lab/')
    sd.set('email', email)
    sd.set('tenant', pod_number)
    ctrl = IDACControllerAsync(auth_type=IDACAuthType.DCLOUD_SESSION)
    req = IDACRequestAsync(session_data=sd, controller=ctrl)
    await req.create(request_type=IDACRequestType.SIMPLE)
    state = await req.wait_for_status()
    sys.stdout.write(state.outputUrl)
    sys.stdout.flush()

asyncio.run(get_url())
"""



# ── Reading a pod's EXISTING iDAC URL (never minting one) ────────────────────
SESSION_AUTOMATION_LOG = r"C:\dcloud\session_automation.log"


def read_idac_url_from_session(pod_id: str, log=None) -> str:
    r"""Read the iDAC URL dCloud already created for this session. Read-only.

    DUO-SCC org mode never uses iDAC: returns a placeholder that _scc_open_session ignores.

    dCloud writes the session's iDAC URL into C:\dcloud\session_automation.log
    on the jump host when the pod spins up. That URL corresponds to the orgs the
    pod was PROVISIONED with, which is exactly what we want — verified
    byte-identical (sha 0c4c8d62..., 121 chars) to the URL stored for POD-17's
    org 502.

    This is the alternative to idac_sdk, which does not fetch anything: it
    REPROVISIONS, minting a new Duo AND SCC AND Meraki org and orphaning
    whatever was registered against the originals. Prefer this always.

    Returns "" when no URL can be read; callers must not fall back to minting.
    """
    if _org_mode(pod_id):
        return "duo-scc://automator"
    import re as _re
    _log = log or (lambda m: None)
    try:
        sess = _winrm_connect_jump(pod_id, log=log)
    except Exception as e:
        _log(f"could not reach the jump host to read the session log: {e}")
        return ""
    # Report a FAILED read differently from a log that genuinely holds no URL.
    # Those were indistinguishable — both produced "no iDAC URL found in the
    # session log" — and a transient WinRM drop was read as a clean negative on
    # POD-5, whose log did contain the URL all along. That matters twice over:
    # duo_refresh_session_scope() cannot detect a rotated session without this
    # value, so a mislabelled transient silently disables it on exactly the run
    # it exists for. Emit a sentinel so the three cases stay distinct, and retry
    # once, because the failure we saw was transient.
    #
    # Note the file is only ~6KB: matching remotely buys nothing and the earlier
    # Select-String pipeline was itself what timed out, so read the file whole
    # and match locally.
    ps = (r"$p='" + SESSION_AUTOMATION_LOG + r"'; "
          r"if (Test-Path $p) { Get-Content $p -Raw } else { Write-Output '@@MISSING@@' }")
    try:
        for attempt in (1, 2):
            r = sess.run_ps(ps)
            out = (r.std_out or b"").decode("utf-8", errors="replace")
            err = (r.std_err or b"").decode("utf-8", errors="replace").strip()
            if getattr(r, "status_code", 0) != 0 or (not out.strip() and err):
                _log(f"session log read FAILED (attempt {attempt}/2, "
                     f"rc={getattr(r, 'status_code', '?')}): {err[:160]}")
                continue
            if "@@MISSING@@" in out:
                _log(f"{SESSION_AUTOMATION_LOG} does not exist on the jump host")
                return ""
            m = _re.search(r"https://idac\.cat-dcloud\.com[^\s\"'<>]+", out)
            if m:
                url = m.group(0)
                _log(f"read existing iDAC URL from the session log ({len(url)} chars)")
                return url
            _log(f"no iDAC URL in the session log ({len(out)} chars read) — the "
                 f"log exists but records no iDAC redirect for this session")
            return ""
        _log("could not read the session log after 2 attempts — treating the "
             "iDAC URL as UNKNOWN, not as absent")
        return ""
    except Exception as e:
        _log(f"could not read the session log: {type(e).__name__}: {e}")
        return ""
    finally:
        try:
            sess.close()
        except Exception:
            pass


# Columns describing the pod's DUO org specifically. dCloud builds a NEW Duo org
# for every session, so these go stale together — while the row holding them,
# keyed by the SCC org number, stays perfectly valid. Deliberately excludes
# sa_scim_token / sa_scim_url: those belong to Secure Access, whose org is stable
# across sessions, and the token already has its own validity probe
# (_scim_token_valid) in the saml_scim_config gate.
# ── DUO-SCC org mode ──────────────────────────────────────────────────────────
# duo_scc.run_card reuses the Duo card's SSO/SAML/SCIM functions unchanged except at
# three points, switched per thread while `with org_mode(ctx):` is active for ctx.pod_id:
#   * the org_credentials row they read becomes ctx.row (keys from ~/.one_lab_automator/duo)
#   * duo_passkey_login / _scc_open_session become the automator's Duo / SCC sign-in
#   * their org_credentials writes go to ctx.save(**fields) (the org json), never the DB
# Per thread, so a duo card running on another POD at the same time is untouched.
_ORG_MODE = threading.local()


def _org_mode(pod_id: str = ""):
    om = getattr(_ORG_MODE, "ctx", None)
    if om is None or (pod_id and om.pod_id != pod_id):
        return None
    return om


@contextlib.contextmanager
def org_mode(ctx):
    prev = getattr(_ORG_MODE, "ctx", None)
    _ORG_MODE.ctx = ctx
    try:
        yield ctx
    finally:
        _ORG_MODE.ctx = prev


def _oc_for(pod_id: str, oc: dict) -> dict:
    """The credentials row a reused function should see: the org json in org mode, else the DB row."""
    om = _org_mode(pod_id)
    return dict(om.row) if om else oc


def _oc_save(pod_id: str, db_path: str, org_num, sql: str, params: tuple, **fields) -> None:
    """One org_credentials write: to the org json in org mode, else the given UPDATE."""
    om = _org_mode(pod_id)
    if om:
        om.save(**fields)
        return
    import sqlite3 as _sq
    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.execute(sql, params)


def _duo_scc_owner(pod_id: str, db_path: str) -> str:
    """Non-empty when DUO-SCC has bound this POD's org Duo to it (and this is not DUO-SCC itself).

    Every legacy-path function that rewrites AD1's authproxy.cfg for a POD calls
    this first: on such a POD org_credentials holds a stale session Duo, and
    writing its keys would cut the POD off the persistent org (duo_scc.py).
    """
    if _org_mode(pod_id):
        return ""
    try:
        import duo_scc as _dscc
    except ImportError:
        return ""
    return _dscc.owns_pod(pod_id, db_path)


DUO_SESSION_SCOPED_COLUMNS = (
    "duo_ikey", "duo_skey", "duo_host",
    "duo_admin_email", "duo_admin_password", "duo_admin_host",
    "duo_passkey_cred", "duo_passkey_hwm", "duo_admin_totp_secret",
    "duo_saml_app_ikey",
    "authproxy_ikey", "authproxy_skey", "authproxy_cfg",
    "authproxy_enroll_blob", "authproxy_blob_saved_at", "authproxy_sso_cfg",
)

# Waits (seconds) between extra attempts to read the jump host's session log in
# duo_refresh_session_scope. Tests set this to (0, 0).
_SESSION_READ_RETRY_WAITS = (10, 20)

_SESSION_UNREADABLE_MSG = (
    "stopped before any step: could not tie the stored Duo credentials to this "
    "session — either this session's iDAC URL could not be read from the jump "
    "host (C:\\dcloud\\session_automation.log), or the iDAC card would not load "
    "to show which Duo admin this session has. They may be a previous session's "
    "Duo org. If the log above says 'session log unreadable', check WinRM on the "
    "jump host (scripts/enable-winrm-jumphost.ps1); if it says 'could not read "
    "the Duo admin from the iDAC card', the iDAC page was slow. Then re-run the "
    "card from step 0.")

# What activation + passkey enrolment just produced for the NEW admin. Kept when
# an old org's Admin API app is discarded (bootstrap), because activation is
# one-shot and these are the only way back in.
_ADMIN_LOGIN_COLUMNS = frozenset({
    "duo_admin_email", "duo_admin_password", "duo_admin_host",
    "duo_passkey_cred", "duo_passkey_hwm",
})


def _admin_in_api_org(admins: list, email: str) -> bool:
    """Does this Admin API org list *email* among its admins (case-insensitive)?

    The test for "these API credentials belong to the org whose admin we just
    activated". An empty list is "no" — an old org's API app answered POD-27's
    admin listing with 0 admins.
    """
    want = (email or "").strip().lower()
    return bool(want) and any((a.get("email") or "").strip().lower() == want
                              for a in admins or [])


def _idac_duo_email_from_blocks(blocks: list) -> str:
    """The Duo admin email from the iDAC page's leaf text blocks, or ''.

    Same anchoring as _pw_activate_duo_admin: the page lists several accounts
    and "Email" appears under each (ThousandEyes first), so read only between
    the "Cisco Duo" heading and the per-user emails that follow it.
    """
    blocks = [str(b).strip() for b in blocks or [] if str(b).strip()]
    try:
        start = next(i for i, t in enumerate(blocks) if re.fullmatch(r"(?i)cisco duo", t))
    except StopIteration:
        return ""
    end = next((i for i in range(start + 1, len(blocks))
                if re.fullmatch(r"(?i)(iot|prod|main)\s+user\s+email", blocks[i])),
               len(blocks))
    for i in range(start, end - 1):
        if re.fullmatch(r"(?i)email", blocks[i]) and "@" in blocks[i + 1]:
            return blocks[i + 1]
    return ""


def idac_duo_admin_email(idac_url: str, log=None) -> str:
    """Read (never activate) the Duo admin email the iDAC card lists; '' if unknown.

    Only loads the page. Activation is one-shot, so nothing here clicks.
    """
    _log = log or (lambda m: print(f"  [duo-session] {m}"))
    from playwright.sync_api import sync_playwright, Error as _PwError
    try:
        with sync_playwright() as p:
            br = p.chromium.launch(headless=True)
            try:
                page = br.new_page()
                # "domcontentloaded", not "load": on 2026-12-07 one slow page
                # resource held "load" past 30s (POD-22, POD-23) though the HTML
                # answered in 0.2s. The poll below waits for the card itself.
                page.goto(idac_url, wait_until="domcontentloaded", timeout=45_000)
                email = ""
                for _ in range(10):         # adaptive cards render after load
                    page.wait_for_timeout(3_000)
                    email = _idac_duo_email_from_blocks(page.evaluate(
                        """() => Array.from(document.querySelectorAll('.ac-textBlock, p, div'))
                               .filter(e => e.children.length === 0)
                               .map(e => e.textContent.trim())"""))
                    if email:
                        break
            finally:
                br.close()
    except _PwError as e:
        _log(f"could not read the Duo admin from the iDAC card: {e}")
        return ""
    if not email:
        _log("no Duo admin email found on the iDAC card")
    return email


def duo_refresh_session_scope(pod_id: str, db_path: str, org_num: str,
                              log=None) -> str:
    """Detect a new dCloud session and drop the Duo credentials it invalidated.

    THE PROBLEM
        A new lab session maps fresh PODs onto the SAME SCC orgs but gives each
        pod a BRAND NEW Duo org. org_credentials is keyed by the SCC org number,
        so every Duo column still holds the previous session's values under a key
        that is still correct — nothing about the key reveals the staleness.

        Presence checks then read as "already configured". duo_passkey_login
        returned "already has Admin API credentials — nothing to do" and the card
        went green having configured nothing. Worse, when the previous session's
        Duo org still answers, the whole card succeeds against the WRONG tenant —
        the same failure shape as the stale iDAC URL that resolved org 533 to
        org 506.

    THE SIGNAL
        The iDAC URL is scoped to the SESSION, so it changes exactly when the Duo
        org does. session_id cannot be used instead: POD-5 carries the same
        session_id POD-18 had before it was deleted. Reading the URL from the
        jump host's session log is read-only and never mints — see
        read_idac_url_from_session and the warning on fetch_idac_url_from_dcloud.

    Returns "unchanged" | "rotated" | "stored" | "unavailable" | "unreadable".
    "unreadable" = the session log could not be read (after retries) while the
    org holds stored Duo state; callers must stop, see _SESSION_UNREADABLE_MSG.
    """
    import sqlite3 as _sq_rs
    _log = log or (lambda m: print(f"  [duo-session] {m}"))

    try:
        with contextlib.closing(_sq_rs.connect(db_path)) as conn, conn:
            conn.row_factory = _sq_rs.Row
            row = conn.execute(
                "SELECT idac_url, duo_admin_email FROM org_credentials "
                "WHERE org_number=?", (org_num,)).fetchone()
        stored = ((row["idac_url"] if row else "") or "").strip()
        stored_admin = ((row["duo_admin_email"] if row else "") or "").strip()
    except _sq_rs.Error as e:
        _log(f"could not read the stored iDAC URL: {e}")
        return "unavailable"

    live = read_idac_url_from_session(pod_id, log=_log)
    # A single failed read is usually a blip: on POD-3 (2026-11-30) the read
    # timed out and the jump host answered one second later. Retry before
    # giving up, because giving up is costly (see below).
    for _wait in _SESSION_READ_RETRY_WAITS:
        if live:
            break
        _log(f"session log unreadable — retrying in {_wait}s")
        time.sleep(_wait)
        live = read_idac_url_from_session(pod_id, log=_log)

    # No live URL means we lost the jump host, NOT that the session rotated.
    # Wiping good credentials on a WinRM blip would turn a transient outage into
    # a full rebuild against an org that never changed, so never CLEAR here.
    #
    # But carrying on is not safe either. Stored Duo state that cannot be tied
    # to this session may belong to a previous session's Duo org, and the card
    # then configures that org from start to finish: POD-3, 2026-11-30, ran its
    # whole card against org 5001's old Duo admin after one timed-out read.
    # So report "unreadable" when there is stored state to misuse, and the
    # callers stop. With nothing stored there is nothing to misuse.
    if not live:
        try:
            with contextlib.closing(_sq_rs.connect(db_path)) as conn, conn:
                conn.row_factory = _sq_rs.Row
                cols = {r[1] for r in conn.execute(
                    "PRAGMA table_info(org_credentials)")}
                check = [c for c in DUO_SESSION_SCOPED_COLUMNS
                         if c in cols and c != "duo_passkey_hwm"]
                prev = conn.execute(
                    f"SELECT {', '.join(check)} FROM org_credentials "
                    f"WHERE org_number=?", (org_num,)).fetchone()
            has_state = bool(prev) and any(str(prev[c] or "").strip() for c in check)
        except _sq_rs.Error as e:
            _log(f"could not read stored Duo state: {e}")
            has_state = True   # unknown: assume the risky case
        if has_state:
            _log("could not read the session's iDAC URL after "
                 f"{1 + len(_SESSION_READ_RETRY_WAITS)} attempts, and org "
                 f"{org_num} holds stored Duo credentials that cannot be tied "
                 "to this session — stopping rather than configuring what may "
                 "be a previous session's Duo org")
            return "unreadable"
        _log("could not read the session's iDAC URL — no stored Duo "
             "credentials for this org, so nothing stale can be used")
        return "unavailable"

    why = ""
    if live == stored:
        # A matching URL is NOT proof the Duo org is unchanged. POD-2 and
        # POD-6 (2026-09-28) kept their iDAC URL across a dCloud reset while
        # the card listed a NEW, never-activated Duo admin — so this returned
        # "unchanged", the card drove the previous org, and on POD-2 walked
        # straight into that org's locked admin. The admin on the card is the
        # direct signal. Compare only when both are known: a card that cannot
        # be read is "unknown", and clearing on it is how admins get locked
        # out (same-session clear, 2026-08-31 — see below).
        if not stored_admin:
            return "unchanged"
        live_admin = idac_duo_admin_email(live, log=_log)
        for _wait in _SESSION_READ_RETRY_WAITS:
            if live_admin:
                break
            _log(f"iDAC card unreadable — retrying in {_wait}s")
            time.sleep(_wait)
            live_admin = idac_duo_admin_email(live, log=_log)
        if not live_admin:
            # Unknown is neither "same" nor "different". Clearing on it can
            # lock out an activated admin (2026-08-31), but carrying on is
            # what POD-23 did on 2026-12-07: one slow iDAC load returned '',
            # this returned "unchanged", and the whole card ran against an old
            # RTP session's Duo org (stored admin rtpde6099, card sjcc9c3b9)
            # while reporting 11/12 green. So stop, keep everything.
            _log(f"could not read the Duo admin from the iDAC card after "
                 f"{1 + len(_SESSION_READ_RETRY_WAITS)} attempts, and the "
                 f"matching iDAC URL alone does not prove org {org_num}'s stored "
                 f"Duo admin {stored_admin} belongs to this session — stopping "
                 f"rather than configuring what may be a previous session's "
                 f"Duo org")
            return "unreadable"
        if live_admin.lower() == stored_admin.lower():
            return "unchanged"
        why = (f"the iDAC card now lists Duo admin {live_admin}, not the stored "
               f"{stored_admin}")

    # Anything other than an exact match means these Duo values cannot be shown
    # to belong to THIS session — and dCloud builds a new Duo org every session,
    # so they describe an org that no longer has anything to do with this pod.
    #
    # An empty stored URL is NOT the safe case it looks like. A new session
    # remaps pods onto different SCC orgs from the pool, so a pod can land on an
    # org carrying duo_ikey/skey/host from some older run with no iDAC URL beside
    # them — org 507 was in exactly that state on 2026-09-01. Treating that as
    # "rotation unproven" left the stale credentials in place, and if the old Duo
    # org still answers, the card configures the WRONG tenant.
    #
    # Clearing is safe precisely BECAUSE the URL does not match: a different
    # session means a new, never-activated admin, so bootstrap re-reads
    # everything from the iDAC card. (Clearing while the URL DOES match is what
    # locked two admins out on 2026-08-31 — same session, already-activated
    # admin, one-shot activation link. Hence the exact-match check above.)
    try:
        with contextlib.closing(_sq_rs.connect(db_path)) as conn, conn:
            conn.row_factory = _sq_rs.Row
            cols = {r[1] for r in conn.execute(
                "PRAGMA table_info(org_credentials)")}
            clear = [c for c in DUO_SESSION_SCOPED_COLUMNS if c in cols]
            # The row may not exist at all: a new session can map a pod onto an
            # org this DB has never seen.
            conn.execute("INSERT OR IGNORE INTO org_credentials (org_number) "
                         "VALUES (?)", (org_num,))
            prev = conn.execute(
                f"SELECT {', '.join(clear)} FROM org_credentials WHERE org_number=?",
                (org_num,)).fetchone()
            # duo_passkey_hwm is INTEGER (the others are TEXT), so
            # (prev[c] or "").strip() raised "'int' object has no attribute
            # 'strip'" on every call that reached this line — silently
            # aborting the whole rotation-clear before it ever ran. Every pod
            # hit it on every run (see pipeline_logs: "session-scope check
            # did not complete"), so stale cross-session admin/passkey/TOTP
            # state was never actually cleared here — individual steps' own
            # validity probes were the only thing ever catching it, one
            # column at a time, well after the fact (POD-1's stale TOTP
            # secret, POD-8's stale duo_admin_email, 2026-09-27/28).
            had = [c for c in clear if prev and str(prev[c] or "").strip()]
            conn.execute(
                f"UPDATE org_credentials SET idac_url=?, updated_at=datetime('now'), "
                f"{', '.join(c + '=?' for c in clear)} WHERE org_number=?",
                [live] + [(0 if c == "duo_passkey_hwm" else "") for c in clear]
                + [org_num])
    except _sq_rs.Error as e:
        _log(f"could not clear stale Duo credentials: {e}")
        return "unavailable"
    _PASSKEY_LOGIN_DEAD.pop(org_num, None)

    why = why or ("the iDAC URL changed" if stored
                  else "no iDAC URL had been recorded for this org")
    if had:
        _log(f"NEW SESSION for org {org_num} — {why}, so dCloud has built a new "
             f"Duo org. Cleared {len(had)} stale Duo credential(s) "
             f"({', '.join(had)}); the card will rebuild them rather than "
             f"configure a previous session's tenant.")
        return "rotated"
    _log(f"stored this session's iDAC URL for org {org_num} "
         f"(no stale Duo state to clear)")
    return "stored"


def fetch_idac_url_from_dcloud(log=None, pod_id: str = "",
                               allow_rotation: bool = False) -> str:
    """
    Connect to jump host via WinRM, run idac_sdk on it to generate a fresh
    iDAC auto-login URL.

    *** DESTRUCTIVE — REPROVISIONS THE ENTIRE POD IDENTITY ***

    Every idac_sdk run mints a brand new Duo org AND a new SCC org AND a new
    Meraki org, orphaning whatever was configured against the old ones. It is
    not a read operation and it is not idempotent. Calling it repeatedly walked
    one pod from SCC org 517 to 502 and abandoned six Duo orgs.

    Because of that it is guarded: callers must pass allow_rotation=True and
    mean it. To READ the pod's existing accounts, load the stored
    org_credentials.idac_url instead — that is read-only and does not rotate.

    The jump host is only reachable inside a POD's VPN namespace. Pass *pod_id*
    when calling from the Mac (the dashboard runs duo_run_card in a thread
    there) so the session is proxied through vpn-{pod_id}; omit it when already
    running inside the pipeline container.

    Returns the iDAC URL string, or raises RuntimeError on failure.
    """
    import base64

    if not allow_rotation:
        raise RuntimeError(
            "fetch_idac_url_from_dcloud() would reprovision this pod's Duo, SCC "
            "and Meraki orgs. Use the stored org_credentials.idac_url to read "
            "existing accounts, or pass allow_rotation=True if you really do "
            "want brand new orgs."
        )

    _log = log or (lambda s: print(f"     [fetch-idac] {s}"))
    _log(f"WinRM → {JUMP_HOST_IP}: generating fresh iDAC URL via idac_sdk")

    if pod_id:
        sess = _winrm_connect_jump(pod_id, log=log)
    else:
        import winrm
        sess = winrm.Session(
            JUMP_HOST_IP,
            auth=JUMP_HOST_WINRM_CREDS,
            transport="ntlm",
            # Proven working values: 30/20. read_timeout_sec is also used as the
            # HTTP connect timeout by pywinrm/requests, so large values cause
            # ConnectTimeout failures. winrm polls repeatedly, so long-running
            # commands (idac_sdk ~4min) complete across multiple 20-second poll windows.
            read_timeout_sec=30,
            operation_timeout_sec=20,
        )

    # Write the Python script to a temp file via PowerShell (base64 avoids
    # all quoting / line-ending issues when embedding multiline strings).
    b64 = base64.b64encode(_IDAC_SDK_SCRIPT.encode("utf-8")).decode()
    ps_write = (
        f"$bytes = [System.Convert]::FromBase64String('{b64}');"
        r"$txt = [System.Text.Encoding]::UTF8.GetString($bytes);"
        r"Set-Content -Path 'C:\Windows\Temp\get_idac.py' -Value $txt -Encoding UTF8"
    )
    r = sess.run_ps(ps_write)
    if r.status_code != 0:
        raise RuntimeError(
            f"Failed to write temp script on jump host: {r.std_err.decode()[:300]}"
        )

    # Find an interpreter that actually has idac_sdk, rather than assuming a
    # version-specific path. C:\Python311\python.exe was hardcoded, and a newer
    # jump host image ships Python 3.12 at C:\Python312 instead — with idac_sdk
    # 0.7.4 already installed. The bootstrap failed with "The term
    # 'C:\Python311\python.exe' is not recognized", which reads like a missing
    # Python when nothing was missing at all.
    _log("locating a Python with idac_sdk on the jump host...")
    _find = sess.run_ps(
        r"""
        $cands = @()
        $cands += (Get-ChildItem 'C:\' -Filter 'Python*' -Directory -EA SilentlyContinue |
                   ForEach-Object { Join-Path $_.FullName 'python.exe' })
        $cmd = (Get-Command python -EA SilentlyContinue).Source
        if ($cmd) { $cands += $cmd }
        foreach ($c in ($cands | Select-Object -Unique)) {
            if (Test-Path $c) {
                $has = & $c -c "import idac_sdk; print('yes')" 2>$null
                if ($has -eq 'yes') { Write-Output $c; break }
            }
        }
        """)
    _py = _find.std_out.decode("utf-8", errors="replace").strip().split("\n")[0].strip()
    if not _py:
        raise RuntimeError(
            "no Python with idac_sdk found on the jump host — checked every "
            "C:\\Python* install and the one on PATH")
    _log(f"using interpreter: {_py}")

    # idac_sdk provisions Duo/SCC/Meraki orgs and takes ~30s to ~4min. The
    # default run_cmd timeouts give a 40-second subprocess kill — POD-18 died at
    # exactly 40s with a docker-exec CalledProcessError that read like a broken
    # proxy container. winrm polls in op_timeout-sized windows, so a long
    # read_timeout is what lets the call span them.
    _log("running idac_sdk on jump host (may take up to ~5 min)...")
    r2 = sess.run_cmd(_py, [r"C:\Windows\Temp\get_idac.py"],
                      op_timeout=60, read_timeout=330)
    url = r2.std_out.decode("utf-8", errors="replace").strip()
    err = r2.std_err.decode("utf-8", errors="replace").strip()

    if not url or "idac.cat-dcloud.com" not in url:
        raise RuntimeError(
            f"idac_sdk returned no valid URL — stderr: {err[:300]} | stdout: {url[:100]}"
        )

    _log(f"fresh iDAC URL: {url[:80]}...")
    return url


# ──────────────────────────────────────────────────────────────────────────────
# Duo Admin Account Activation + TOTP Enrollment (per-session, no phone needed)
# ──────────────────────────────────────────────────────────────────────────────

def _totp_generate(secret: str) -> str:
    """Generate current 6-digit TOTP code (RFC 6238) from base32 or hex secret."""
    import hmac as _h, hashlib as _hs, struct as _st, time as _tm, base64 as _b64
    s = secret.strip().replace(" ", "")
    # Try base32 first, fall back to hex
    try:
        # Pad to multiple of 8 for base32
        pad = (8 - len(s) % 8) % 8
        key = _b64.b32decode(s.upper() + "=" * pad)
    except Exception:
        try:
            key = bytes.fromhex(s)
        except Exception:
            key = s.encode()
    counter = int(_tm.time()) // 30
    msg = _st.pack(">Q", counter)
    h = _h.new(key, msg, _hs.sha1).digest()
    offset = h[-1] & 0xF
    code = _st.unpack(">I", h[offset:offset + 4])[0]
    return f"{(code & 0x7FFFFFFF) % 1_000_000:06d}"


def _duo_enroll_totp_device(activation_code: str, api_host: str, log=None) -> str:
    """
    Register a virtual Duo Mobile device via the activation API.

    Tries progressively newer app_version strings until one is accepted.
    Raises RuntimeError only when no version works or a non-version error occurs.
    """
    _log = log or (lambda s: print(f"     [enroll] {s}"))

    # Ordered from newest to oldest — Duo drops support for old versions rolling
    VERSIONS = [
        ("5.5.0",  "550000001", "18.0"),
        ("5.0.0",  "500000001", "17.7"),
        ("4.95.0", "495000001", "17.6"),
        ("4.90.0", "490000001", "17.6"),
        ("4.85.0", "485000001", "17.6"),
        ("4.80.0", "480000001", "17.6"),
        ("4.75.0", "475000001", "17.6"),
    ]

    url = f"https://{api_host}/push/v2/activation/{activation_code}"
    last_err = "no versions tried"

    for app_version, build_number, ios_version in VERSIONS:
        payload = {
            "jailbroken":            "false",
            "architecture":          "arm64",
            "region":                "US",
            "app_id":                "com.duosecurity.duomobile",
            "full_disk_encryption":  "true",
            "passcode_status":       "true",
            "platform":              "Apple iOS",
            "app_version":           app_version,
            "app_build_number":      build_number,
            "version":               ios_version,
            "manufacturer":          "Apple",
            "language":              "en",
            "model":                 "iPhone 15 Pro",
            "customer_protocol":     "1",
        }
        _log(f"enrolling via {url} (app_version={app_version}) ...")
        r = requests.post(url, data=payload, timeout=20)
        try:
            d = r.json()
        except Exception:
            raise RuntimeError(f"enrollment API non-JSON: HTTP {r.status_code} {r.text[:200]}")

        msg = d.get("message", "")
        if d.get("stat") == "OK":
            resp = d.get("response", {})
            _log(f"enrollment response keys: {list(resp.keys())}")
            secret = (
                resp.get("totp_secret")
                or resp.get("hotp_secret")
                or (resp.get("limited_credential") or {}).get("key")
                or resp.get("akey")
            )
            if not secret:
                raise RuntimeError(f"no TOTP secret in enrollment response: {resp}")
            _log(f"TOTP device enrolled with app_version={app_version} (secret_len={len(secret)})")
            return secret

        if "deprecated" in msg.lower() or "no longer supported" in msg.lower():
            _log(f"  app_version={app_version} deprecated — trying next ...")
            last_err = msg
            continue

        # Any other error — log full response and stop
        _log(f"  app_version={app_version} non-deprecated error: HTTP {r.status_code} body={d}")
        raise RuntimeError(f"enrollment API failed: {msg}")

    raise RuntimeError(f"enrollment failed — all versions deprecated. Last error: {last_err}")


def _pw_activate_duo_admin(idac_url: str, log=None):
    """
    Playwright: activate the Duo admin account from iDAC adaptive-card page.

    Steps:
      1. Navigate to iDAC page, extract email + suggested password from Duo section
      2. Click 'Activate Account' button — opens new tab
      3. Complete password setup ('Get started' → fill password → Continue)
      4. Skip any 2FA enrollment prompts — password is saved server-side at this point
      5. Close browser

    Returns (email, password).
    2FA enrollment is intentionally skipped — bypass codes will be used for login.
    Raises RuntimeError on failure.
    """
    _log = log or (lambda s: print(f"     [pw-activate] {s}"))
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled"],
        )
        ctx = browser.new_context(
            ignore_https_errors=True,
            user_agent=(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            viewport={"width": 1400, "height": 900},
        )
        page = ctx.new_page()

        _log(f"navigating to iDAC: {idac_url[:80]}")
        # "domcontentloaded" + wait for the Duo section, not "load": one slow
        # page resource held "load" past 30s on POD-22 (2026-12-07) and failed
        # bootstrap hard. Everything here is before the one-shot Activate click.
        page.goto(idac_url, wait_until="domcontentloaded", timeout=45_000)
        for _ in range(15):          # adaptive cards render after the HTML
            page.wait_for_timeout(2000)
            if page.evaluate("""() => Array.from(document.querySelectorAll('.ac-textBlock, p, div'))
                    .some(e => e.children.length === 0 &&
                               /^Cisco Duo$/i.test((e.textContent || '').trim()))"""):
                break
        page.wait_for_timeout(2000)  # let the rest of the Duo block fill in

        # ── Extract email + suggested password from Duo section ───────────────
        # The iDAC page renders Adaptive Cards as <div class="ac-textBlock">,
        # not <p> — an earlier <p>-based lookup matched nothing and always
        # raised "Could not extract Duo admin credentials".
        #
        # It must also be anchored on the "Cisco Duo" heading. The card lists
        # several accounts and the label "Email" appears under each one
        # (ThousandEyes first, then Cisco Duo, then IOT/PROD users), so taking
        # the first match returns the ThousandEyes address. Scan only the
        # window between "Cisco Duo" and the next account's heading.
        creds = page.evaluate("""() => {
            const blocks = Array.from(
                document.querySelectorAll('.ac-textBlock, p, div')
            ).filter(e => e.children.length === 0)          // leaf nodes only
             .map(e => e.textContent.trim())
             .filter(t => t.length > 0);

            const start = blocks.findIndex(t => /^Cisco Duo$/i.test(t));
            if (start === -1) return {email: '', password: '', anchor: false};

            // Stop before the per-user emails that follow the admin block.
            let end = blocks.length;
            for (let i = start + 1; i < blocks.length; i++) {
                if (/^(IOT|PROD|MAIN)\\s+User\\s+Email$/i.test(blocks[i])) { end = i; break; }
            }

            let email = '', password = '';
            for (let i = start; i < end - 1; i++) {
                if (!email && /^Email$/i.test(blocks[i]) && blocks[i+1].includes('@')) {
                    email = blocks[i+1];
                }
                if (!password && /^Suggested\\s+Password$/i.test(blocks[i])) {
                    password = blocks[i+1];
                }
            }
            return {email, password, anchor: true};
        }""")
        if not creds.get("anchor"):
            _log("WARN: no 'Cisco Duo' section found on iDAC page")
        email    = creds.get("email", "")
        password = creds.get("password", "")
        if not email or not password:
            raise RuntimeError(
                f"Could not extract Duo admin credentials from iDAC page "
                f"(email={email!r}, password_found={bool(password)})"
            )
        _log(f"iDAC: email={email}")

        # ── Click 'Activate Account' — opens new tab ──────────────────────────
        with ctx.expect_page() as new_page_info:
            btns = page.locator("button").all()
            clicked = False
            for btn in btns:
                try:
                    if "Activate Account" in btn.inner_text():
                        btn.click()
                        clicked = True
                        break
                except Exception:
                    pass
            if not clicked:
                raise RuntimeError("'Activate Account' button not found on iDAC page")

        activation_page = new_page_info.value
        activation_page.wait_for_load_state("load", timeout=15_000)
        _log(f"activation page: {activation_page.url[:80]}")

        # ── Step 1: Get started ───────────────────────────────────────────────
        try:
            activation_page.get_by_role("button", name="Get started").click(timeout=8_000)
            activation_page.wait_for_timeout(1000)
        except Exception:
            pass

        # ── Step 2: Set password ──────────────────────────────────────────────
        try:
            activation_page.get_by_role("textbox", name="Create password").fill(
                password, timeout=8_000
            )
            activation_page.get_by_role("textbox", name="Confirm password").fill(
                password, timeout=5_000
            )
            activation_page.get_by_role("button", name="Continue").click(timeout=5_000)
            activation_page.wait_for_timeout(1500)
            _log("password set — server has saved it")
        except Exception as e:
            _log(f"WARN: password step: {e}")

        # ── Step 3: Skip all 2FA enrollment prompts ───────────────────────────
        # Password is already saved at this point. We don't need to enroll any
        # device — bypass codes will be used for subsequent logins.
        for skip_text in ["Skip for now", "I'll set this up later",
                          "Skip", "Do it later", "Next", "Continue"]:
            try:
                activation_page.get_by_text(skip_text, exact=False).click(timeout=2_500)
                activation_page.wait_for_timeout(800)
                _log(f"clicked '{skip_text}' on 2FA enrollment page")
            except Exception:
                pass

        _log(f"activation done (final url={activation_page.url[:80]})")
        browser.close()
        return email, password


# ──────────────────────────────────────────────────────────────────────────────
# Passkey bootstrap — log into a fresh Duo org with no phone and no pre-existing
# Admin API credentials.
#
# Duo's admin activation offers two second factors: Passkey and Duo Mobile.
# Duo Mobile is a dead end for automation — /push/v2/activation/<code> now
# rejects unsigned enrollment ("Signature type is not supported", code 40112),
# so _duo_enroll_totp_device() cannot register a virtual device any more.
#
# Passkey is WebAuthn, and Chrome DevTools Protocol exposes a virtual
# authenticator. We enroll one, export the credential, and replay it on every
# later login. That closes the bootstrap loop: activate -> passkey -> log in ->
# create an Admin API app -> harvest ikey/skey/host.
# ──────────────────────────────────────────────────────────────────────────────

_VIRTUAL_AUTH_OPTS = {
    "protocol": "ctap2",
    "ctap2Version": "ctap2_1",
    "transport": "internal",
    "hasResidentKey": True,
    "hasUserVerification": True,
    "isUserVerified": True,            # simulate a successful biometric gesture
    "automaticPresenceSimulation": True,
    "backupEligibility": True,
    "backupState": True,
}


def _pw_add_virtual_authenticator(ctx, page):
    """Attach a CDP virtual authenticator. Returns (cdp_session, authenticator_id)."""
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable", {"enableUI": False})
    auth_id = cdp.send(
        "WebAuthn.addVirtualAuthenticator", {"options": _VIRTUAL_AUTH_OPTS}
    )["authenticatorId"]
    return cdp, auth_id


def _pw_load_passkey(ctx, page, credentials: list, hwm: int = 0):
    """Attach a virtual authenticator preloaded with a previously exported passkey.

    WebAuthn clone detection: the relying party stores the highest signCount it
    has seen and rejects any assertion that is not strictly greater. Restoring
    the enrollment-time counter therefore succeeds exactly once and every later
    login fails with "Passkey authentication failed". Always restore above the
    stored high-water mark, and persist the new mark after each login.
    """
    cdp, auth_id = _pw_add_virtual_authenticator(ctx, page)
    base = int(hwm or 0) + 50
    for c in credentials:
        cdp.send("WebAuthn.addCredential", {
            "authenticatorId": auth_id,
            "credential": {
                "credentialId":         c["credentialId"],
                "isResidentCredential": c.get("isResidentCredential", False),
                "rpId":                 c.get("rpId"),
                "privateKey":           c["privateKey"],
                "userHandle":           c.get("userHandle") or "",
                "signCount":            base,
            },
        })
    return cdp, auth_id, base


def _pw_read_signcount(cdp, auth_id: int, fallback: int = 0) -> int:
    """Current signCount high-water mark for the virtual authenticator."""
    try:
        creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth_id})
        return max([c.get("signCount", 0) for c in creds.get("credentials", [])]
                   or [fallback])
    except Exception:
        return fallback


def _pw_duo_admin_login_passkey(page, admin_host: str, email: str, password: str,
                                log=None) -> bool:
    """Drive the two-step Duo admin login. Assumes a passkey authenticator is attached.

    Returns True when we land inside the admin panel.
    """
    _log = log or (lambda s: print(f"     [duo-login] {s}"))
    page.goto(f"https://{admin_host}", wait_until="load", timeout=45_000)
    page.wait_for_timeout(3_000)

    page.fill('input[type="email"]', email)
    page.get_by_role("button", name="Continue").click()
    page.wait_for_timeout(4_000)

    page.fill('input[type="password"]', password)
    # "Log in as someone else" also contains "Log in" — a substring match hits it
    # and resets the flow back to the email step, looping forever. Match exactly.
    page.get_by_role("button", name="Log in", exact=True).click()
    page.wait_for_timeout(9_000)

    # Once the admin has more than one second factor (e.g. after
    # duo_provision_admin_totp adds a hardware token) Duo inserts a
    # "Select login option" page instead of going straight to the only method.
    if "/login" in page.url:
        body = page.evaluate("() => document.body.innerText")
        if "Select login option" in body or "Confirm your identity" in body:
            _log("method chooser shown — selecting Passkey")
            page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('button,a'))
                    .find(x => /^passkey$/i.test((x.innerText || '').trim()));
                if (b) b.click();
            }""")
            page.wait_for_timeout(9_000)

    if "/login" in page.url:
        body = page.evaluate("() => document.body.innerText.slice(0, 400)")
        _log(f"login failed: {body.strip()[:300]!r}")
        return False
    _log(f"logged in -> {page.url[:70]}")
    return True


def _pw_capture_copy_buttons(page) -> list:
    """Click every 'Copy' button and return the values they wrote.

    Duo renders Admin API credentials behind clipboard buttons rather than as
    text — the secret key never appears in innerText or an input value. Hook
    both the async clipboard API and execCommand('copy') to capture them.
    """
    page.evaluate("""() => {
        if (window.__copyHooked) return;
        window.__copyHooked = true;
        window.__copied = [];
        if (navigator.clipboard) {
            const orig = navigator.clipboard.writeText;
            navigator.clipboard.writeText = function (t) {
                window.__copied.push(t);
                return orig ? orig.call(navigator.clipboard, t) : Promise.resolve();
            };
        }
        const ec = document.execCommand.bind(document);
        document.execCommand = function (c, ...rest) {
            if (String(c).toLowerCase() === 'copy') {
                const sel = window.getSelection && window.getSelection().toString();
                if (sel) window.__copied.push(sel);
                const ae = document.activeElement;
                if (ae && ae.value) window.__copied.push(ae.value);
            }
            return ec(c, ...rest);
        };
    }""")
    idxs = page.evaluate("""() => Array.from(document.querySelectorAll('button'))
        .map((b, i) => ({i, t: (b.innerText || '').trim()}))
        .filter(x => /^copy$/i.test(x.t)).map(x => x.i)""")
    for i in idxs:
        page.evaluate(f"() => document.querySelectorAll('button')[{i}].click()")
        page.wait_for_timeout(900)
    return page.evaluate("() => window.__copied || []")


def _pw_create_admin_api_app(page, admin_host: str, log=None) -> dict:
    """Create the Admin API application and return {ikey, skey, host}.

    A new Admin API app has no permissions until they are granted and saved —
    without that every call returns 403.
    """
    _log = log or (lambda s: print(f"     [admin-api] {s}"))

    page.goto(f"https://{admin_host}/applications/protect/types",
              wait_until="load", timeout=40_000)
    page.wait_for_timeout(6_000)

    # input[type=search] is the GLOBAL site search. The list filter is the text
    # input placeholdered "Search applications" — filling the wrong one leaves
    # the list unfiltered and the first Add button creates a random application.
    try:
        page.locator('input[placeholder*="Search applications"]').first.fill("Admin API")
        page.wait_for_timeout(4_000)
    except Exception as e:
        _log(f"could not filter list: {type(e).__name__}")

    # Match the heading exactly — "Cisco ISE Admin API" is a decoy entry.
    res = page.evaluate("""() => {
        const hs = Array.from(document.querySelectorAll('h3'))
            .filter(h => (h.textContent || '').trim().toLowerCase() === 'admin api');
        if (!hs.length) return {ok: false, reason: 'no exact "Admin API" heading'};
        let n = hs[0];
        for (let i = 0; i < 6 && n; i++) {
            n = n.parentElement;
            if (!n) break;
            const btn = Array.from(n.querySelectorAll('button,a'))
                .find(x => /^add$/i.test((x.innerText || '').trim()));
            if (btn) { btn.click(); return {ok: true}; }
        }
        return {ok: false, reason: 'no Add control near heading'};
    }""")
    if not res.get("ok"):
        raise RuntimeError(f"could not add Admin API application: {res.get('reason')}")
    page.wait_for_timeout(9_000)
    _log(f"application created: {page.url[-24:]}")

    granted = page.evaluate("""() => {
        const on = [];
        document.querySelectorAll('input[type=checkbox]').forEach(cb => {
            const lab = (cb.closest('label')?.innerText ||
                document.querySelector(`label[for="${cb.id}"]`)?.innerText ||
                cb.name || '').trim();
            if (/grant/i.test(lab) || /grant/i.test(cb.name || '')) {
                if (!cb.checked) cb.click();
                on.push((lab.split('\\n')[0] || cb.name).slice(0, 40));
            }
        });
        const save = Array.from(document.querySelectorAll('button,input[type=submit]'))
            .find(b => /^save/i.test((b.innerText || b.value || '').trim()));
        if (save) save.click();
        return on;
    }""")
    _log(f"granted {len(granted)} permissions: {', '.join(granted[:4])}...")
    page.wait_for_timeout(8_000)

    vals = _pw_capture_copy_buttons(page)
    ikey = next((v for v in vals if v.startswith("DI") and len(v) == 20), "")
    host = next((v for v in vals if "duosecurity.com" in v), "")
    skey = next((v for v in vals if len(v) >= 32 and v not in (ikey, host)), "")
    if not (ikey and skey and host):
        raise RuntimeError(
            f"could not harvest Admin API credentials "
            f"(ikey={bool(ikey)}, skey_len={len(skey)}, host={bool(host)})"
        )
    _log(f"harvested ikey={_mask_key(ikey)} skey({len(skey)}) host={host}")
    return {"ikey": ikey, "skey": skey, "host": host}


def duo_passkey_bootstrap(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Bring a fresh Duo org from nothing to usable Admin API credentials.

    iDAC -> activate admin -> enrol virtual passkey -> log in -> create Admin API
    app -> harvest ikey/skey/host. Everything is persisted to org_credentials so
    later runs reuse the passkey instead of re-activating.

    Requires WinRM to the jump host (idac_sdk mints the iDAC URL there).
    """
    import json as _json
    import re as _re
    import sqlite3 as _sq

    from playwright.sync_api import sync_playwright

    _log = log or (lambda s: print(f"  [duo-bootstrap] {s}"))
    duo_ensure_table(db_path)

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        org_num = m.group(1)
        row = conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                           (org_num,)).fetchone()
        oc = dict(row) if row else {}

    # Presence is not validity. A new dCloud session gives the pod a NEW Duo org
    # while this row — keyed by the stable SCC org number — still holds the old
    # org's ikey/skey/host, so returning on presence alone reported success
    # having done nothing, against the previous session's tenant.
    # duo_refresh_session_scope() normally clears these before we get here; this
    # probe covers the case where the session log could not be read, and matches
    # what the bootstrap step already does further down.
    # Admin API creds and admin-login/passkey creds are TWO separate things
    # this function can produce, and presence of one says nothing about the
    # other. POD-3, 2026-09-21: org 5001 had valid duo_ikey/skey/host (reused
    # from an earlier run on this org) but empty duo_admin_email/_host and no
    # passkey — the caller's own needs_bootstrap only checks the API triple,
    # so it skipped straight past activation, and every later browser-driven
    # step then failed on "duo_admin_host missing" / "no stored passkey".
    _has_admin_creds = bool(oc.get("duo_admin_email") and oc.get("duo_admin_host")
                            and oc.get("duo_passkey_cred"))
    _reuse_api_creds = False
    if oc.get("duo_ikey") and oc.get("duo_skey") and oc.get("duo_host"):
        try:
            _duo_request(oc["duo_ikey"], oc["duo_skey"], oc["duo_host"],
                         "GET", "/admin/v1/info/summary")
            if _has_admin_creds:
                return True, (f"org {org_num} already has Admin API + "
                              f"admin/passkey credentials — nothing to do")
            _log(f"org {org_num}: Admin API credentials are valid but admin "
                 f"email/host/passkey are missing — activating the admin and "
                 f"enrolling a passkey without touching the existing API app")
            _reuse_api_creds = True
        except Exception as e:
            if "401" not in str(e) and "403" not in str(e):
                raise
            _log(f"org {org_num}: stored Admin API credentials rejected "
                 f"({str(e)[:60]}) — re-creating them")

    # DESTRUCTIVE: each idac_sdk run reprovisions the whole pod identity — a new
    # Duo org AND a new SCC org AND a new Meraki org. Never mint a URL when one
    # is already stored; loading a stored URL is read-only and keeps the pod's
    # current orgs intact.
    idac = (oc.get("idac_url") or "").strip()
    if idac:
        _log(f"org {org_num}: reusing stored iDAC URL (minting a new one would "
             f"rotate the pod's Duo/SCC/Meraki orgs)")
    else:
        # NEVER mint here. An empty idac_url means WE HAVE NOT RECORDED ONE, not
        # that the pod lacks orgs — every pod is provisioned with its Duo, SCC
        # and Meraki orgs when the dCloud session spins up. Minting rotates all
        # three, orphaning everything already registered against the originals:
        # on 2026-08-30 this gave POD-18 a brand new SCC org while its firewall
        # stayed registered to the original, splitting the pod in half. The
        # docstring on fetch_idac_url_from_dcloud records the same damage
        # happening before ("walked one pod from SCC org 517 to 502 and
        # abandoned six Duo orgs").
        #
        # fetch_idac_url_from_dcloud defaults to allow_rotation=False for this
        # reason; passing True defeated the safeguard. If the URL is missing,
        # stop and let a human supply it.
        _log(f"org {org_num}: no stored iDAC URL — reading the one dCloud "
             f"created for this session (read-only; never minting)")
        idac = read_idac_url_from_session(pod_id, log=_log)
        if not idac:
            raise RuntimeError(
                f"org {org_num}: no iDAC URL stored, and none found in "
                f"{SESSION_AUTOMATION_LOG} on the jump host. Refusing to mint "
                f"one — idac_sdk reprovisions the pod's Duo, SCC AND Meraki "
                f"orgs, orphaning anything already registered (the firewall, "
                f"ISE, SCC integrations). Paste the session's iDAC URL into "
                f"org_credentials.idac_url for org {org_num} and re-run."
            )

    # _pw_activate_duo_admin() runs its own sync_playwright(); nesting a second
    # one raises "Sync API inside the asyncio loop". Activate first, then open
    # our own browser for the passkey work.
    email, password = _pw_activate_duo_admin(idac, log=_log)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        ctx = browser.new_context(ignore_https_errors=True,
                                  viewport={"width": 1500, "height": 1100},
                                  permissions=["clipboard-read", "clipboard-write"])
        try:
            page = ctx.new_page()

            # Re-open the activation tab to enrol the passkey — the activation
            # helper closed its own browser.
            admin_host = ""
            page.goto(idac, wait_until="load", timeout=45_000)
            page.wait_for_timeout(4_000)
            with ctx.expect_page(timeout=25_000) as info:
                for btn in page.locator("button").all():
                    try:
                        if "Activate Account" in btn.inner_text():
                            btn.click()
                            break
                    except Exception:
                        pass
            act = info.value
            act.wait_for_load_state("load", timeout=20_000)
            act.wait_for_timeout(2_500)
            admin_host = act.url.split("/")[2]
            cdp2, auth2 = _pw_add_virtual_authenticator(ctx, act)

            # An ALREADY-ACTIVATED admin lands on /login here rather than inside
            # the account. Activation is one-shot: the "Create password" step is
            # skipped, so this tab never becomes authenticated, and the enrolment
            # code below then hunts for "Add Passkey" on a login page and reports
            # "passkey enrolment produced no credential". That made bootstrap
            # impossible to run twice against the same admin.
            #
            # Log in instead. The password is never ours to lose — it is the
            # "Suggested Password" printed on the iDAC card, re-read on every run
            # by _pw_activate_duo_admin — so this needs nothing from the DB. With
            # no second factor enrolled Duo goes straight to factor enrolment,
            # which the virtual authenticator attached above satisfies and the
            # existing code below completes. If a factor IS enrolled that we
            # cannot satisfy, this leaves act on /login and the enrolment below
            # fails exactly as it did before — no worse, and now logged.
            if "/login" in act.url:
                _log("admin already activated — logging in to reach passkey enrolment")
                try:
                    act.fill('input[type="email"]', email)
                    act.get_by_role("button", name="Continue").click()
                    act.wait_for_timeout(4_000)
                    act.fill('input[type="password"]', password)
                    # "Log in as someone else" also contains "Log in"; a substring
                    # match hits it and resets the flow to the email step forever.
                    act.get_by_role("button", name="Log in", exact=True).click()
                    act.wait_for_timeout(9_000)
                    _log(f"after login -> {act.url[:80]}")
                except Exception as e:
                    _log(f"login attempt failed: {type(e).__name__}: {str(e)[:120]}")

            for label in ("Continue", "Skip for now"):
                try:
                    act.get_by_role("button", name=label, exact=False).first.click(timeout=6_000)
                    act.wait_for_timeout(3_000)
                except Exception:
                    pass
            try:
                act.get_by_role("button", name="Add Passkey", exact=False).first.click(timeout=10_000)
            except Exception:
                act.evaluate("""() => {
                    const b = Array.from(document.querySelectorAll('button,a'))
                        .find(x => /add passkey/i.test(x.innerText || ''));
                    if (b) b.click();
                }""")
            act.wait_for_timeout(6_000)

            creds = cdp2.send("WebAuthn.getCredentials",
                              {"authenticatorId": auth2}).get("credentials", [])
            if not creds:
                return False, "passkey enrolment produced no credential"
            _log(f"passkey enrolled ({len(creds)} credential, rpId={creds[0].get('rpId')})")
            hwm = _pw_read_signcount(cdp2, auth2)

            with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE org_credentials SET duo_admin_email=?, duo_admin_password=?, "
                    "duo_admin_host=?, duo_passkey_cred=?, duo_passkey_hwm=?, idac_url=?, "
                    "updated_at=datetime('now') WHERE org_number=?",
                    (email, password, admin_host, _json.dumps(creds), hwm, idac, org_num),
                )
            _PASSKEY_LOGIN_DEAD.pop(org_num, None)
            _log("passkey + admin credentials persisted")

            page2 = ctx.new_page()
            cdp3, auth3, base = _pw_load_passkey(ctx, page2, creds, hwm)
            if not _pw_duo_admin_login_passkey(page2, admin_host, email, password, log=_log):
                return False, "passkey login failed after enrolment"
            hwm = _pw_read_signcount(cdp3, auth3, base)

            if _reuse_api_creds:
                # "Reachable" is not "this org". POD-27, 2026-09-29: org 504's
                # row carried Admin API creds from a PREVIOUS session's Duo org
                # (no admin email to compare, so the session check passed) and
                # that org still answered — so the card activated the new admin
                # in the new org, then ran every API step against the OLD one
                # (org_setup: "admins=0, users=8"; June users from another lab;
                # TOTP "admin not found"). Keep the app only if its org actually
                # contains the admin we just activated.
                _admins, _why = [], ""
                try:
                    _admins = _duo_request(oc["duo_ikey"], oc["duo_skey"], oc["duo_host"],
                                           "GET", "/admin/v1/admins").get("response", [])
                except Exception as _ae:
                    _why = f"could not list its admins ({str(_ae)[:60]})"
                if _admin_in_api_org(_admins, email):
                    # The existing Admin API app is still good — only the
                    # admin/passkey side was missing, and creating a second
                    # app here would leave the org with two API apps for no
                    # reason. Just bank the fresh signCount.
                    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                        conn.execute(
                            "UPDATE org_credentials SET duo_passkey_hwm=? "
                            "WHERE org_number=?", (hwm, org_num))
                    return True, (f"org {org_num}: admin activated + passkey "
                                  f"enrolled (admin={email}) — kept existing "
                                  f"Admin API app ikey={_mask_key(oc['duo_ikey'])}")
                _why = _why or (f"its org has {len(_admins)} admin(s) and not {email}")
                _log(f"org {org_num}: stored Admin API app {oc['duo_ikey']} "
                     f"({oc['duo_host']}) belongs to a previous Duo org — {_why}. "
                     f"Clearing that org's API/auth-proxy details and creating a "
                     f"new Admin API app in this org")
                _stale = [c for c in DUO_SESSION_SCOPED_COLUMNS
                          if c not in _ADMIN_LOGIN_COLUMNS]
                with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                    _have = {r[1] for r in conn.execute("PRAGMA table_info(org_credentials)")}
                    _stale = [c for c in _stale if c in _have]
                    conn.execute(
                        f"UPDATE org_credentials SET "
                        f"{', '.join(c + '=?' for c in _stale)} WHERE org_number=?",
                        [(0 if c == 'duo_passkey_hwm' else '') for c in _stale] + [org_num])

            api = _pw_create_admin_api_app(page2, admin_host, log=_log)

            with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE org_credentials SET duo_ikey=?, duo_skey=?, duo_host=?, "
                    "duo_passkey_hwm=?, updated_at=datetime('now') WHERE org_number=?",
                    (api["ikey"], api["skey"], api["host"], hwm, org_num),
                )
            return True, (f"org {org_num} bootstrapped — admin={email} "
                          f"ikey={_mask_key(api['ikey'])} host={api['host']}")
        finally:
            browser.close()


def duo_harvest_sso_enrollment(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Automate lab guide section 2: SSO External Auth Source + enrollment blob.

    Replaces the two copy/paste steps a proctor does by hand:
      * step 21 - the ``[sso]`` config block appended to authproxy.cfg on AD1
      * step 23 - the Auth Proxy enrollment command ("Generate command")

    Both are clipboard-only in the Duo UI, so the values are captured by hooking
    ``navigator.clipboard.writeText`` and ``execCommand('copy')`` rather than
    scraped from the DOM.

    Note the blob is a *one-time* code and Duo expires it eight hours after
    generation — harvest it as part of the run that consumes it, never cache it
    across sessions.
    """
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-sso] {s}"))
    duo_ensure_table(db_path)

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        org_num = m.group(1)

    pw = br = None
    try:
        pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)
        host = page.url.split("/")[2]

        # ── Find or create the Active Directory auth source ───────────────────
        page.goto(f"https://{host}/sso?selected_tab=authentication_sources",
                  wait_until="load", timeout=35_000)
        page.wait_for_timeout(4_000)
        src = page.evaluate(r"""() => {
            const a = Array.from(document.querySelectorAll('a'))
                .find(x => /\/sso\/authsources\/ldap\//.test(x.getAttribute('href') || ''));
            return a ? a.getAttribute('href') : '';
        }""")

        if src:
            _log(f"existing AD auth source: {src.rsplit('/', 1)[-1]}")
        else:
            _log("no AD auth source — creating one")
            page.goto(f"https://{host}/sso/authsources/add", wait_until="load", timeout=35_000)
            page.wait_for_timeout(4_000)
            page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('button,a'))
                    .find(x => /^add active directory$/i.test((x.innerText || '').trim()));
                if (b) b.click();
            }""")
            page.wait_for_timeout(4_000)
            # The privacy gate is a required checkbox; the button silently
            # no-ops until it is ticked.
            page.evaluate("""() => document.querySelectorAll('input[type=checkbox]')
                .forEach(cb => { if (!cb.checked) cb.click(); })""")
            page.wait_for_timeout(1_500)
            page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('button,a'))
                    .find(x => /^configure active directory$/i.test((x.innerText || '').trim()));
                if (b) b.click();
            }""")
            page.wait_for_timeout(6_000)
            if "/sso/authsources/ldap/" not in page.url:
                return False, f"AD source creation did not land on a source page ({page.url[-60:]})"
            src = page.url.split("?")[0]
            _log(f"created AD auth source {src.rsplit('/', 1)[-1]}")

        if not page.url.startswith("http") or "/authsources/ldap/" not in page.url:
            page.goto(f"https://{host}{src}" if src.startswith("/") else src,
                      wait_until="load", timeout=35_000)
            page.wait_for_timeout(4_000)

        # ── Add an Authentication Proxy under that source ─────────────────────
        if "/authproxies/" not in page.url:
            page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('button,a'))
                    .find(x => /^add authentication proxy$/i.test((x.innerText || '').trim()));
                if (b) b.click();
            }""")
            page.wait_for_timeout(6_000)
        if "/authproxies/" not in page.url:
            return False, f"could not open an Authentication Proxy page ({page.url[-60:]})"
        _log(f"auth proxy page: {page.url.rsplit('/', 1)[-1]}")

        # ── Generate the enrollment command ───────────────────────────────────
        # The confirm button inside the modal carries the SAME label as the
        # trigger ("Generate command"); "Generate new command" is only the
        # dialog title. Scope the second click to the <dialog>.
        page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('button'))
                .find(x => /^generate command$/i.test((x.innerText || '').trim()));
            if (b) b.click();
        }""")
        page.wait_for_timeout(3_500)
        confirmed = page.evaluate("""() => {
            const d = document.querySelector('dialog[open], dialog, .cds-modal');
            if (!d) return false;
            const b = Array.from(d.querySelectorAll('button'))
                .find(x => /^generate command$/i.test((x.innerText || '').trim()));
            if (b) { b.click(); return true; }
            return false;
        }""")
        _log(f"generate-command dialog confirmed: {confirmed}")
        page.wait_for_timeout(9_000)

        values = _pw_capture_copy_buttons(page)
        sso_cfg = next((v for v in values if "[sso]" in v), "")
        blob = ""
        for v in values:
            m2 = _re.search(
                r"authproxy_update_sso_enrollment_code\.exe[\"'\s]+([A-Za-z0-9+/=]{20,})", v)
            if m2:
                blob = m2.group(1)
                break

        if not blob:
            return False, (f"captured {len(values)} clipboard value(s) but no enrollment "
                           f"blob (sso_cfg={'yes' if sso_cfg else 'no'})")

        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.execute(
                "UPDATE org_credentials SET authproxy_enroll_blob=?, "
                "authproxy_blob_saved_at=datetime('now') WHERE org_number=?",
                (blob, org_num))
            if sso_cfg:
                conn.execute(
                    "UPDATE org_credentials SET authproxy_sso_cfg=? WHERE org_number=?",
                    (sso_cfg, org_num))
        _log(f"blob ({len(blob)} chars) and [sso] block persisted")
        return True, (f"harvested enrollment blob ({len(blob)} chars)"
                      + (f" + [sso] block ({len(sso_cfg)} chars)" if sso_cfg else ""))
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception:
            pass


def _duo_mclick(page, selector: str = "", text: str = "", exact: bool = True) -> bool:
    """Click with a REAL mouse event, by CSS selector or visible text.

    Duo's newer admin-panel components (the user-access radios, Save on the
    Single Sign-On tab) ignore JS element.click() exactly like SCC does — the
    control looks clicked but nothing persists. Coordinates + mouse.click()
    is the only reliable route.
    """
    if selector:
        box = page.evaluate(f"""() => {{
            const e = document.querySelector({selector!r});
            if (!e || !e.getClientRects().length) return null;
            e.scrollIntoView({{block:'center'}});
            const r = e.getBoundingClientRect();
            return {{x: r.x + r.width/2, y: r.y + r.height/2}};
        }}""")
    else:
        box = page.evaluate(f"""() => {{
            const want = {text!r}.toLowerCase();
            const e = Array.from(document.querySelectorAll('button,a,[role=button],label,div,span'))
                .filter(x => x.getClientRects().length)
                .filter(x => {{
                    const t = (x.innerText||'').trim().toLowerCase();
                    return {str(exact).lower()} ? t === want : t.includes(want);
                }})
                .sort((a,b) => (a.innerText||'').length - (b.innerText||'').length)[0];
            if (!e) return null;
            e.scrollIntoView({{block:'center'}});
            const r = e.getBoundingClientRect();
            return {{x: r.x + r.width/2, y: r.y + r.height/2}};
        }}""")
    if not box:
        return False
    page.mouse.click(box["x"], box["y"])
    page.wait_for_timeout(3_000)
    return True


def duo_setup_secure_access_app(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Lab guide section 3 (Duo side): the "Cisco Secure Access" application.

    Generating the SCIM token in Secure Access is only half of section 3. The
    thing that actually provisions users is this Duo application: its
    Provisioning tab takes the SCIM Base URL + Token, and once connected Duo
    pushes its users and groups into Secure Access. Without it SA stays empty
    no matter how healthy the token looks.

    Picks the plain "Cisco Secure Access" entry — NOT "Cisco Secure Access
    VPN", which is a separate application configured later for the VPN profile.
    """
    import json as _json
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-sa-app] {s}"))
    AD_GROUPS = ("IoT", "MAIN", "PROD")

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        org_num = m.group(1)
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (org_num,)).fetchone() or {})
        oc = _oc_for(pod_id, oc)

    scim_tok = (oc.get("sa_scim_token") or "").strip()
    scim_url = (oc.get("sa_scim_url") or "").strip() or "https://api.sse.cisco.com/identity/v2/scim"
    if not scim_tok:
        return False, "no sa_scim_token — run the SCIM generation step first"

    pw = br = None
    try:
        pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)
        host = page.url.split("/")[2]

        # ── Find or create the application ────────────────────────────────────
        page.goto(f"https://{host}/applications", wait_until="load", timeout=40_000)
        page.wait_for_timeout(5_000)
        existing = page.evaluate(r"""() => {
            const row = Array.from(document.querySelectorAll('tr'))
                .find(r => /cisco secure access/i.test(r.innerText||'') &&
                           !/vpn/i.test(r.innerText||''));
            if (!row) return '';
            const a = row.querySelector('a[href*="/applications/"]');
            return a ? a.getAttribute('href') : '';
        }""")

        if existing:
            _log(f"reusing existing application {existing.rsplit('/',1)[-1]}")
            page.goto(f"https://{host}{existing}", wait_until="load", timeout=40_000)
        else:
            _log("creating the Cisco Secure Access application")
            page.goto(f"https://{host}/applications/protect/types",
                      wait_until="load", timeout=40_000)
            page.wait_for_timeout(6_000)
            try:
                page.locator('input[placeholder*="Search applications"]').first.fill(
                    "Cisco Secure Access")
                page.wait_for_timeout(4_000)
            except Exception as e:
                _log(f"could not filter the catalogue: {type(e).__name__}")
            res = page.evaluate("""() => {
                // exact heading, excluding the separate "... VPN" application
                const hs = Array.from(document.querySelectorAll('h3'))
                    .filter(h => (h.textContent||'').trim().toLowerCase() === 'cisco secure access');
                if (!hs.length) return {ok:false, reason:'no exact "Cisco Secure Access" heading'};
                let n = hs[0];
                for (let i = 0; i < 6 && n; i++) {
                    n = n.parentElement; if (!n) break;
                    const btn = Array.from(n.querySelectorAll('button,a'))
                        .find(x => /^add$/i.test((x.innerText||'').trim()));
                    if (btn) { btn.click(); return {ok:true}; }
                }
                return {ok:false, reason:'no Add control beside the heading'};
            }""")
            if not res.get("ok"):
                return False, f"could not add the application: {res.get('reason')}"
            page.wait_for_timeout(9_000)
            _log(f"application created: {page.url.rsplit('/',1)[-1]}")

        app_url = page.url.split("?")[0]
        app_ikey = app_url.rsplit("/", 1)[-1]

        # ── Provisioning tab: Base URL + Token, then connect ──────────────────
        page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('a,button,[role=tab]'))
                .find(x => (x.innerText||'').trim().toLowerCase() === 'provisioning');
            if (b) b.click();
        }""")
        # Wait for the tab to actually render — filling before this returns null
        # selectors and silently skips baseUrl/token.
        for _ in range(12):
            page.wait_for_timeout(4_000)
            if page.evaluate("""() => !!document.querySelector('input[name="credentials.baseUrl"]')"""):
                break
        else:
            return False, "Provisioning tab never rendered its Base URL field"
        _log("provisioning tab ready")

        # Exact field names. Keyword matching put the token in BOTH fields,
        # because the Base URL's surrounding label also contains "Token".
        filled = page.evaluate("""(cfg) => {
            const set = (el, v) => {
                // The native setter must come from the element's OWN prototype;
                // using HTMLInputElement's on a <textarea> throws
                // "Illegal invocation".
                const proto = el.tagName === 'TEXTAREA'
                    ? window.HTMLTextAreaElement.prototype
                    : window.HTMLInputElement.prototype;
                Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
                el.dispatchEvent(new Event('input', {bubbles:true}));
                el.dispatchEvent(new Event('change', {bubbles:true}));
            };
            const out = [];
            const url = document.querySelector('input[name="credentials.baseUrl"]');
            const tok = document.querySelector('input[name="credentials.credentialDetail.token"]');
            if (url) { set(url, cfg.url); out.push('baseUrl'); }
            if (tok) { set(tok, cfg.tok); out.push('token'); }
            // NB: user access is NOT set here. The user-access-control radios
            // are present in the DOM from this tab, but they belong to the
            // Single Sign-On tab and only persist via that tab's own Save —
            // clicking them from Provisioning silently does nothing.
            return out;
        }""", {"url": scim_url, "tok": scim_tok})
        _log(f"provisioning fields filled: {filled or 'none found'}")
        page.wait_for_timeout(2_500)

        connected = page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('button'))
                .find(x => /connect to application|^connect$/i.test((x.innerText||'').trim()));
            if (b && !b.disabled) { b.click(); return true; }
            return false;
        }""")
        _log(f"'Connect to application' clicked: {connected}")
        page.wait_for_timeout(10_000)

        # ── Attribute mapping ─────────────────────────────────────────────────
        # Lab guide section 3: add displayName, emails, name.familyName and
        # name.givenName, then map the userName application attribute to the
        # user's Email Address. Without the email mapping the identity arrives
        # in Secure Access in the wrong form and SSO authentication fails.
        mapped = []
        try:
            for _ in range(3):
                page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                page.wait_for_timeout(2_500)
            if _duo_mclick(page, text="Edit mappings"):
                page.wait_for_timeout(6_000)
                mapped = page.evaluate("""(wanted) => {
                    const out = [];
                    wanted.forEach(w => {
                        const cb = document.querySelector(
                            'input[name="' + w + '-attribute-input"]');
                        if (cb && !cb.checked) { cb.click(); out.push(w); }
                    });
                    return out;
                }""", ["displayName", "emails", "name.familyName", "name.givenName"])
                _log(f"optional attributes checked: {mapped or 'already set'}")
                page.wait_for_timeout(2_000)
                _duo_mclick(page, text="Save mapping")
                page.wait_for_timeout(7_000)
        except Exception as e:
            _log(f"attribute mapping: {type(e).__name__}: {str(e)[:70]}")

        # userName -> Email Address on the mapping table row.
        email_mapped = False
        try:
            for _ in range(3):
                page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                page.wait_for_timeout(2_000)
            email_mapped = page.evaluate("""() => {
                // the row whose application attribute is userName
                const rows = Array.from(document.querySelectorAll('tr'))
                    .filter(r => /username/i.test(r.innerText||''));
                for (const r of rows) {
                    const sel = r.querySelector('select');
                    if (sel) {
                        const opt = Array.from(sel.options)
                            .find(o => /e-?mail/i.test(o.text));
                        if (opt) {
                            const setter = Object.getOwnPropertyDescriptor(
                                window.HTMLSelectElement.prototype, 'value').set;
                            setter.call(sel, opt.value);
                            sel.dispatchEvent(new Event('change', {bubbles:true}));
                            return opt.text;
                        }
                    }
                }
                return false;
            }""")
            _log(f"userName -> Email Address: {email_mapped or 'control not found'}")
            if email_mapped:
                _duo_mclick(page, text="Save")
                page.wait_for_timeout(6_000)
        except Exception as e:
            _log(f"email mapping: {type(e).__name__}: {str(e)[:70]}")

        # ── Group scope ───────────────────────────────────────────────────────
        # Connecting is not enough: with no groups selected Duo has nothing in
        # scope and pushes zero users, while the UI still reports "Enabled" and
        # "successfully connected". Same trap as the AD directory sync.
        picked = []
        try:
            # Attribute mapping and Groups only render AFTER "Connect to
            # application" succeeds, and they sit below the fold — so wait for
            # the section and scroll to it before touching anything.
            for _ in range(12):
                body = page.evaluate("() => document.body.innerText")
                if "Select existing groups" in body:
                    break
                page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                page.wait_for_timeout(5_000)
            page.evaluate("""() => {
                const el = Array.from(document.querySelectorAll('*'))
                    .find(e => e.children.length === 0 &&
                          /^Groups$/i.test((e.textContent||'').trim()));
                if (el) el.scrollIntoView({block: 'center'});
            }""")
            page.wait_for_timeout(3_000)

            # groupSource has two options: manualGroups ("Select groups") and
            # SSOPermittedGroups. Pick by value, not position, with a real mouse
            # event — Duo's newer components ignore JS clicks.
            radio_ok = page.evaluate("""() => {
                const r = Array.from(document.querySelectorAll('input[name="groupSource"]'))
                    .find(x => (x.value||'').toLowerCase().startsWith('manual'));
                if (!r) return false;
                r.setAttribute('data-gs', '1');
                return true;
            }""")
            if radio_ok:
                _duo_mclick(page, selector='input[data-gs="1"]')
                page.evaluate("""() => document.querySelectorAll('[data-gs]')
                    .forEach(e => e.removeAttribute('data-gs'))""")
            page.wait_for_timeout(3_000)

            # The picker's name is a fresh UUID on every render, so identify it
            # structurally: the visible, empty text input that is none of the
            # known fields.
            KNOWN = ("credentials.baseUrl", "credentials.credentialDetail.token",
                     "iname", "entity_id", "acs_url")
            # Click-to-open lists the groups NOT yet selected; typing only
            # filters that same list. Typing proved fragile — clearing the input
            # dropped existing chips — so pick purely by clicking, re-opening
            # the dropdown each round since it closes after every choice.
            OPT_SEL = ("li,[role=option],[role=menuitem],.cds-menu-item,"
                       "div[class*=option],div[class*=menu]")
            KNOWN = ("credentials.baseUrl", "credentials.credentialDetail.token",
                     "iname", "entity_id", "acs_url")
            for _round in range(len(AD_GROUPS)):
                # Anchor on the Groups section's own hidden field rather than
                # "the first text input that is not a known name". Once the
                # attribute mapping is set, its combobox renders as another
                # unnamed text input ("Email Address") that sorts BEFORE the
                # group picker — so the exclusion list picked the attribute
                # dropdown, which offers no AD groups, and the step reported
                # "no further groups offered" with the picker never touched.
                tagged = page.evaluate("""() => {
                    const anchor = document.querySelector('input[name="outboundGroups.groups"]');
                    if (!anchor) return false;
                    let scope = anchor;
                    for (let k = 0; k < 8 && scope; k++) {
                        scope = scope.parentElement;
                        if (!scope) break;
                        const i = Array.from(scope.querySelectorAll('input'))
                            .find(x => x.type === 'text' && x.getClientRects().length);
                        if (i) { i.setAttribute('data-pick', '1'); return true; }
                    }
                    return false;
                }""")
                if not tagged:
                    _log("group picker input not present")
                    break
                page.locator('input[data-pick="1"]').first.click()
                page.evaluate("""() => document.querySelectorAll('[data-pick]')
                    .forEach(e => e.removeAttribute('data-pick'))""")
                page.wait_for_timeout(4_000)

                hit = page.evaluate("""(cfg) => {
                    const wanted = cfg.wanted.map(w => w.toLowerCase());
                    const done = cfg.done.map(w => w.toLowerCase());
                    const e = Array.from(document.querySelectorAll(cfg.sel))
                        .filter(x => x.getClientRects().length && x.children.length === 0 &&
                                     !x.closest('nav') && !x.closest('.cds-nav'))
                        .find(x => {
                            const t = (x.innerText||'').trim().toLowerCase();
                            return wanted.some(w => t.startsWith(w)) &&
                                   !done.some(d => t.startsWith(d));
                        });
                    if (!e) return null;
                    e.scrollIntoView({block:'center'});
                    const r = e.getBoundingClientRect();
                    return {x: r.x + r.width/2, y: r.y + r.height/2,
                            txt: (e.innerText||'').trim().slice(0,32)};
                }""", {"sel": OPT_SEL, "wanted": list(AD_GROUPS), "done": picked})
                if not hit:
                    _log(f"no further groups offered (already have {picked or 'none'})")
                    break
                page.mouse.click(hit["x"], hit["y"])
                picked.append(hit["txt"])
                _log(f"  selected group {hit['txt']!r}")
                page.wait_for_timeout(3_000)
        except Exception as e:
            _log(f"group selection: {type(e).__name__}: {str(e)[:80]}")

        # Selecting only stages the choice — without Save the chips vanish on
        # reload and provisioning keeps its old (empty) scope. Same trap as the
        # AD directory sync picker.
        if picked:
            saved = _duo_mclick(page, text="Save")
            _log(f"groups {picked} selected; Save clicked={saved}")
            page.wait_for_timeout(8_000)
        else:
            _log("groups mapped: NONE")

        # ── Save + enable ─────────────────────────────────────────────────────
        page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('button'))
                .find(x => /save and enable|^save$/i.test((x.innerText||'').trim()));
            if (b) b.click();
        }""")
        page.wait_for_timeout(10_000)

        # Validate the OUTCOME, not the clicks: users must actually reach SA.
        import requests as _rq
        total = -1
        for _ in range(6):
            page.wait_for_timeout(10_000)
            try:
                r = _rq.get("https://api.sse.cisco.com/identity/v2/scim/Users",
                            headers={"Authorization": f"Bearer {scim_tok}"}, timeout=20)
                if r.ok:
                    total = r.json().get("totalResults", 0)
                    _log(f"Secure Access users: {total}")
                    if total > 0:
                        break
            except Exception:
                pass
        ok = total > 0

        _oc_save(pod_id, db_path, org_num,
                 "UPDATE org_credentials SET duo_saml_app_ikey=?, "
                 "updated_at=datetime('now') WHERE org_number=?",
                 (app_ikey, org_num), duo_saml_app_ikey=app_ikey)
        _log(f"stored duo_saml_app_ikey={_mask_key(app_ikey)}")

        # ── Single Sign-On tab: enable the app for all users ──────────────────
        # Lab guide section 4: "In the User access section, click the radio
        # button to Enable for all users." This lives on the SSO tab and needs
        # that tab's Save; doing it from Provisioning does not persist.
        access_ok = False
        try:
            page.goto(app_url, wait_until="load", timeout=40_000)
            page.wait_for_timeout(6_000)
            page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('a,button,[role=tab]'))
                    .find(x => /single sign-?on/i.test((x.innerText||'').trim()));
                if (b) b.click();
            }""")
            for _ in range(10):
                page.wait_for_timeout(4_000)
                if page.evaluate("""() => !!document.querySelector('#user-access-radio-all-users')"""):
                    break
            # Real mouse events — a JS .click() on this radio leaves it visually
            # selected but never persists.
            clicked = _duo_mclick(page, selector="#user-access-radio-all-users")
            now_checked = page.evaluate(
                """() => {const r = document.querySelector('#user-access-radio-all-users');
                          return !!(r && r.checked);}""")
            _log(f"clicked 'Enable for all users': {clicked} (checked={now_checked})")
            page.wait_for_timeout(2_000)
            _duo_mclick(page, text="Save")
            page.wait_for_timeout(8_000)

            # Re-load and confirm it persisted rather than trusting the click.
            page.goto(app_url, wait_until="load", timeout=40_000)
            page.wait_for_timeout(6_000)
            page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('a,button,[role=tab]'))
                    .find(x => /single sign-?on/i.test((x.innerText||'').trim()));
                if (b) b.click();
            }""")
            page.wait_for_timeout(7_000)
            access_ok = bool(page.evaluate(
                """() => {const r = document.querySelector('#user-access-radio-all-users');
                          return r && r.checked;}"""))
            _log(f"user access 'Enable for all users' persisted: {access_ok}")
        except Exception as e:
            _log(f"user-access step: {type(e).__name__}: {str(e)[:70]}")

        if ok and not access_ok:
            # Not a failure of THIS step. "Enable for all users" cannot persist
            # until entity_id/acs_url exist, and those are populated only by
            # uploading Secure Access's Service Provider XML — which the
            # sso_saml step does, afterwards, because it needs the very
            # app_ikey created here. The dependency is circular, so this step
            # owns provisioning and sso_saml owns user access; it re-asserts
            # and verifies the flag once the metadata is in place.
            return True, (f"Cisco Secure Access app {app_ikey} provisioning "
                          f"{total} users to SA (groups: "
                          f"{', '.join(picked) or 'preexisting'}); 'Enable for all "
                          f"users' still pending — it needs the Service Provider "
                          f"XML, which the sso_saml step uploads and verifies")
        if ok:
            return True, (f"Cisco Secure Access app {app_ikey} provisioning "
                          f"{total} users to SA (groups: {', '.join(picked) or 'preexisting'}), "
                          f"enabled for all users")
        return False, (f"Cisco Secure Access app {app_ikey} configured "
                       f"(fields={filled}, connect={connected}, groups={picked or 'NONE'}) "
                       f"but Secure Access still reports {total} users — provisioning "
                       f"has no effective scope")
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception:
            pass



def duo_delete_directory_sync(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Delete the AD directory sync in Duo.

    The sync OWNS the users and groups it created, so the Admin API refuses to
    delete them (400) for as long as it exists — this must run before the
    user/group cleanup or that cleanup silently removes nothing.

    "Delete Directory Sync" sits at the top of the sync's own page; the
    confirmation is the usual shape (controls outside the dialog).
    """
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-dirsync] {s}"))

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (m.group(1),)).fetchone() or {})

    host = (oc.get("duo_admin_host") or "").strip()
    if not host:
        return False, "duo_admin_host missing from org_credentials"

    FIND = r"""() => {
        const a = Array.from(document.querySelectorAll('a'))
            .find(x => /\/users\/directorysync\/DS/i.test(x.getAttribute('href')||''));
        return a ? a.getAttribute('href') : null;
    }"""

    pw = br = None
    try:
        pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)
        page.goto(f"https://{host}/users/directorysync", wait_until="load", timeout=45_000)
        page.wait_for_timeout(9_000)
        href = page.evaluate(FIND)
        if not href:
            return True, "no directory sync present"

        page.goto(f"https://{host}{href}", wait_until="load", timeout=45_000)
        page.wait_for_timeout(10_000)
        dl = page.locator('a:has-text("Delete Directory Sync"), '
                          'button:has-text("Delete Directory Sync")').last
        if dl.count() == 0:
            return False, "no 'Delete Directory Sync' control on the sync page"
        dl.scroll_into_view_if_needed(timeout=15_000)
        page.wait_for_timeout(1_000)
        dl.click(timeout=15_000)
        page.wait_for_timeout(7_000)
        _sa_confirm(page)

        page.goto(f"https://{host}/users/directorysync", wait_until="load", timeout=45_000)
        page.wait_for_timeout(10_000)
        if page.evaluate(FIND):
            return False, "the directory sync is still listed after the delete"
        _log("directory sync deleted")
        return True, "directory sync deleted"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception as e:
            _log(f"browser cleanup: {type(e).__name__}")

def duo_rollback_for_test(pod_id: str, db_path: str, keep_bootstrap: bool = True,
                          log=None) -> tuple[bool, str]:
    """Undo everything the Duo card built, so a run can be tested from scratch.

    With *keep_bootstrap* (the default) the org itself is preserved — admin
    account, passkey, TOTP token and Admin API credentials all survive, because
    activation is one-time per org and cannot be repeated. Everything the card
    creates on top of that is removed:

      SA    - the SSO configuration and the Duo-NNNNN IdP directory
      Duo   - the AD directory sync, then its users and groups, and the
              Auth Proxy integration
      DB    - authproxy_*, sa_scim_token, duo_saml_app_ikey

    Set keep_bootstrap=False to also clear the org's identity columns, but note
    that a fresh org can then only be obtained by rotating (which reprovisions
    SCC and Meraki too) — see fetch_idac_url_from_dcloud.
    """
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-rollback] {s}"))

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        org_num = m.group(1)
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (org_num,)).fetchone() or {})

    ikey, skey, host = (oc.get("duo_ikey", ""), oc.get("duo_skey", ""), oc.get("duo_host", ""))
    removed = []

    # Order matters. The Secure Access SSO configuration pins its IdP
    # directory, and the Duo directory sync owns the synced users and groups —
    # the Admin API returns 400 for every one of them while it exists. Both
    # used to be manual steps; neither has a delete API, but both can be
    # driven through their UIs.
    for label, fn in (("Secure Access teardown", sa_teardown_identity),
                      ("directory sync delete", duo_delete_directory_sync)):
        try:
            ok_t, msg_t = fn(pod_id, db_path, log=_log)
        except Exception as e:
            _log(f"WARN: {label} failed: {type(e).__name__}: {e}")
            continue
        if not ok_t:
            _log(f"WARN: {label}: {msg_t}")
            continue
        # "no X present" is not something removed — saying so would report a
        # clean slate as though work had been done.
        removed += [p.strip() for p in msg_t.split("|")
                    if not p.strip().lower().startswith("no ")]

    stuck = []
    if ikey and skey and host:
        # Directory-synced users and groups are OWNED by the AD sync and the API
        # rejects deleting them (400) while it exists — the sync has to go first,
        # and only the UI can remove it. Count real successes, never the number
        # attempted: reporting len(items) claimed "8 users deleted" when all
        # eight had failed.
        for path, label, idfield in (("/admin/v1/users", "user", "user_id"),
                                     ("/admin/v1/groups", "group", "group_id")):
            try:
                items = _duo_request(ikey, skey, host, "GET", path).get("response", [])
                gone = 0
                for it in items:
                    try:
                        _duo_request(ikey, skey, host, "DELETE", f"{path}/{it[idfield]}")
                        gone += 1
                    except Exception as e:
                        _log(f"WARN: could not delete {label} "
                             f"{it.get('username') or it.get('name')}: {str(e)[:70]}")
                if gone:
                    removed.append(f"{gone} {label}s")
                if gone < len(items):
                    stuck.append(f"{len(items) - gone} {label}s")
                _log(f"{label}s: deleted {gone}/{len(items)}")
            except Exception as e:
                _log(f"WARN: listing {label}s failed: {str(e)[:80]}")

        # The radius Auth Proxy integration is recreated by authproxy_push.
        # The Admin API app is NOT touched — it is bootstrap state.
        try:
            ints = _duo_request(ikey, skey, host, "GET",
                                "/admin/v1/integrations").get("response", [])
            for i in ints:
                if i.get("type") == "adminapi":
                    continue
                try:
                    _duo_request(ikey, skey, host, "DELETE",
                                 f"/admin/v1/integrations/{i['integration_key']}")
                    removed.append(i.get("name") or i.get("type"))
                    _log(f"deleted integration {i.get('name')} [{i.get('type')}]")
                except Exception as e:
                    _log(f"WARN: could not delete {i.get('name')}: {str(e)[:70]}")
        except Exception as e:
            _log(f"WARN: listing integrations failed: {str(e)[:80]}")
    else:
        _log("no Admin API credentials — skipping the Duo-side cleanup")

    CLEAR = ["authproxy_ikey", "authproxy_skey", "authproxy_cfg", "authproxy_sso_cfg",
             "authproxy_enroll_blob", "authproxy_blob_saved_at", "sa_scim_token",
             "sa_scim_url", "duo_saml_app_ikey", "sa_saml_profile_id"]
    if not keep_bootstrap:
        CLEAR += ["duo_ikey", "duo_skey", "duo_host", "duo_admin_host", "duo_admin_email",
                  "duo_admin_password", "duo_admin_totp_secret", "duo_passkey_cred",
                  "duo_passkey_hwm", "idac_url"]
    # Column names are from the fixed CLEAR list above, never user input.
    assignments = ", ".join(f"{c}=''" for c in CLEAR)
    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.execute(
            f"UPDATE org_credentials SET {assignments}, updated_at=datetime('now') "
            f"WHERE org_number=?", (org_num,))
        conn.execute("DELETE FROM duo_steps WHERE pod_id=?", (pod_id,))
    _log(f"cleared {len(CLEAR)} DB columns and the duo_steps rows")

    note = ("bootstrap state kept (admin/passkey/TOTP/Admin API)"
            if keep_bootstrap else "bootstrap state ALSO cleared")
    detail = (f"org {org_num}: removed {', '.join(removed) or 'nothing'}; {note}")
    if stuck:
        # Be explicit rather than implying a clean slate.
        return False, (f"{detail}. STILL PRESENT: {', '.join(stuck)} — these are "
                       f"owned by the AD directory sync, so its delete above must "
                       f"have failed; check that warning and re-run.")
    return True, detail


# The iDAC adaptive card carries one section per product, each with its own
# button, and SEVERAL are labelled "Login" (Webex, Duo, Security Cloud Control,
# Cisco Cloud Control). Matching on the label used to work because SCC's button
# was the only "View" — but a Meraki Dashboard section now owns that label, so
# /^view$/i opened the Meraki dashboard, the tab never grew an enterpriseId, and
# every SCC-dependent step failed with "SCC session never settled". Matching
# "view|login" instead is no better: it would take whichever Login comes first,
# which is Duo's or Webex's.
#
# So pick by SECTION, and do not trust the label at all. Walk up from a button
# to the deepest ancestor whose text names exactly one known section; that
# ancestor is the button's card. Geometry cannot do this — the sections are
# laid out as columns, so four different buttons share a single y coordinate.
#
# BOTH card versions are in the field while dCloud migrates the iDAC template:
# older sessions label the SCC control "View", newer ones "Login". So build an
# ORDERED LIST of candidates and let the caller verify where each one actually
# lands, rather than betting on one label or one section name. Same shape as
# _winrm_connect_jump, which tries credential candidates and probes each.
# Cloud Control FIRST since 2026-10-26: the SCC tile's own Login now reaches
# /dashboard and is then sent to a Webex idbroker password page — sometimes
# within 5s, sometimes only minutes later mid-step (POD-12), so no hold check
# can make it trustworthy. Cloud Control -> Security has held on every POD.
# The SCC tile stays as the fallback for cards that predate Cloud Control.
IDAC_SCC_SECTIONS = ("Cisco Cloud Control", "Cisco Security Cloud Control")
IDAC_NON_SCC_SECTIONS = ("Meraki Dashboard", "Cisco Duo", "Webex Credentials",
                         "Cisco SaaS Accounts - ThousandEyes")
_IDAC_OPENERS = r"^(log ?in|view|open|go|launch)$"

_JS_IDAC_BTNS = """(sections) => {
    const owner = (el) => {
        let node = el, found = null, hops = 0;
        while (node && hops < 14) {
            node = node.parentElement; hops++;
            if (!node) break;
            const hits = sections.filter(s => (node.innerText || '').includes(s));
            if (hits.length === 1) found = hits[0];
        }
        return found;
    };
    return Array.from(document.querySelectorAll('button,a'))
        .filter(x => x.getClientRects().length && (x.innerText || '').trim())
        .map((x, i) => ({i: i,
                         label: (x.innerText || '').trim().slice(0, 40),
                         section: owner(x) || ''}));
}"""

# Clicks by index into the SAME filtered list _JS_IDAC_BTNS enumerates, so the
# indices stay meaningful between the two calls.
_JS_IDAC_CLICK = """(i) => {
    const b = Array.from(document.querySelectorAll('button,a'))
        .filter(x => x.getClientRects().length && (x.innerText || '').trim())[i];
    if (!b) return '';
    b.click();
    return (b.innerText || '').trim();
}"""


def _idac_scc_candidates(btns: list) -> list:
    """Controls that might open SCC from the iDAC card, best guess first.

    Order matters more than cleverness: a button inside a section named for
    Security Cloud Control is the strongest signal, and only then do we fall
    back to any opener that is not claimed by a section we know is NOT SCC.
    That second pass is what keeps pre-migration cards working, where the SCC
    control is labelled "View" — while still never offering Meraki's "View" or
    Duo's "Login".
    """
    import re as _re
    opener = _re.compile(_IDAC_OPENERS, _re.I)
    out, seen = [], set()

    def _add(b):
        if b.get("i") not in seen:
            seen.add(b.get("i"))
            out.append(b)

    for _s in IDAC_SCC_SECTIONS:
        for b in btns:
            if b.get("section") == _s and opener.match(b.get("label") or ""):
                _add(b)
    for b in btns:
        if b.get("section") in IDAC_NON_SCC_SECTIONS:
            continue
        if opener.match(b.get("label") or ""):
            _add(b)
    return out


_UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _scc_default_db_path() -> str:
    """The repo's pod_state.db, for helpers that were not given a db_path."""
    import os as _os
    return _os.path.join(_os.path.dirname(_os.path.abspath(__file__)),
                         "data", "pod_state.db")


def _scc_enterprise_id(page, db_path: str = "", log=None) -> str:
    """The enterprise id of the org this SCC session is signed in to.

    SCC used to land on ...?enterpriseId=<uuid> and the id was simply read off
    the URL. It now lands on a clean /dashboard, so that read returns nothing
    and the caller's 90s wait reported a perfectly good session as "never
    settled". The id is still on the page, and SCC still ACCEPTS the parameter
    on every URL we build, so only the lookup has to change.

    Deliberately NOT derived from pods.scc_org: that column holds the cdFMC
    host, which is not always the SCC org (POD-17's cdFMC is org 517 while its
    iDAC resolves to org 502). The live session stays authoritative — we just
    read it from the body instead of the URL, and accept a scraped UUID only
    when it matches an scc_org_uuid we already hold, so a stray UUID on the
    page cannot silently point SCC operations at another lab's org.
    """
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: None)
    if "enterpriseId=" in page.url:
        return page.url.split("enterpriseId=")[1].split("&")[0]

    # content() raises "the page is navigating and changing the content" while
    # the SPA is still redirecting. Callers poll, so an unreadable page means
    # "not yet", never "no id" — and it must not escape as a login failure.
    # Same reason _scc_text tolerates the redirect chain tearing down.
    try:
        _html = page.content() or ""
    except Exception as e:
        _log(f"page still navigating ({str(e)[:60]}) — will re-read")
        return ""

    cands = list(dict.fromkeys(_re.findall(_UUID_RE, _html)))
    if not cands:
        return ""
    try:
        with contextlib.closing(_sq.connect(db_path or _scc_default_db_path())) as conn, conn:
            known = {(r[0] or "").strip().lower() for r in conn.execute(
                "SELECT scc_org_uuid FROM org_credentials "
                "WHERE scc_org_uuid IS NOT NULL AND scc_org_uuid != ''")}
    except _sq.Error as e:
        _log(f"could not read known org uuids ({e}) — not guessing an enterprise id")
        return ""
    for c in cands:
        if c.lower() in known:
            _log(f"enterprise id {c[:8]}… read from the page (matches a known org)")
            return c
    _log(f"page had {len(cands)} UUID(s), none matching a known scc_org_uuid")
    return ""


def _cloud_control_to_scc(ctx, t, is_scc, log, timeout_s: int = 60):
    """From a signed-in Cisco Cloud Control tab, open SCC via its Security nav.

    Returns the SCC page, or None if Security never rendered or never led to a
    security.cisco.com page that stayed signed in. Measured 2026-10-26 on
    POD-3: cloud.cisco.com/home renders ~10s after the iDAC click, Security
    navigates the SAME tab to security.cisco.com/dashboard, and it was still
    signed in 40s later — unlike the SCC tile, which bounced at ~5s.
    """
    # Two tries: POD-7, 2026-10-26, the Security click left the tab on
    # chrome-error://chromewebdata/ (a dropped load) minutes after the same
    # hop had worked in the same step. Back to Cloud Control home, click again.
    for _try in range(2):
        if _try:
            log("Cloud Control: retrying from cloud.cisco.com/home")
            try:
                t.goto("https://cloud.cisco.com/home", wait_until="load",
                       timeout=45_000)
            except Exception as e:
                log(f"Cloud Control: reload failed ({str(e)[:60]})")
                return None
        nav = None
        for _ in range(12):
            try:
                loc = t.get_by_text("Security", exact=True)
                if loc.count():
                    nav = loc.first
                    break
            except Exception as e:
                log(f"Cloud Control nav read retrying ({str(e)[:60]})")
            t.wait_for_timeout(2_500)
        if nav is None:
            log("Cloud Control: no Security entry in its nav after 30s")
            continue
        nav.click()
        log("Cloud Control: clicked Security — waiting for security.cisco.com")

        for _ in range(timeout_s // 4):
            t.wait_for_timeout(4_000)
            page = next((p for p in reversed(ctx.pages) if is_scc(p.url)), None)
            if page is not None:
                return page
        log("Cloud Control: Security did not open SCC within "
            f"{timeout_s}s (tabs: {[p.url[:50] for p in ctx.pages]})")
    return None


def _scc_open_session(ctx, idac_url: str, log=None, db_path: str = ""):
    """Open an authenticated SCC tab via the iDAC card's SAML auto-login.

    No password is involved and no org is rotated — loading a stored iDAC URL
    is read-only (only idac_sdk reprovisions).  Returns (page, enterprise_id).
    In DUO-SCC org mode: the automator's SCC tab in this ctx (idac_url is ignored).
    """
    _log = log or (lambda s: None)
    _om = _org_mode()
    if _om:
        return _om.scc_page(ctx, _log)
    pg = ctx.new_page()
    pg.goto(idac_url, wait_until="load", timeout=45_000)
    pg.wait_for_timeout(5_000)

    # Enumerate first, then try candidates in order. The click used to be a
    # bare evaluate with `if(b)b.click()`: when the card had not finished
    # rendering, b was undefined, NOTHING was clicked, and the code then sat in
    # expect_page() waiting for a popup that was never going to open -- reported
    # as a slow popup rather than a missing button.
    def _host(u):
        return u.split("/")[2] if "://" in u else ""

    def _is_scc(u):
        h = _host(u)
        return h.endswith("security.cisco.com") and not h.startswith("sign-on")

    cands = []
    # 24 x 2.5s = 60s (widened from 12/30s on 2026-09-27, then proven NOT the
    # cause — it still failed at 60s). The real cause, found via the
    # "controls seen" diagnostic below: the iDAC page only had the first two
    # cards' buttons in the DOM at all (AWS's "Send Request" + footer links) —
    # Webex/SCC/Duo were simply never mounted. A manual walkthrough of the
    # same live URL confirmed those cards only appear after scrolling several
    # screens down, so this page lazy-mounts cards near the viewport rather
    # than rendering the whole thing up front. The retry loop was re-querying
    # the same unscrolled viewport every 2.5s forever, which is why widening
    # the timeout alone changed nothing. Scroll progressively each iteration
    # so cards further down actually get a chance to mount.
    for _i in range(24):
        try:
            pg.evaluate("window.scrollBy(0, 600)")
            pg.wait_for_timeout(300)
            _btns = pg.evaluate(_JS_IDAC_BTNS, list(IDAC_SCC_SECTIONS)
                                + list(IDAC_NON_SCC_SECTIONS)) or []
            cands = _idac_scc_candidates(_btns)
            if cands:
                if _i:
                    _log(f"iDAC card rendered after ~{_i * 2.5:.0f}s")
                break
        except Exception:
            pass
        pg.wait_for_timeout(2_500)
    if not cands:
        # Leave a trace of what WAS on the card, so a real layout change is
        # distinguishable from "just slow" on the next occurrence — a bare
        # RuntimeError here previously left no way to tell them apart.
        try:
            _seen = pg.evaluate("""() =>
                Array.from(document.querySelectorAll('button, a'))
                .filter(x => x.getClientRects().length && (x.innerText || '').trim())
                .map(x => (x.innerText || '').trim().slice(0, 30))
                .slice(0, 20)""")
        except Exception:
            _seen = []
        raise RuntimeError(
            "iDAC card offered no control that could open Security Cloud "
            "Control after 60s — the adaptive card did not render, or its "
            "layout changed again (URL may be stale or dCloud slow); "
            f"NOT minting a new one; controls seen: {_seen}")

    _log("iDAC SCC candidates: "
         + ", ".join(f"{c['label']!r}"
                     + (f" in {c['section']!r}" if c.get("section") else " (no section)")
                     for c in cands[:4]))

    def _is_signon(u):
        h = _host(u)
        return h.startswith("sign-on") and h.endswith("security.cisco.com")

    def _settle(t, probes):
        """Poll up to probes x 5s for the tab to land on SCC."""
        for _ in range(probes):
            if "enterpriseId=" in t.url or _is_scc(t.url):
                return
            # Cloud Control's signed-in shell, not its /product-login hop.
            if _host(t.url) == "cloud.cisco.com" and "/home" in t.url:
                return
            t.wait_for_timeout(5_000)

    def _close(t):
        try:
            t.close()
        except Exception:
            pass

    attempts = []
    for _c in cands:
        _label, _sect = _c.get("label"), _c.get("section") or "no section"
        # A tab still sitting on Cisco's sign-on page is the RIGHT button with
        # a slow SAML auto-login, not a wrong button: POD-19, 2026-09-28, sat
        # on sign-on.security.cisco.com/sso/saml2/... for the full 90s at
        # sso_test, was written off as "not SCC", and — the other 'View' being
        # Meraki — failed the step; the same button had signed in three times
        # earlier in that run, and a re-run got in within 11s. So a sign-on
        # stall gets 60s more, then ONE fresh click of the same button. A tab
        # that opened anything else (Meraki) is still skipped at once.
        t = None
        for _try in range(2):
            try:
                with ctx.expect_page(timeout=45_000) as info:
                    if not pg.evaluate(_JS_IDAC_CLICK, _c["i"]):
                        _log(f"iDAC {_label!r} vanished between enumerate and click")
                t = info.value
                t.wait_for_load_state("load", timeout=30_000)
            except Exception as e:
                attempts.append(f"{_label!r} in {_sect}: no tab opened ({str(e)[:60]})")
                t = None
                break

            # Settle on SCC itself. The old test was "enterpriseId= in the URL",
            # which SCC no longer emits, so it spun 90s on a working session.
            _settle(t, 18)
            if not _is_scc(t.url) and _is_signon(t.url):
                _log(f"{_label!r} in {_sect} is still on Cisco sign-on after 90s — "
                     f"giving the SAML sign-in 60s more")
                _settle(t, 12)
            if _is_scc(t.url):
                break

            if _is_signon(t.url):
                _close(t)
                t = None
                if _try == 0:
                    _log(f"{_label!r} in {_sect}: Cisco sign-on stalled — clicking it "
                         f"once more for a fresh sign-in")
                    pg.wait_for_timeout(3_000)
                    continue
                attempts.append(f"{_label!r} in {_sect}: stalled on Cisco sign-on "
                                f"(sign-on.security.cisco.com) on both tries")
                break

            # Cisco Cloud Control is SCC's successor console and signs in where
            # the SCC tile no longer does (2026-10-26: every POD's SCC Login
            # bounced to a Webex idbroker password page). Its "Security" nav
            # entry opens security.cisco.com on the same identity session.
            if _host(t.url) == "cloud.cisco.com":
                _via = _cloud_control_to_scc(ctx, t, _is_scc, _log)
                if _via is not None:
                    t = _via
                    break
                attempts.append(f"{_label!r} in {_sect}: on Cloud Control but its "
                                f"Security entry never reached SCC")
                _close(t)
                t = None
                break

            # Say WHERE it landed. Without the URL this read as a slow or
            # blocked SCC login for a whole run, when in fact the click had
            # opened the Meraki dashboard and waiting could never have helped.
            attempts.append(f"{_label!r} in {_sect}: landed on {t.url[:70]}")
            _log(f"{_label!r} in {_sect} opened {_host(t.url)} — not SCC, trying next")
            _close(t)
            t = None
            break
        if t is None:
            continue

        # Poll for the id. The loop above exits as soon as the HOST is right,
        # which is well before the SPA has rendered anything into the DOM.
        ent = ""
        for _i in range(18):
            try:
                ent = _scc_enterprise_id(t, db_path)
            except Exception as _ee:
                # A transient read on a navigating page is not a failed login.
                _log(f"enterprise id read retrying ({str(_ee)[:60]})")
                ent = ""
            if ent:
                break
            t.wait_for_timeout(5_000)
        if not ent:
            attempts.append(f"{_label!r} in {_sect}: on SCC at {t.url[:60]} but "
                            "no enterprise id")
            _close(t)
            continue

        # Landing is not the same as staying. Since 2026-10-26 the SCC tile
        # reaches /dashboard and resolves an enterprise id, then ~5s later the
        # SPA sends the tab to a Webex idbroker "Enter your password" page.
        # Reporting that as established cost every SCC step a 2-min timeout
        # on a page that could never render, so confirm the session held.
        t.wait_for_timeout(10_000)
        if not _is_scc(t.url):
            attempts.append(f"{_label!r} in {_sect}: reached SCC, then was sent to "
                            f"{_host(t.url)} for a password")
            _log(f"{_label!r} in {_sect}: SCC session did not hold (now on "
                 f"{_host(t.url)}) — trying next")
            _close(t)
            continue

        _log(f"SCC session established via {_label!r} in {_sect} "
             f"(enterprise {ent[:8]}\u2026)")
        return t, ent

    raise RuntimeError(
        "could not reach Security Cloud Control from the iDAC card; tried "
        + "; ".join(attempts))


def _scc_text(p, tries=3):
    """innerText, tolerating the redirect chain tearing down the context."""
    for _ in range(tries):
        try:
            return p.evaluate("() => document.body.innerText")
        except Exception:
            p.wait_for_timeout(2_500)
    return ""


def _scc_wait(p, needle, tries=18):
    """Wait for real content. The SPA renders its nav shell ~30s early, so a
    text-length check returns long before the page is usable."""
    for _ in range(tries):
        if needle.lower() in _scc_text(p).lower():
            return True
        p.wait_for_timeout(5_000)
    return False


def _scc_dismiss_toasts(p) -> int:
    """Close Cloud Control notification toasts. Returns how many were closed.

    Since SCC is reached through Cloud Control (2026-10-26), its frame shows a
    "Navigation could not be updated." toast at the top right. It sits exactly
    over Secure Access's "Configuration management" button, so a coordinate
    click lands on the toast and nothing happens (all PODs, 2026-11-30).
    """
    try:
        return int(p.evaluate("""() => {
            let n = 0;
            for (const b of document.querySelectorAll('button')) {
                const lbl = ((b.getAttribute('aria-label') || '') + ' '
                             + (b.innerText || '')).trim().toLowerCase();
                if (lbl === 'dismiss' && b.getClientRects().length) { b.click(); n++; }
            }
            return n;
        }""") or 0)
    except Exception as e:  # page mid-navigation: nothing to dismiss
        print(f"  [scc] toast dismiss skipped ({type(e).__name__})")
        return 0


def _scc_click(p, text, exact=True):
    """Locate by visible text, then click with a REAL mouse event.

    SCC is React and ignores JS element.click() (documented in CLAUDE.md), so
    everything here goes through coordinates + page.mouse.click().

    Before clicking, checks that the target is the TOP element at that point.
    If something covers it (a toast), dismisses toasts and tries again; if it
    is still covered, returns False rather than clicking the overlay and
    reporting success.
    """
    js = f"""() => {{
        const want = {text!r}.toLowerCase();
        const els = Array.from(document.querySelectorAll(
            'button,a,[role=button],[role=tab],[role=option],[role=radio],label,div,span,li'));
        const hit = els.filter(e => {{
            const t = (e.innerText||'').trim().toLowerCase();
            if (!t || t.length > 400) return false;
            return {str(exact).lower()} ? t === want : t.includes(want);
        }}).filter(e => e.getClientRects().length)
          .sort((a,b) => (a.innerText||'').length - (b.innerText||'').length)[0];
        if (!hit) return null;
        hit.scrollIntoView({{block:'center'}});
        const r = hit.getBoundingClientRect();
        const x = r.x + r.width/2, y = r.y + r.height/2;
        const top = document.elementFromPoint(x, y);
        const clear = !!top && (top === hit || hit.contains(top) || top.contains(hit));
        return {{x, y, clear}};
    }}"""
    box = None
    for attempt in range(2):
        box = p.evaluate(js)
        if not box:
            return False
        if box.get("clear"):
            break
        _scc_dismiss_toasts(p)
        p.wait_for_timeout(1_500)
    else:
        print(f"  [scc] {text!r} is covered by another element — not clicking")
        return False
    p.mouse.click(box["x"], box["y"])
    p.wait_for_timeout(6_000)
    return True


# Text only the Secure Access Configuration management page carries. The Users
# page's help sentence now reads "go to Configuration management > Integrate
# directories", so neither of those phrases proves which page rendered.
_SA_CFG_MARKER = "Select how you want to connect users"


def _scc_has_control(p, text) -> bool:
    """Is there a visible clickable element whose OWN text is exactly `text`?

    Unlike a body-text search, this does not match the phrase inside a
    sentence (e.g. the Users page's help text).
    """
    try:
        return bool(p.evaluate(f"""() => {{
            const want = {text!r}.toLowerCase();
            return Array.from(document.querySelectorAll(
                'button,a,[role=button],[role=tab]')).some(e =>
                e.getClientRects().length &&
                (e.innerText||'').trim().toLowerCase() === want);
        }}"""))
    except Exception as e:
        print(f"  [scc] control check failed ({type(e).__name__})")
        return False


def _sa_open_config_management(t, tries=12) -> bool:
    """From the Users, Groups, and Endpoint Devices page, open Configuration
    management and confirm it rendered (its own marker plus the Directories
    card's "Integrate directories" control). False means unknown, not absent.
    """
    for _ in range(tries):
        if _scc_has_control(t, "Configuration management"):
            break
        t.wait_for_timeout(5_000)
    else:
        return False
    _scc_dismiss_toasts(t)
    if not _scc_click(t, "Configuration management"):
        return False
    for _ in range(tries):
        if (_SA_CFG_MARKER.lower() in (_scc_text(t) or "").lower()
                and _scc_has_control(t, "Integrate directories")):
            return True
        t.wait_for_timeout(5_000)
    return False


def _scim_token_valid(token: str, log=None) -> tuple[bool, str]:
    """Is this SCIM token actually accepted by Secure Access?

    PRESENCE IS NOT VALIDITY. sa_scim_token is per-ORG and survives in
    org_credentials after the dCloud session that issued it has ended. The
    generation step used to short-circuit on "a token exists", so a dead token
    was handed to scim_push, which got 401, and sso_test then failed with "no
    provisioned users in Secure Access to test with" — three Duo steps failing
    on one stale string, none of them naming the real cause.

    Only a definite 401/403 counts as invalid. A network error means we do not
    know, and regenerating on "unknown" would litter Secure Access with a new
    directory on every transient failure.
    """
    _log = log or (lambda m: None)
    if not token:
        return False, "empty"
    try:
        r = requests.get("https://api.sse.cisco.com/identity/v2/scim/Users",
                         headers={"Authorization": f"Bearer {token}"}, timeout=20)
    except Exception as e:
        _log(f"SCIM token probe could not reach Secure Access ({type(e).__name__}) "
             "— keeping the stored token")
        return True, "probe unreachable"
    if r.status_code in (401, 403):
        return False, f"rejected with {r.status_code}"
    if r.ok:
        return True, "accepted"
    _log(f"SCIM token probe returned {r.status_code} — keeping the stored token")
    return True, f"inconclusive {r.status_code}"


def sa_generate_scim_token_ui(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Generate the Secure Access SCIM token for this pod's org, unattended.

    There is no API for this. Secure Access exposes no SCIM or provisioning
    scope at all (the API-key catalogue is Admin/Deployments/Investigate/
    Policies/Reports — 92 scopes, none of them provisioning), so
    /identity/v2/organizations/{org}/scim/token always returns 403 no matter
    how the key is built. The UI wizard is the only source.

    The token is displayed once and never shown again — but it is rendered as
    an input value, so it can be read straight out of the DOM. No clipboard,
    no operator. That is what makes this automatable per-pod, which matters
    because every pod gets a brand new org.
    """
    import re as _re
    import sqlite3 as _sq
    import time as _t

    from playwright.sync_api import sync_playwright

    _log = log or (lambda s: print(f"  [sa-scim] {s}"))

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        org_num = m.group(1)
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (org_num,)).fetchone() or {})
        oc = _oc_for(pod_id, oc)

    # Prefer the LIVE session's iDAC URL over the stored one, same as every
    # other caller of _scc_open_session — org_credentials.idac_url is a cache
    # that goes stale across dCloud session resets/rotations. This function
    # was the one holdout still reading it directly, and it opened a session
    # so reduced (ThousandEyes/AWS only, no SCC/Duo/Webex cards) that the iDAC
    # candidate search below always failed — misdiagnosed at first as a
    # rendering timing/lazy-load issue before the actual URL was compared
    # against a fresh read (2026-09-27).
    idac = read_idac_url_from_session(pod_id, log=_log) or (oc.get("idac_url") or "").strip()
    sa_org = (oc.get("sa_org_id") or "").strip()
    if not idac:
        return False, "no stored idac_url — cannot open an SCC session"
    if not sa_org:
        return False, f"org {org_num} has no sa_org_id"
    # No presence check here on purpose. This function GENERATES; whether a
    # stored token is still good is the caller's decision, and the sole caller
    # (step_saml_scim_config) now validates and clears it first. The old
    # "already present — nothing to do" short-circuit lived here and is exactly
    # where the stale-token bug hid: it made the function a no-op precisely when
    # regeneration was needed, and left a second redundant probe behind once the
    # gate started validating.

    # Unique per run: Secure Access rejects a duplicate directory name, and a
    # pod may already carry one from an earlier attempt.
    name = f"Duo-{int(_t.time()) % 100000}"

    pw = br = None
    try:
        pw = sync_playwright().start()
        br = pw.chromium.launch(headless=True, args=["--no-sandbox"])
        ctx = br.new_context(ignore_https_errors=True,
                             viewport={"width": 1600, "height": 1200})
        t, ent = _scc_open_session(ctx, idac, log=_log)

        t.goto(f"https://security.cisco.com/secure-access/org/{sa_org}"
               f"/connect/users-and-groups?enterpriseId={ent}",
               wait_until="load", timeout=45_000)
        if not _sa_open_config_management(t):
            return False, ("Configuration management page did not open (button "
                           "missing, covered, or the page never rendered)")

        # NB: "Configure" belongs to the SSO authentication card below — the
        # Directories action is "Integrate directories" itself.
        if not _scc_click(t, "Integrate directories"):
            return False, "Integrate directories control not clickable"
        if not _scc_wait(t, "Provisioning Method", tries=12):
            return False, "provisioning wizard did not open"

        _scc_click(t, "Identity provider(IdP)", exact=False)
        t.wait_for_timeout(3_000)
        _scc_click(t, "Next")
        if not _scc_wait(t, "IdP directory name", tries=12):
            return False, "wizard did not reach the directory-name step"

        # "profileName" is the input's id/placeholder, not necessarily its
        # name, and Playwright's locator does not see it — drive it through
        # React's native value setter so React state actually updates.
        set_ok = False
        for _ in range(12):
            got = t.evaluate(f"""() => {{
                const i = Array.from(document.querySelectorAll('input'))
                    .find(x => [x.name, x.id, x.placeholder]
                        .some(v => (v||'').toLowerCase() === 'profilename'));
                if (!i) return false;
                const setter = Object.getOwnPropertyDescriptor(
                    window.HTMLInputElement.prototype, 'value').set;
                setter.call(i, {name!r});
                i.dispatchEvent(new Event('input', {{bubbles: true}}));
                i.dispatchEvent(new Event('change', {{bubbles: true}}));
                return i.value;
            }}""")
            if got:
                set_ok = True
                break
            t.wait_for_timeout(3_000)
        if not set_ok:
            return False, "IdP directory name field never appeared"
        _log(f"directory name: {name}")

        t.wait_for_timeout(2_000)
        _scc_click(t, "Select")           # provider dropdown is closed by default
        t.wait_for_timeout(3_000)
        _scc_click(t, "Duo")
        t.wait_for_timeout(2_000)
        _scc_click(t, "Next")
        if not _scc_wait(t, "Generate Token", tries=12):
            return False, "wizard did not reach the token step"

        _scc_click(t, "Generate Token")
        t.wait_for_timeout(12_000)

        vals = t.evaluate("""() => Array.from(document.querySelectorAll('input,textarea'))
            .map(i => i.value).filter(v => v && v.length > 20)""")
        token = next((v for v in vals if len(v) >= 40 and not v.startswith("http")), "")
        url = next((v for v in vals if v.startswith("http")), "")
        if not token:
            return False, f"token screen reached but no token in the DOM (values={len(vals)})"

        # The provisioning URL is needed verbatim by the Duo application in
        # section 3, so keep it rather than only logging it.
        if not _org_mode(pod_id):
            with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                try:
                    conn.execute("ALTER TABLE org_credentials ADD COLUMN "
                                 "sa_scim_url TEXT DEFAULT ''")
                except Exception:
                    pass
        _scim_url = url or "https://api.sse.cisco.com/identity/v2/scim"
        _oc_save(pod_id, db_path, org_num,
                 "UPDATE org_credentials SET sa_scim_token=?, sa_scim_url=?, "
                 "updated_at=datetime('now') WHERE org_number=?",
                 (token, _scim_url, org_num), sa_scim_token=token, sa_scim_url=_scim_url)
        _log(f"SCIM token stored ({len(token)} chars); provisioning URL {url or 'n/a'}")
        _scc_click(t, "Done")
        return True, f"SCIM token generated for org {org_num} ({len(token)} chars)"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception:
            pass


def duo_sync_now(pod_id: str, db_path: str, log=None, *,
                 admin_page=None, org_creds: dict = None) -> tuple[bool, str]:
    """Run a full AD directory sync by clicking "Sync Now" in the Duo admin UI.

    Duo's Admin API has no working full-sync endpoint here: the documented
    per-user route, POST /admin/v1/users/directorysync/{dkey}/syncuser, returns
    404 for every key on this deployment (the directory key, the connection id,
    and the connector ikey were all tried). The UI action works and imports the
    whole scope in seconds, so drive that instead.

    Requires the sync to have at least one group selected — with no scope Duo
    imports nobody and reports success anyway.
    """
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-sync] {s}"))

    # DUO-SCC mode: same arguments as duo_setup_external_directory.
    if org_creds is not None:
        _api = org_creds.get("admin_api") or {}
        oc = {"duo_ikey": _api.get("ikey", ""), "duo_skey": _api.get("skey", ""),
              "duo_host": _api.get("host", "")}
    else:
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.row_factory = _sq.Row
            pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
            if not pod:
                return False, f"POD {pod_id} not found"
            m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
            if not m:
                return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
            oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                                   (m.group(1),)).fetchone() or {})
    ikey, skey, host_api = (oc.get("duo_ikey", ""), oc.get("duo_skey", ""),
                            oc.get("duo_host", ""))

    def _counts():
        u = len(_duo_request(ikey, skey, host_api, "GET", "/admin/v1/users").get("response", []))
        g = len(_duo_request(ikey, skey, host_api, "GET", "/admin/v1/groups").get("response", []))
        return u, g

    before_u, before_g = _counts()
    _log(f"before sync: users={before_u} groups={before_g}")

    pw = br = None
    try:
        if admin_page is not None:
            page, ctx = admin_page, admin_page.context
        else:
            pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)
        host = page.url.split("/")[2]
        page.goto(f"https://{host}/users/directories?tab=directory-syncs",
                  wait_until="load", timeout=35_000)
        page.wait_for_timeout(4_000)
        href = page.evaluate(r"""() => {
            const a = Array.from(document.querySelectorAll('a'))
                .find(x => /\/users\/directorysync\/[A-Z0-9]{20}$/.test(x.getAttribute('href') || ''));
            return a ? a.getAttribute('href') : '';
        }""")
        if not href:
            return False, ("no directory sync found — run duo_setup_external_directory "
                       "first; " + absent_message("a directory sync row", page))
        page.goto(f"https://{host}{href}", wait_until="load", timeout=35_000)

        # Poll for the button instead of reading the DOM once after a fixed 7s.
        #
        # POD-7 lost this race on 2026-09-14: it re-logged in at 13:09:43, looked
        # 12s later, found nothing and reported the button as unavailable. POD-1
        # and POD-4 ran the identical path at 13 and 12s and both found it. The
        # page simply had not rendered yet under five concurrent Duo browsers,
        # and one read cannot tell "not there" from "not there YET".
        #
        # The three outcomes are also kept apart rather than collapsed into one
        # guess. The old message asked "is the connection healthy?" — a cause it
        # never tested, and which POD-7's own log had contradicted 38s earlier
        # with "connection status: Connected".
        _sync_now_probe = lambda: page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('button'))
                .find(x => /^sync now$/i.test((x.innerText || '').trim()));
            if (!b) return '';
            return b.disabled ? 'disabled' : 'ready';
        }""")
        # wait_for returns on the first TRUTHY probe, and 'disabled' is truthy:
        # polling the raw probe returned on the first read of a button that was
        # only briefly disabled (e.g. the first sync after Complete Setup, PseudoCo-510
        # 2026-12-15) and then reported it as "stayed disabled for 90s". Wait for
        # 'ready' only; tell disabled from absent after the wait.
        _sync_now_ready = lambda: "ready" if _sync_now_probe() == "ready" else ""
        _state = ui_wait.wait_for(page, "the 'Sync Now' button", _sync_now_ready, log=_log)

        if not _state:
            # A skeleton stuck for the whole 90s settle window has resolved on
            # reload before (POD-7, 2026-09-14, under concurrent Duo browsers) —
            # re-polling the same stale DOM for another 90s never helps, so
            # reload once and give the poll a fresh page instead of failing here.
            _log("'Sync Now' still not rendered after 90s — reloading and retrying once")
            try:
                page.reload(wait_until="load", timeout=35_000)
            except Exception as e:
                _log(f"reload failed: {type(e).__name__}: {e}")
            _state = ui_wait.wait_for(page, "the 'Sync Now' button", _sync_now_ready, log=_log)

        if _state != "ready":
            try:
                _state = _sync_now_probe()
            except Exception:
                _state = ""
            if _state == "disabled":
                return False, ("'Sync Now' is present but stayed disabled for "
                               f"{ui_wait.SETTLE_TIMEOUT}s — the directory connection "
                               "is unhealthy or a sync is already running")
            return False, ("'Sync Now' never rendered; " +
                           absent_message("the 'Sync Now' button", page))

        page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('button'))
                .find(x => /^sync now$/i.test((x.innerText || '').trim()));
            if (b) b.click();
        }""")
        _log("clicked Sync Now")
        page.wait_for_timeout(4_000)
        # Some builds confirm in a modal; harmless when absent.
        page.evaluate("""() => {
            const d = document.querySelector('dialog[open], dialog, .cds-modal');
            if (!d) return;
            const b = Array.from(d.querySelectorAll('button'))
                .find(x => /^(sync|sync now|confirm|ok)$/i.test((x.innerText || '').trim()));
            if (b) b.click();
        }""")

        for i in range(6):
            page.wait_for_timeout(10_000)
            u, g = _counts()
            _log(f"+{(i + 1) * 10}s users={u} groups={g}")
            if u > before_u or (u and g):
                return True, f"directory sync complete — {u} users, {g} groups"
        u, g = _counts()
        return (u > 0), f"sync ran but users={u} groups={g} after 60s"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception:
            pass


def duo_setup_external_directory(pod_id: str, db_path: str, log=None, *,
                                 admin_page=None, org_creds: dict = None) -> tuple[bool, str]:
    """Automate lab guide section 2 part 1: the AD External Directory that syncs users.

    This is a DIFFERENT Duo object from the SSO External Authentication Source
    handled by duo_harvest_sso_enrollment(). The guide configures both and they
    look alike, but only this one populates Users/Groups — without it the org
    stays empty and /admin/v1/users/directorysync/{dirkey}/syncuser returns 404.

    Critically, the AD-connection page issues its OWN ikey/skey (exposed only via
    clipboard buttons). They are not the radius Auth Proxy integration's keys —
    building [cloud] from the wrong pair is what leaves the proxy unregistered as
    a directory-sync connector.

    Flow: Users -> External Directories -> Add -> Active Directory -> Add new
    connection -> capture keys -> write [cloud] to AD1 -> restart proxy -> fill
    DC/port/baseDN -> Save -> Test -> groups -> attributes -> Complete Setup.

    DUO-SCC mode (persistent Duo inside a PseudoCo SCC org): pass
    ``admin_page`` (a Duo Admin Panel page already opened through SCC SSO) and
    ``org_creds`` ({"org", "admin_api": {ikey, skey, host}, optional
    "authproxy_sso_cfg"}). Then nothing is read from org_credentials -- that
    row holds session-scoped iDAC-era keys -- no passkey login happens, and any
    [sso] stanza already on AD1 is replaced (it belongs to another Duo org).
    """
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-extdir] {s}"))
    AD_GROUPS = ("IoT", "MAIN", "PROD")
    CFG = r"C:\Program Files\Duo Security Authentication Proxy\conf\authproxy.cfg"

    if org_creds is not None:
        org_num = str(org_creds.get("org", ""))
        _api = org_creds.get("admin_api") or {}
        _oc = {"duo_ikey": _api.get("ikey", ""), "duo_skey": _api.get("skey", ""),
               "duo_host": _api.get("host", "")}
    else:
        _owned = _duo_scc_owner(pod_id, db_path)
        if _owned:
            _log(f"✗ refused: {_owned}")
            return False, f"refused: {_owned}"
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.row_factory = _sq.Row
            pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
            if not pod:
                return False, f"POD {pod_id} not found"
            m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
            if not m:
                return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
            org_num = m.group(1)
            _oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                                    (org_num,)).fetchone() or {})
    oc_ikey = _oc.get("duo_ikey", "")
    oc_skey = _oc.get("duo_skey", "")
    oc_host = _oc.get("duo_host", "")

    pw = br = None
    try:
        if admin_page is not None:
            page, ctx = admin_page, admin_page.context
        else:
            pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)
        host = page.url.split("/")[2]

        # ── Reuse an existing AD connection if one is already present ─────────
        page.goto(f"https://{host}/users/directories?tab=directory-syncs",
                  wait_until="load", timeout=35_000)
        page.wait_for_timeout(4_000)
        conn_href = page.evaluate(r"""() => {
            const a = Array.from(document.querySelectorAll('a'))
                .find(x => /\/users\/directories\/ad-connection\//.test(x.getAttribute('href') || ''));
            return a ? a.getAttribute('href') : '';
        }""")

        if conn_href:
            _log(f"reusing AD connection {conn_href.rsplit('/', 1)[-1][:24]}")
            page.goto(f"https://{host}{conn_href}", wait_until="load", timeout=35_000)
        else:
            _log("creating a new AD directory sync")
            page.goto(f"https://{host}/users/directorysync/new/ad",
                      wait_until="load", timeout=35_000)
            page.wait_for_timeout(4_000)
            # Radio 1 = "Add new connection"; Continue is inert until one is picked.
            page.evaluate("""() => {
                const rs = document.querySelectorAll('input[type=radio]');
                if (rs[1]) rs[1].click();
            }""")
            page.wait_for_timeout(2_000)
            page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('button'))
                    .find(x => /^continue$/i.test((x.innerText || '').trim()));
                if (b) b.click();
            }""")
            page.wait_for_timeout(9_000)
        if "/ad-connection/" not in page.url:
            return False, f"did not reach an AD connection page ({page.url[-60:]})"
        conn_url = page.url
        _log(f"connection page: {conn_url.split('/')[-1][:44]}")

        # ── Capture this connection's own credentials ─────────────────────────
        # A freshly-created connection renders its keys and an editable form. An
        # already-saved one renders read-only: the keys hide behind "Show
        # details" and the DC/port/baseDN inputs do not exist until "Edit" is
        # clicked. Handle both layouts.
        page.wait_for_timeout(3_000)
        revealed = page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('button,a'))
                .find(x => /^show details$/i.test((x.innerText || '').trim()));
            if (b) { b.click(); return true; }
            return false;
        }""")
        if revealed:
            _log("expanded 'Show details' to reveal connection keys")
            page.wait_for_timeout(3_000)

        # The secret key's Copy button can render after the ikey/host ones: on
        # POD-10 (2026-11-09) a fresh connection gave ikey+host but no skey, the
        # proxy never registered, 'Sync Now' never rendered and no users came
        # in. Re-capture a few times, reloading the page before the last try.
        ikey = apih = skey = ""
        for _try in range(3):
            vals = _pw_capture_copy_buttons(page)
            ikey = next((v for v in vals if _re.fullmatch(r"DI[A-Z0-9]{18}", v)), "")
            apih = next((v for v in vals if "duosecurity.com" in v), "")
            skey = next((v for v in vals if len(v) == 40 and v != ikey), "")
            if ikey and skey and apih:
                break
            _log(f"directory-sync keys incomplete (ikey={bool(ikey)} skey={len(skey)} "
                 f"host={bool(apih)}) — retrying capture ({_try + 1}/3)")
            if _try == 1:
                page.goto(conn_url, wait_until="load", timeout=35_000)
                page.wait_for_timeout(3_000)
                page.evaluate("""() => {
                    const b = Array.from(document.querySelectorAll('button,a'))
                        .find(x => /^show details$/i.test((x.innerText || '').trim()));
                    if (b) b.click();
                }""")
            page.wait_for_timeout(4_000)
        if not (ikey and skey and apih):
            return False, (f"could not capture directory-sync credentials "
                           f"(ikey={bool(ikey)} skey={len(skey)} host={bool(apih)})")
        _log(f"directory-sync ikey={_mask_key(ikey)} host={apih}")

        # ── Rewrite [cloud] on AD1 with THESE keys, then restart the proxy ────
        ws = _winrm_connect_for_pod(pod_id, log=_log)
        try:
            cur = ws.run_ps(f"Get-Content '{CFG}' -Raw").std_out.decode(errors="replace")
            # Plain LDAP bind against AD needs a UPN, not a bare sAMAccountName —
            # a bare "administrator" returns
            # "LDAPInvalidCredentials 80090308 ... AcceptSecurityContext error".
            # Same UPN-bind rule the AD verification code follows.
            upn = (AD_WINRM_USER if "@" in AD_WINRM_USER
                   else f"{AD_WINRM_USER}@corp.pseudoco.com")
            cloud = ("[cloud]\n"
                     f"ikey={ikey}\n"
                     f"skey={skey}\n"
                     f"api_host={apih}\n"
                     f"service_account_username={upn}\n"
                     f"service_account_password={AD_WINRM_PASS}\n")
            # Replace any existing [cloud] stanza instead of appending a second.
            rest = _re.sub(r"\[cloud\].*?(?=^\[|\Z)", "", cur, flags=_re.S | _re.M).strip()
            # Preserve the SSO stanza — the enrollment step needs its rikey, and
            # an earlier merge dropped it.
            if org_creds is not None:
                rest = _re.sub(r"\[sso\].*?(?=^\[|\Z)", "", rest,
                               flags=_re.S | _re.M).strip()
                sso = (org_creds.get("authproxy_sso_cfg") or "").strip()
                if sso:
                    rest = (rest + "\n\n" + sso).strip()
                    _log("[sso] stanza taken from the org's stored config")
            elif "[sso]" not in rest:
                with contextlib.closing(_sq.connect(db_path)) as c2, c2:
                    c2.row_factory = _sq.Row
                    row = c2.execute("SELECT authproxy_sso_cfg FROM org_credentials "
                                     "WHERE org_number=?", (org_num,)).fetchone()
                sso = (row["authproxy_sso_cfg"] or "").strip() if row else ""
                if sso:
                    rest = (rest + "\n\n" + sso).strip()
                    _log("restored [sso] stanza from org_credentials")
            merged = cloud + ("\n" + rest + "\n" if rest else "")
            # Drop any [ad_client] carried in from an older stored config — the
            # guide's file is [cloud] + [sso] only (ISE serves RADIUS here).
            merged = _re.sub(r"^\[ad_client\][^\[]*", "", merged, flags=_re.M)
            # [cloud] binds with the UPN form.
            merged = _re.sub(r"^service_account_username=(?!.*@)(.+)$",
                             lambda m: f"service_account_username={m.group(1)}@corp.pseudoco.com",
                             merged, flags=_re.M)
            ok, msg = _winrm_put_bytes(ws, merged.encode("utf-8"), CFG, log=_log)
            if not ok:
                return False, f"authproxy.cfg write failed: {msg}"
            r = ws.run_ps("Restart-Service DuoAuthProxy -Force; Start-Sleep -Seconds 10;"
                          "(Get-Service DuoAuthProxy).Status")
            _log(f"DuoAuthProxy: {r.std_out.decode(errors='replace').strip()}")
        finally:
            if hasattr(ws, "close"):
                ws.close()

        # ── Fill the directory configuration and save ─────────────────────────
        # Re-navigate: the proxy restart can leave the cached form detached.
        page.goto(conn_url, wait_until="load", timeout=35_000)
        page.wait_for_timeout(6_000)

        # A saved connection is read-only until "Edit" is clicked — the inputs
        # are not merely disabled, they are absent, so fill() times out waiting
        # for a selector that will never appear.
        if not page.locator('input[name="servers.0.host"]').count():
            clicked = page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('button,a'))
                    .find(x => /^edit$/i.test((x.innerText || '').trim()));
                if (b) { b.click(); return true; }
                return false;
            }""")
            _log(f"form was read-only; clicked Edit: {clicked}")
            page.wait_for_timeout(5_000)

        try:
            page.fill('input[name="servers.0.host"]', AD_DC_IP, timeout=20_000)
            page.fill('input[name="servers.0.port"]', "389", timeout=10_000)
            page.fill('input[name="baseDn"]', "DC=corp,DC=pseudoco,DC=com", timeout=10_000)
            _log(f"directory config filled ({AD_DC_IP}:389, DC=corp,DC=pseudoco,DC=com)")
        except Exception as e:
            return False, (f"could not fill directory configuration ({type(e).__name__}) — "
                           f"inputs present: {page.locator('input:not([type=hidden])').count()}")
        page.evaluate("""() => {
            document.querySelectorAll('input[type=radio]').forEach(r => {
                const lab = (r.closest('label')?.innerText ||
                    document.querySelector('label[for="'+r.id+'"]')?.innerText || '').trim();
                if (r.name === 'authType' && /^plain/i.test(lab) && !r.checked) r.click();
                if (r.name === 'transportType' && /^clear/i.test(lab) && !r.checked) r.click();
            });
        }""")
        page.evaluate("""() => {const b=Array.from(document.querySelectorAll('button'))
            .find(x=>/^save$/i.test((x.innerText||'').trim())); if(b)b.click();}""")
        page.wait_for_timeout(8_000)
        page.evaluate("""() => {const b=Array.from(document.querySelectorAll('button'))
            .find(x=>/^test connection$/i.test((x.innerText||'').trim())); if(b)b.click();}""")
        page.wait_for_timeout(15_000)

        body = page.evaluate("() => document.body.innerText")
        connected = "Not connected" not in body and "Connected" in body
        _log(f"connection status: {'Connected' if connected else 'Not connected'}")
        if not connected:
            return False, (f"AD connection configured (ikey={_mask_key(ikey)}) but status is "
                           f"NOT connected — check the proxy log on AD1 for an LDAP "
                           f"bind failure")

        # ── Groups + attributes + Complete Setup on the sync itself ───────────
        # Without at least one group the sync has no scope and imports nobody.
        dirkey = ""
        page.goto(f"https://{host}/users/directories?tab=directory-syncs",
                  wait_until="load", timeout=35_000)
        page.wait_for_timeout(4_000)
        done, picked = "not reached", {}   # set below; reported even when no sync link is found
        href = page.evaluate(r"""() => {
            const a = Array.from(document.querySelectorAll('a'))
                .find(x => /\/users\/directorysync\/[A-Z0-9]{20}$/.test(x.getAttribute('href') || ''));
            return a ? a.getAttribute('href') : '';
        }""")
        if href:
            dirkey = href.rsplit("/", 1)[-1]
            page.goto(f"https://{host}{href}", wait_until="load", timeout=35_000)
            page.wait_for_timeout(6_000)
            _log(f"sync page: {_mask_key(dirkey)}")

            # Do NOT shortcut on org-wide group existence (checking
            # /admin/v1/groups for names like "IoT ...") — that endpoint lists
            # every group in the ORG, not this connector's own selection, and
            # Duo orgs get reused across sessions. On POD-10 (org 517,
            # 2026-09-18) leftover "IoT/MAIN/PROD" groups from an earlier
            # connector's completed sync satisfied this check, so the code
            # skipped the picker + Complete Setup entirely on a brand-new,
            # never-synced connector. That connector was left permanently
            # `paused` mid-wizard — Duo only shows "Sync Now" after Complete
            # Setup, never after the fact — and every later ad_sync attempt
            # failed hunting for a button that could not exist. The per-group
            # chip check just below is authoritative because it reads THIS
            # connector's own page, so always run it instead of trusting the
            # org-wide list.

            # The picker is a dropdown, not a checkbox list, and Duo's newer
            # components ignore JS element.click() — the previous version opened
            # nothing, looked for checkboxes that do not exist, and did it all in
            # a single evaluate with no time for options to render. Use real
            # mouse events with waits between each step.
            picked_names = []
            # Re-navigate rather than reusing the render we arrived on. Coming
            # here from the connection edit leaves a partially-mounted form
            # whose only text input is directory_key; a direct load renders the
            # picker and attribute fields reliably.
            page.goto(f"https://{host}/users/directorysync/{dirkey}",
                      wait_until="load", timeout=40_000)
            page.wait_for_timeout(9_000)
            # The sync page mounts progressively: for a while the only text
            # input is directory_key, and the group picker plus the attribute
            # fields do not exist yet. Wait for a late-rendering field before
            # touching the picker, or every lookup silently finds nothing.
            # Wait for the PICKER ITSELF, not a nearby field. Waiting on
            # username_attribute passed while the picker was still absent, so
            # every lookup found nothing. The picker is the unnamed, empty,
            # visible text input; the selection ultimately lands in the hidden
            # input named "groups".
            #
            # Match on the .type PROPERTY, never the CSS selector
            # input[type=text]: Duo renders these inputs with no type attribute
            # at all, so the attribute selector matches zero elements while
            # .type still reads "text". That is what made this report
            # "group picker input never rendered" and "visible text inputs = []"
            # on a page that plainly had four of them.
            for _ in range(20):
                page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                page.wait_for_timeout(3_000)
                if page.evaluate("""() => Array.from(document.querySelectorAll('input')).filter(x => x.type === 'text')
                        .some(i => !i.name && !i.id && !i.value && i.getClientRects().length)"""):
                    break
            else:
                _log("WARN: group picker input never rendered")
            # The picker is an UNNAMED text input beside the selected-group
            # chips. Its label ("Select AD groups") disappears once any chip
            # exists, so identify it by exclusion instead. Type the group name,
            # then mouse-click the matching option.
            # Drive this the way the Secure Access app picker is driven:
            # clicking the picker with NO text lists the groups not yet
            # selected, and each option is a plain visible leaf. Typing was
            # fragile here — Playwright's locator click on the picker times
            # out because the input is not actionable by its own bounds — so
            # use mouse coordinates throughout and never type.
            KNOWN_INPUTS = ("global-search-input", "directory_key",
                            "username_attribute", "realname_attribute",
                            "email_attribute")
            opened = False
            for want in AD_GROUPS:
                # Newer Duo pages (SCC-enabled Duo, PseudoCo-510 2026-12-15) render the
                # chip as <span class="Select-value-label" aria-selected="true">IoT
                # <span class="Select-aria-only">&nbsp;</span></span>: not a leaf and
                # no "×" in it, so the leaf test alone never saw it.
                already = page.evaluate("""(w) => {
                    const t = w.toLowerCase();
                    const norm = s => (s || '').replace(/\u00a0/g, ' ').trim().toLowerCase();
                    return Array.from(document.querySelectorAll('*'))
                        .some(e => e.children.length === 0 &&
                              (e.textContent||'').trim().toLowerCase() === '×' + t) ||
                        Array.from(document.querySelectorAll('.Select-value-label[aria-selected="true"]'))
                        .some(e => norm(e.textContent) === t);
                }""", want)
                if already:
                    picked_names.append(want)
                    _log(f"  group {want!r} already selected")
                    continue

                box = page.evaluate("""(known) => {
                    // The picker carries no name and no id. Match on the .type
                    // PROPERTY — Duo omits the type attribute, so
                    // input[type=text] matches nothing at all here.
                    const i = Array.from(document.querySelectorAll('input'))
                        .filter(x => x.type === 'text' && x.getClientRects().length)
                        .find(x => !known.includes(x.name) && !known.includes(x.id) &&
                                   !x.name && !x.id);
                    if (!i) return null;
                    i.scrollIntoView({block:'center'});
                    const r = i.getBoundingClientRect();
                    return {x: r.x + r.width/2, y: r.y + r.height/2};
                }""", list(KNOWN_INPUTS))
                if not box:
                    _log(f"  group picker input not present for {want!r}")
                    continue
                opened = True
                page.mouse.click(box["x"], box["y"])
                page.wait_for_timeout(4_000)

                hit = page.evaluate("""(w) => {
                    const t = w.toLowerCase();
                    const e = Array.from(document.querySelectorAll('*'))
                        .filter(x => x.getClientRects().length && x.children.length === 0 &&
                                     !x.closest('nav') && !x.closest('header') &&
                                     !x.closest('.cds-nav'))
                        .filter(x => (x.innerText||'').trim().toLowerCase() === t ||
                                     (x.innerText||'').trim().toLowerCase()
                                         .startsWith(t + ' '))
                        .sort((a,b) => (a.innerText||'').length - (b.innerText||'').length)[0];
                    if (!e) return null;
                    e.scrollIntoView({block:'center'});
                    const r = e.getBoundingClientRect();
                    return {x: r.x + r.width/2, y: r.y + r.height/2,
                            txt: (e.innerText||'').trim().slice(0,30)};
                }""", want)
                if hit:
                    page.mouse.click(hit["x"], hit["y"])
                    picked_names.append(hit["txt"])
                    _log(f"  selected group {hit['txt']!r}")
                    page.wait_for_timeout(3_000)
                else:
                    _log(f"  group {want!r} not offered by the picker")

            # Selecting a group only stages it — without an explicit Save the
            # chips vanish on reload and the sync keeps its old scope. This is
            # why a run that visibly selected IoT still imported nothing until
            # Save was pressed by hand.
            if picked_names:
                saved = _duo_mclick(page, text="Save")
                page.wait_for_timeout(6_000)
                # Confirm against the API rather than trusting the click.
                try:
                    gs = _duo_request(oc_ikey, oc_skey, oc_host, "GET",
                                      "/admin/v1/groups").get("response", [])
                    live = [g.get("name", "") for g in gs
                            if any(g.get("name", "").lower().startswith(w.lower())
                                   for w in AD_GROUPS)]
                    _log(f"Save clicked={saved}; groups now in Duo: {live}")
                    picked_names = live or picked_names
                except Exception as e:
                    _log(f"could not verify groups after Save: {type(e).__name__}")
            picked = {"opened": opened, "picked": picked_names}
            if not picked_names:
                # Leave a trace of what WAS on screen, so a failure here is
                # diagnosable instead of just "NONE".
                _log("picker offered: " + str(page.evaluate(
                    """() => Array.from(document.querySelectorAll('li,[role=option],.cds-menu-item'))
                       .filter(e => e.getClientRects().length)
                       .map(e => (e.innerText||'').trim()).filter(Boolean).slice(0,12)""")))
            page.wait_for_timeout(3_000)

            # Guide: First Name -> givenname, Last Name -> sn.
            attrs = page.evaluate("""() => {
                const set = (name, val) => {
                    const i = document.querySelector('input[name="'+name+'"]');
                    if (i && !i.value) { i.value = val;
                        i.dispatchEvent(new Event('input', {bubbles:true}));
                        i.dispatchEvent(new Event('change', {bubbles:true}));
                        return name+'='+val; }
                    return i ? name+'(kept '+i.value+')' : name+'(absent)';
                };
                return [set('username_attribute','samaccountname'),
                        set('email_attribute','mail'),
                        set('realname_attribute','displayname')];
            }""")
            _log(f"attributes: {attrs}")

            done = page.evaluate("""() => {
                const b = Array.from(document.querySelectorAll('button'))
                    .find(x => /^complete setup$/i.test((x.innerText || '').trim()));
                if (b && !b.disabled) { b.click(); return 'clicked'; }
                return b ? 'disabled' : 'absent';
            }""")
            _log(f"Complete Setup: {done}")
            page.wait_for_timeout(10_000)
            # Complete Setup exists only during the first-run wizard; Duo shows
            # "Sync Now" only after it. Absent + Sync Now present = completed earlier
            # (a reused connector).
            if done == "absent" and page.evaluate("""() => Array.from(document.querySelectorAll('button'))
                    .some(x => /^sync now$/i.test((x.innerText || '').trim()))"""):
                done = "already complete"

        # Report what actually happened. Claiming the groups were selected when
        # the picker matched nothing would repeat the ad_sync false-green bug:
        # the connection can be healthy while the sync still has no scope, and
        # Complete Setup stays disabled until at least one group is chosen.
        groups_ok = bool(picked.get("picked")) if href else False
        detail = (f"AD directory sync Connected (ikey={_mask_key(ikey)}, "
                  f"dc={AD_DC_IP}, dirkey={_mask_key(dirkey)})")
        if groups_ok and done in ("clicked", "already complete"):
            return True, (f"{detail} — groups {picked['picked']} selected, setup "
                          f"{'completed' if done == 'clicked' else 'already complete'}")
        return False, (f"{detail} — but NO groups selected (picker matched none) and "
                       f"Complete Setup is {done}; the sync has no scope so no users "
                       f"will import. Add {'/'.join(AD_GROUPS)} in the Duo UI.")
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception:
            pass


def duo_is_duplicate_resource(exc: Exception) -> bool:
    """Is this Duo error a 40003 'Duplicate resource'?

    The marker is in the RESPONSE BODY, not the exception message. requests
    raises only "400 Client Error: Bad Request for url: ...", while Duo's body
    carries {"code": 40003, "message": "Duplicate resource", "stat": "FAIL"}.
    A first attempt at this matched str(exc) alone, so it never fired and the
    duplicate-serial retry looked broken while reporting a bare 400.

    Deliberately tolerant: some callers raise with the body already interpolated
    into the message, and .response may be missing or unreadable.
    """
    body = ""
    resp = getattr(exc, "response", None)
    if resp is not None:
        try:
            body = resp.text or ""
        except Exception:
            body = ""
    hay = f"{exc} {body}"
    return "40003" in hay or "Duplicate resource" in hay


def duo_unique_serial(serial: str) -> str:
    """Append a short time-based suffix so a reused serial stops colliding.

    Same shape as the cdFMC instance-name fix. The serial is only a label, so
    uniqueness costs nothing and the alternative is no second factor at all —
    which also takes out the student login page, since that needs the secret.
    """
    import time as _t
    return f"{serial}-{int(_t.time()) % 10000:04d}"


def duo_provision_admin_totp(pod_id: str, db_path: str, serial: str = "",
                             log=None) -> tuple[bool, str]:
    """Give the org's Duo admin a TOTP hardware token, and keep the secret.

    This is how a *human* logs into the Duo Admin Panel from Jumphost1 with no
    phone and no TPM:

      email -> password -> "Hardware token" -> 6-digit code

    Windows Hello is not an option on the pod jump hosts (VMs with no TPM), and
    Duo Push needs a phone. A TOTP token is the only phone-free second factor
    Duo offers whose secret we control, which means the dashboard can render the
    current code directly — the proctor needs no authenticator app at all.

    Duo expects the secret as a hex string; base32 is rejected with HTTP 400.
    Codes are plain TOTP-SHA1-6 over the *decoded* bytes (30s step).
    """
    import base64 as _b64
    import os as _os
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-totp] {s}"))
    duo_ensure_table(db_path)

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        org_num = m.group(1)
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (org_num,)).fetchone() or {})

    ikey, skey, host = (oc.get("duo_ikey", "").strip(),
                        oc.get("duo_skey", "").strip(),
                        oc.get("duo_host", "").strip())
    email = oc.get("duo_admin_email", "").strip()
    if not (ikey and skey and host):
        return False, "no Admin API credentials — run duo_passkey_bootstrap first"
    if not email:
        return False, "duo_admin_email not set — run duo_passkey_bootstrap first"

    raw = _os.urandom(20)
    secret_hex = raw.hex()
    secret_b32 = _b64.b32encode(raw).decode()
    serial = serial or f"POD{org_num}-PROCTOR"

    def _create(_serial):
        # Retry a timeout here rather than losing the token to one slow call.
        #
        # POD-1 on 2026-09-14 failed with "Read timed out. (read timeout=20)" on
        # this POST. bootstrap treats that as non-fatal and moves on, so the org
        # ended the run with duo_admin_totp_secret empty and no student login
        # page, and the only report of it came 11 steps later from verify.
        #
        # Retrying a POST is normally ambiguous — a read timeout cannot tell you
        # whether the token was created. It is safe specifically here because a
        # token that did land makes the retry fail with Duo 40003 "Duplicate
        # resource", which the caller below already handles by taking a unique
        # serial. Worst case we label the token differently; the serial is only
        # a label. Do not copy this retry to POSTs without that property.
        _last = None
        for _attempt in range(3):
            try:
                return _duo_request(ikey, skey, host, "POST", "/admin/v1/tokens",
                                    params={"type": "t6", "serial": _serial,
                                            "secret": secret_hex},
                                    timeout=40).get("response", {})
            except requests.exceptions.Timeout as _te:
                _last = _te
                _log(f"token POST timed out (attempt {_attempt + 1}/3) — retrying")
                time.sleep(3)
        raise _last

    try:
        try:
            tok = _create(serial)
        except Exception as _dup:
            # Duo 40003 "Duplicate resource": a token with this serial already
            # exists. The serial is derived from the org number alone, and the
            # SCC org is REUSED across lab sessions, so the second session on any
            # org hits this — POD-5 landed on org 524 on 2026-09-02 and failed
            # against a token left by an earlier session.
            #
            # We cannot clean it up: GET /admin/v1/tokens returns 0 tokens to
            # this Admin API application even while the POST is rejected as a
            # duplicate, so the conflicting token is invisible to us. Take a
            # unique serial instead — it is only a label, and the alternative is
            # no second factor at all, which also takes out the student login
            # page that depends on the secret.
            if not duo_is_duplicate_resource(_dup):
                raise
            serial = duo_unique_serial(serial)
            _log(f"serial already in use in this org — retrying as {serial!r}")
            tok = _create(serial)
        token_id = tok.get("token_id")
        if not token_id:
            return False, f"token creation returned no token_id: {tok}"
        _log(f"created TOTP token {token_id} (serial={serial})")

        admin_id = _duo_get_admin_id(ikey, skey, host, email, log=_log)
        _duo_request(ikey, skey, host, "POST", f"/admin/v1/admins/{admin_id}",
                     params={"token_id": token_id})

        # Confirm the binding from the token side — the admin PATCH returns 200
        # even when nothing was linked.
        back = _duo_request(ikey, skey, host, "GET",
                            f"/admin/v1/tokens/{token_id}").get("response", {})
        bound = [a.get("email") for a in back.get("admins", [])]
        if email not in bound:
            return False, f"token {token_id} created but not bound to {email}"
        _log(f"token bound to {email}")
    except Exception as e:
        return False, f"token provisioning failed: {e}"

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.execute(
            "UPDATE org_credentials SET duo_admin_totp_secret=?, "
            "updated_at=datetime('now') WHERE org_number=?",
            (secret_b32, org_num),
        )
    return True, (f"TOTP token {serial} bound to {email} — "
                  f"current code {_totp_generate(secret_b32)}")


_TOTP_PAGE_HTML = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>Duo Admin Login - __POD__</title>
<style>
 body{font-family:"Segoe UI",Arial,sans-serif;background:#0d1117;color:#cdd6e0;
      margin:0;display:flex;align-items:center;justify-content:center;height:100vh}
 .card{background:#141b24;border:1px solid #1c2733;border-radius:10px;padding:28px 34px;min-width:430px}
 h1{font-size:17px;margin:0 0 4px;color:#02c8ff}
 .sub{font-size:12px;color:#8899aa;margin-bottom:18px}
 .row{display:grid;grid-template-columns:82px 1fr;gap:6px 12px;font-size:13px;margin-bottom:6px;align-items:center}
 .lbl{color:#8899aa}
 .val{font-family:Consolas,monospace;color:#cdd6e0;word-break:break-all}
 .codebox{margin-top:20px;padding:16px;background:#0d1117;border:1px solid #1c2733;border-radius:8px;text-align:center}
 #code{font-family:Consolas,monospace;font-size:44px;font-weight:700;letter-spacing:9px;color:#00e68a}
 #code.warn{color:#ffb74d}
 #secs{font-size:12px;color:#8899aa;margin-top:6px}
 button{margin-top:14px;background:#02c8ff;color:#000;border:0;padding:9px 22px;
        border-radius:5px;font-size:14px;font-weight:600;cursor:pointer}
 button:active{transform:translateY(1px)}
 .hint{margin-top:16px;font-size:12px;color:#8899aa;line-height:1.5}
 a{color:#02c8ff}
</style></head><body><div class="card">
 <h1>Duo Admin Panel Login</h1>
 <div class="sub">__POD__ &mdash; no phone required</div>
 <div class="row"><span class="lbl">URL</span><span class="val"><a href="__URL__" target="_blank">__URL__</a></span></div>
 <div class="row"><span class="lbl">Email</span><span class="val">__EMAIL__</span></div>
 <div class="row"><span class="lbl">Password</span><span class="val">__PASSWORD__</span></div>
 <div class="codebox">
   <div id="code">------</div>
   <div id="secs">&nbsp;</div>
   <button id="copy">Copy passcode</button>
 </div>
 <div class="hint">At the Duo prompt choose <b>Hardware token</b>, then paste this passcode.
   It changes every 30 seconds &mdash; if it expires, just copy the new one.</div>
</div>
<script>
var SECRET = "__SECRET__";             // base32 (var, not const — ES5 only)
// SHA-1 / HMAC are implemented inline on purpose. crypto.subtle is only exposed
// in a "secure context" and Chrome restricts it for some file:// origins, which
// left the page stuck on "------" with no error. Plain JS works everywhere.
function sha1(bytes){
  var ml=bytes.length*8;
  var buf=new Uint8Array(((bytes.length+9+63)>>6)<<6);
  buf.set(bytes); buf[bytes.length]=0x80;
  var dv=new DataView(buf.buffer);
  dv.setUint32(buf.length-8,Math.floor(ml/4294967296));
  dv.setUint32(buf.length-4,ml>>>0);
  var h0=0x67452301,h1=0xEFCDAB89,h2=0x98BADCFE,h3=0x10325476,h4=0xC3D2E1F0;
  var w=new Uint32Array(80),i,j,a,b,c,d,e,f,k,t,n;
  for(i=0;i<buf.length;i+=64){
    for(j=0;j<16;j++){ w[j]=dv.getUint32(i+j*4); }
    for(j=16;j<80;j++){ n=w[j-3]^w[j-8]^w[j-14]^w[j-16]; w[j]=(n<<1)|(n>>>31); }
    a=h0;b=h1;c=h2;d=h3;e=h4;
    for(j=0;j<80;j++){
      if(j<20){f=(b&c)|((~b)&d);k=0x5A827999;}
      else if(j<40){f=b^c^d;k=0x6ED9EBA1;}
      else if(j<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDC;}
      else{f=b^c^d;k=0xCA62C1D6;}
      t=(((a<<5)|(a>>>27))+f+e+k+w[j])>>>0;
      e=d;d=c;c=((b<<30)|(b>>>2))>>>0;b=a;a=t;
    }
    h0=(h0+a)>>>0;h1=(h1+b)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;h4=(h4+e)>>>0;
  }
  var out=new Uint8Array(20),odv=new DataView(out.buffer);
  odv.setUint32(0,h0);odv.setUint32(4,h1);odv.setUint32(8,h2);odv.setUint32(12,h3);odv.setUint32(16,h4);
  return out;
}
function hmacSha1(key,msg){
  var B=64, k=key.length>B?sha1(key):key, n;
  var pk=new Uint8Array(B); pk.set(k);
  var oi=new Uint8Array(B), ii=new Uint8Array(B);
  for(n=0;n<B;n++){oi[n]=pk[n]^0x5c; ii[n]=pk[n]^0x36;}
  var inner=new Uint8Array(B+msg.length); inner.set(ii); inner.set(msg,B);
  var ih=sha1(inner);
  var outer=new Uint8Array(B+20); outer.set(oi); outer.set(ih,B);
  return sha1(outer);
}
function pad(s,n){s=String(s);while(s.length<n){s="0"+s;}return s;}
function b32(s){s=s.replace(/=+$/,"").toUpperCase();
  var A="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",bits="",i,c,idx;
  for(i=0;i<s.length;i++){c=s.charAt(i);idx=A.indexOf(c);if(idx<0)continue;
    bits+=pad(idx.toString(2),5);}
  var out=[];for(i=0;i+8<=bits.length;i+=8){out.push(parseInt(bits.substr(i,8),2));}
  return new Uint8Array(out);}
function totp(){
  var ctr=Math.floor(Date.now()/1000/30);
  var msg=new Uint8Array(8); var dv=new DataView(msg.buffer);
  dv.setUint32(0,Math.floor(ctr/4294967296)); dv.setUint32(4,ctr>>>0);
  var sig=hmacSha1(b32(SECRET),msg);
  var off=sig[19]&0xf;
  var v=(((sig[off]&0x7f)<<24)|(sig[off+1]<<16)|(sig[off+2]<<8)|sig[off+3])>>>0;
  return pad(v%1000000,6);
}
function tick(){
  var el=document.getElementById("code");
  try{
    el.textContent=totp();
    var left=30-Math.floor(Date.now()/1000)%30;
    document.getElementById("secs").textContent="changes in "+left+"s";
    el.className=left<=5?"warn":"";
  }catch(e){
    // Never fail silently — a blank code with no explanation is unhelpable.
    el.textContent="ERROR";
    el.className="warn";
    document.getElementById("secs").textContent=String(e&&e.message?e.message:e);
  }
}
document.getElementById("copy").onclick=function(){
  var t=document.getElementById("code").textContent.replace(/^\s+|\s+$/g,"");
  var done=function(){
    var b=document.getElementById("copy");b.textContent="Copied!";
    setTimeout(function(){b.textContent="Copy passcode";},1400);
  };
  var fallback=function(){
    var ta=document.createElement("textarea");ta.value=t;document.body.appendChild(ta);
    ta.select();try{document.execCommand("copy");}catch(e){}ta.parentNode.removeChild(ta);done();
  };
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(t).then(done,fallback);
  }else{fallback();}
};
tick();setInterval(tick,1000);
</script></body></html>
"""


def _winrm_put_bytes(sess, data: bytes, dest: str, log=None) -> tuple[bool, str]:
    """Upload bytes to a Windows host over WinRM.

    WinRM caps the command line far below the size of a typical file, so the
    payload is appended to a temp file in base64 chunks and decoded in place.
    """
    import base64 as _b64

    _log = log or (lambda s: None)
    b64 = _b64.b64encode(data).decode()
    tmp = rf"C:\Windows\Temp\_put_{abs(hash(dest)) % 10**8}.b64"
    # powershell -EncodedCommand caps the command line near 8k chars, and WinRM
    # encodes the script as UTF-16 base64, so the usable payload per call is
    # roughly a third of that. 2000 stays well inside it while keeping the
    # number of round trips (and therefore failure opportunities) low.
    CHUNK = 2000

    sess.run_ps(f"Remove-Item '{tmp}' -ErrorAction SilentlyContinue")
    chunks = [b64[i:i + CHUNK] for i in range(0, len(b64), CHUNK)]
    for n, part in enumerate(chunks):
        # When proxied through a Docker container each chunk is its own
        # `docker exec`, and those occasionally die (observed rc=137). Retry
        # rather than abandoning a nearly-complete upload.
        last = ""
        for attempt in range(3):
            r = sess.run_ps(f"Add-Content -Path '{tmp}' -Value '{part}' -NoNewline")
            if r.status_code == 0:
                break
            last = ((r.std_err or b"").decode(errors="replace").strip()
                    or (r.std_out or b"").decode(errors="replace").strip()
                    or f"rc={r.status_code}")
            _log(f"chunk {n + 1}/{len(chunks)} attempt {attempt + 1} failed ({last[:80]}) — retrying")
        else:
            return False, f"chunk {n + 1}/{len(chunks)} failed after 3 attempts: {last[:180]}"
    r = sess.run_ps(
        f"$b=[System.Convert]::FromBase64String((Get-Content '{tmp}' -Raw));"
        f"[System.IO.File]::WriteAllBytes('{dest}', $b);"
        f"Remove-Item '{tmp}' -ErrorAction SilentlyContinue;"
        f"if (Test-Path '{dest}') {{ 'WROTE ' + (Get-Item '{dest}').Length }} else {{ 'FAILED' }}"
    )
    out = r.std_out.decode(errors="replace").strip()
    if not out.startswith("WROTE"):
        return False, f"{out[:120]} {r.std_err.decode(errors='replace')[:120]}"
    _log(f"{out} bytes -> {dest}")
    return True, out


def _fetch_duo_logo_from_ad1(pod_id: str = "", log=None) -> bytes:
    """Pull Duo's own logo .ico off AD1 (shipped with the Authentication Proxy).

    Using the vendor asset beats approximating one, and it is already present in
    every pod because the Auth Proxy is preinstalled.
    """
    import base64 as _b64

    _log = log or (lambda s: None)
    ico = (r"C:\Program Files\Duo Security Authentication Proxy\bin"
           r"\local_proxy_manager-win32-x64\resources\app\assets\images\Duo-Logo.ico")
    sess = (_winrm_connect_for_pod(pod_id, log=log) if pod_id
            else _winrm_connect(AD_DC_IP, AD_WINRM_USER, AD_WINRM_PASS))
    try:
        r = sess.run_ps(
            f"if (Test-Path '{ico}') {{ "
            f"[Convert]::ToBase64String([IO.File]::ReadAllBytes('{ico}')) }} else {{ 'MISSING' }}"
        )
        out = r.std_out.decode(errors="replace").strip()
        if not out or out == "MISSING":
            raise RuntimeError("Duo-Logo.ico not found on AD1")
        data = _b64.b64decode(out)
        _log(f"fetched Duo-Logo.ico from AD1 ({len(data)} bytes)")
        return data
    finally:
        # Release the proxy container before the caller opens its own.
        try:
            if hasattr(sess, "close"):
                sess.close()
        except Exception:
            pass


def duo_publish_totp_page(pod_id: str, db_path: str,
                          dest: str = r"C:\Users\Public\Duo-Login.html",
                          log=None) -> tuple[bool, str]:
    """Publish a self-contained Duo passcode page onto the jump host.

    Students work from Jumphost1 and have no access to POD Automator, so the
    dashboard's passcode panel is useless to them. This writes a standalone HTML
    file to the jump host's Public Desktop that computes the TOTP locally in the
    browser (SubtleCrypto HMAC-SHA1) — no network calls, no dependencies, and a
    Copy button so the code can be pasted straight into Duo.

    NOTE: the page embeds the org's TOTP secret, so anyone with access to the
    jump host can derive codes. That is the intent here (the student *is* the
    pod's Duo admin), but do not use this pattern for shared or non-lab orgs.
    """
    import base64 as _b64
    import re as _re
    import sqlite3 as _sq

    import winrm

    _log = log or (lambda s: print(f"  [duo-page] {s}"))

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (m.group(1),)).fetchone() or {})

    secret = (oc.get("duo_admin_totp_secret") or "").strip()
    email = (oc.get("duo_admin_email") or "").strip()
    host = (oc.get("duo_admin_host") or "").strip()
    password = (oc.get("duo_admin_password") or "").strip()
    if not secret:
        return False, "no TOTP secret — run duo_provision_admin_totp first"

    html = (_TOTP_PAGE_HTML
            .replace("__POD__", pod_id)
            .replace("__URL__", f"https://{host}" if host else "")
            .replace("__EMAIL__", email)
            .replace("__PASSWORD__", password)
            .replace("__SECRET__", secret))

    icon_path = r"C:\Users\Public\Duo-Logo.ico"
    lnk = r"C:\Users\Public\Desktop\Duo Login.lnk"
    sess = None
    try:
        # Pod-aware: works both inside the pipeline container and from the Mac
        # (where the dashboard runs the card and has no VPN of its own).
        sess = _winrm_connect_jump(pod_id, log=_log)
        ok, msg = _winrm_put_bytes(sess, html.encode("utf-8"), dest, log=_log)
        if not ok:
            return False, f"page write failed: {msg}"

        # Desktop entry: a .lnk shortcut rather than the raw .html, because an
        # .html file always shows the default browser's icon and cannot carry a
        # custom one. A shortcut can, via IconLocation.
        # Duo's logo lives on AD1, but the jump host cannot fetch it itself:
        # WinRM will not delegate credentials on to a second host without
        # CredSSP ("A specified logon session does not exist"), so an SMB
        # Copy-Item from jumper1 to AD1 always fails. Relay the bytes instead,
        # and only when the icon is not already staged — the .ico never changes,
        # and the relay is the expensive part (~15 chunked round trips, which
        # can OOM the proxy container when run from the Mac).
        r = sess.run_ps(f"if (Test-Path '{icon_path}') {{ 'PRESENT' }} else {{ 'ABSENT' }}")
        icon_ok = "PRESENT" in r.std_out.decode(errors="replace")
        if icon_ok:
            _log("Duo logo already staged on jump host")
        else:
            try:
                ico = _fetch_duo_logo_from_ad1(pod_id=pod_id, log=_log)
                icon_ok, icon_msg = _winrm_put_bytes(sess, ico, icon_path, log=_log)
                if not icon_ok:
                    _log(f"icon relay failed ({icon_msg[:90]}) — using browser icon")
            except Exception as e:
                _log(f"could not stage Duo logo ({type(e).__name__}: {e}) — using browser icon")

        # Target Chrome explicitly rather than the .html. The jump hosts ship
        # with .html associated to the Internet Explorer AppX handler, which
        # cannot run this page — pointing at chrome.exe makes the shortcut
        # independent of file associations. Falls back to the bare .html if
        # Chrome is missing.
        icon_line = (f"$s.IconLocation = '{icon_path},0';" if icon_ok else "")
        r = sess.run_ps(
            "$chrome = @('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',"
            "'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe') |"
            " Where-Object { Test-Path $_ } | Select-Object -First 1;"
            f"$w = New-Object -ComObject WScript.Shell;"
            f"$s = $w.CreateShortcut('{lnk}');"
            f"if ($chrome) {{ $s.TargetPath = $chrome; $s.Arguments = '\"{dest}\"' }}"
            f" else {{ $s.TargetPath = '{dest}' }};"
            f"$s.Description = 'Duo Admin Panel passcode for this pod';"
            f"{icon_line}"
            f"$s.Save();"
            f"if (Test-Path '{lnk}') {{ if ($chrome) {{ 'SHORTCUT OK (chrome)' }} "
            f"else {{ 'SHORTCUT OK (default handler)' }} }} else {{ 'SHORTCUT FAILED' }}"
        )
        sc = r.std_out.decode(errors="replace").strip()
        _log(f"{sc} -> {lnk} (icon={'Duo logo' if icon_ok else 'default'})")

        # Older builds of this dropped the raw .html on the Desktop; remove it so
        # students see one entry, not two.
        sess.run_ps(r"Remove-Item 'C:\Users\Public\Desktop\Duo-Login.html' "
                    r"-ErrorAction SilentlyContinue")
    except Exception as e:
        return False, f"WinRM publish failed: {type(e).__name__}: {e}"
    finally:
        # DockerWinRMSession holds a background container; a plain winrm.Session
        # has no close(). Release either without caring which we got.
        try:
            if sess is not None and hasattr(sess, "close"):
                sess.close()
        except Exception:
            pass

    return True, f"published {dest} on {JUMP_HOST_IP} (current code {_totp_generate(secret)})"


def duo_admin_totp_code(pod_id: str, db_path: str) -> str:
    """Current 6-digit Duo admin login code for this POD (for the dashboard)."""
    import re as _re
    import sqlite3 as _sq

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        org_num = _re.search(r"pseudoco-(\d+)", (pod["scc_org"] or "")).group(1)
        row = conn.execute("SELECT duo_admin_totp_secret FROM org_credentials "
                           "WHERE org_number=?", (org_num,)).fetchone()
    secret = (row["duo_admin_totp_secret"] or "").strip() if row else ""
    if not secret:
        raise RuntimeError(f"org {org_num} has no TOTP secret — "
                           "run duo_provision_admin_totp first")
    return _totp_generate(secret)


# A pipeline run calls duo_passkey_login from ~11 independent sites (bootstrap,
# ad_sync, saml_scim_config, sso_saml, ...), each starting its own fresh
# [50, 5_000, 250_000] guess sequence from the same stored high-water mark. If
# the stored passkey credential doesn't belong to the currently-live tenant at
# all (session-scope couldn't prove rotation and left a previous session's
# credential in place — see duo_refresh_session_scope), every offset is
# doomed: it's not a signCount drift, it's the wrong key. Guessing anyway
# turns one dead credential into 9+ real failed logins per run, which is
# enough on its own to trip Duo's account lockout (POD-2, 2026-09-28 — three
# call sites each burned all three offsets before the lockout banner finally
# stopped the fourth). Cache the verdict per org for the life of this process
# so the second call site fails fast instead of repeating attempts already
# proven futile; cleared whenever a fresh credential is actually persisted.
_PASSKEY_LOGIN_DEAD: dict = {}


def duo_passkey_login(pod_id: str, db_path: str, log=None):
    """Open an authenticated Duo admin session using the stored passkey.

    Returns (playwright, browser, ctx, page) — the caller must close them and is
    responsible for persisting the updated signCount via duo_passkey_save_hwm().
    In DUO-SCC org mode: the automator's sign-in instead (same return shape, no passkey).
    """
    _om = _org_mode(pod_id)
    if _om:
        return _om.duo_login(log or (lambda m: None))
    import json as _json
    import re as _re
    import sqlite3 as _sq

    from playwright.sync_api import sync_playwright

    _log = log or (lambda s: print(f"  [duo-login] {s}"))
    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        org_num = _re.search(r"pseudoco-(\d+)", (pod["scc_org"] or "")).group(1)
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (org_num,)).fetchone())

    if org_num in _PASSKEY_LOGIN_DEAD:
        raise RuntimeError(
            f"org {org_num}: skipping passkey login — already proven unusable "
            f"earlier this run ({_PASSKEY_LOGIN_DEAD[org_num]}). Not retrying "
            f"to avoid piling more failed logins onto a possible lockout.")

    creds = _json.loads(oc.get("duo_passkey_cred") or "[]")
    if not creds:
        raise RuntimeError(f"org {org_num} has no stored passkey — run duo_passkey_bootstrap first")

    # The stored high-water mark can fall BEHIND Duo's own counter: a login
    # that is interrupted after the assertion but before the save (a killed
    # run, a crash, a timeout) advances Duo and not us. The next attempt then
    # presents a counter Duo has already seen and is rejected as a clone —
    # "Passkey authentication failed" — and no amount of retrying at the same
    # offset will ever recover. Escalate the offset instead.
    stored_hwm = int(oc.get("duo_passkey_hwm") or 0)
    attempts = [50, 5_000, 250_000]
    pw = browser = None
    for i, bump in enumerate(attempts):
        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
        ctx = browser.new_context(ignore_https_errors=True,
                                  viewport={"width": 1500, "height": 1100},
                                  permissions=["clipboard-read", "clipboard-write"])
        page = ctx.new_page()
        cdp, auth_id, base = _pw_load_passkey(ctx, page, creds, stored_hwm + bump - 50)
        ok = _pw_duo_admin_login_passkey(page, oc["duo_admin_host"], oc["duo_admin_email"],
                                         oc["duo_admin_password"], log=_log)
        hwm = _pw_read_signcount(cdp, auth_id, base)
        if ok:
            # Persist only on success. Saving after a failure would bank a
            # counter the relying party never accepted.
            with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE org_credentials SET duo_passkey_hwm=? WHERE org_number=?",
                    (hwm, org_num))
            return pw, browser, ctx, page
        # A "You've exceeded the number of attempts" page is Duo rate-limiting
        # or locking the account, not rejecting this specific signCount — every
        # offset will show the same page. Escalating anyway just adds more
        # failed logins on top of the lockout, so stop after the first.
        locked = False
        try:
            locked = "exceeded the number" in page.evaluate("() => document.body.innerText")
        except Exception:
            pass
        browser.close()
        pw.stop()
        if locked:
            _PASSKEY_LOGIN_DEAD[org_num] = "Duo showed the account-lockout banner"
            raise RuntimeError(
                f"Duo admin account {oc['duo_admin_email']} is rate-limited/locked by "
                f"Duo (\"exceeded the number of attempts\") — signCount retries won't "
                f"help and only prolong the lockout. Wait for a cooldown before "
                f"retrying, or re-enroll the passkey.")
        if i + 1 < len(attempts):
            _log(f"passkey rejected at signCount {base} — retrying "
                 f"{attempts[i + 1]} above the stored mark")
    _PASSKEY_LOGIN_DEAD[org_num] = f"exhausted offsets {attempts} above {stored_hwm}"
    raise RuntimeError(
        f"passkey login failed at signCount offsets {attempts} above {stored_hwm} — "
        f"Duo's counter may be further ahead, or the credential was removed")


def _pw_duo_admin_login_totp(admin_host: str, email: str, password: str,
                              totp_code: str, log=None):
    """
    Playwright: log into Duo admin portal with email + password + TOTP passcode.

    After a successful activation + enrollment the admin portal accepts Duo Mobile
    OTP (TOTP) as a second factor.  Returns (sid, xsrf) cookie values.
    Raises RuntimeError if login fails.
    """
    _log = log or (lambda s: print(f"     [pw-login] {s}"))
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled"],
        )
        ctx = browser.new_context(
            ignore_https_errors=True,
            user_agent=(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            viewport={"width": 1400, "height": 900},
        )
        page = ctx.new_page()

        login_url = f"https://{admin_host}/login"
        _log(f"navigating to {login_url}")
        page.goto(login_url, wait_until="load", timeout=30_000)

        # ── Email ─────────────────────────────────────────────────────────────
        page.get_by_role("textbox", name="Email address").fill(email, timeout=10_000)
        page.get_by_role("button", name="Continue").click(timeout=8_000)
        page.wait_for_timeout(1000)

        # ── Password ──────────────────────────────────────────────────────────
        page.get_by_role("textbox", name="Password").fill(password, timeout=10_000)
        # "Log in" button — handle both enabled variants
        try:
            page.get_by_role("button", name="Log in").click(timeout=6_000)
        except Exception:
            page.locator("button[type=submit]").first.click(timeout=5_000)
        page.wait_for_timeout(2000)
        _log(f"after password: {page.url[:80]}")

        # ── 2FA prompt ────────────────────────────────────────────────────────
        # Duo may show: "Enter a Passcode", "Use a Passcode", or render an input
        # directly.  Try multiple selectors.
        for selector_text in ["Enter a Passcode", "Use a Passcode", "Passcode"]:
            try:
                lnk = page.get_by_text(selector_text, exact=False)
                if lnk.is_visible(timeout=2_000):
                    lnk.click(timeout=3_000)
                    page.wait_for_timeout(800)
                    break
            except Exception:
                pass

        # ── Fill TOTP code ────────────────────────────────────────────────────
        filled = False
        for locator in [
            page.get_by_placeholder("Passcode"),
            page.get_by_role("textbox", name="Passcode"),
            page.get_by_role("textbox", name="passcode"),
        ]:
            try:
                if locator.is_visible(timeout=2_000):
                    locator.fill(totp_code, timeout=3_000)
                    filled = True
                    break
            except Exception:
                pass
        if not filled:
            # Last resort: first visible text/tel input
            for inp in page.locator("input[type='text'],input[type='tel'],input[type='number']").all():
                try:
                    if inp.is_visible():
                        inp.fill(totp_code)
                        filled = True
                        break
                except Exception:
                    pass

        if not filled:
            _log(f"WARN: could not find passcode input (url={page.url[:80]})")

        # ── Submit ────────────────────────────────────────────────────────────
        submitted = False
        for btn_name in ["Log In", "Submit", "Verify"]:
            try:
                btn = page.get_by_role("button", name=btn_name)
                if btn.is_visible(timeout=1_500):
                    btn.click(timeout=3_000)
                    submitted = True
                    break
            except Exception:
                pass
        if not submitted:
            page.keyboard.press("Enter")

        page.wait_for_timeout(3000)
        _log(f"after 2FA submit: {page.url[:80]}")

        # ── Extract cookies ───────────────────────────────────────────────────
        cookies = {c["name"]: c["value"] for c in ctx.cookies()}
        sid  = cookies.get("sid", "")
        xsrf = cookies.get("_xsrf", "")

        if not sid:
            # Dump snapshot for debugging
            snapshot_text = page.content()[:500]
            raise RuntimeError(
                f"Login failed — no 'sid' cookie after 2FA "
                f"(url={page.url[:80]}, page={snapshot_text})"
            )

        _log(f"login successful (sid={sid[:20]}...)")
        browser.close()
        return sid, xsrf


def _duo_get_admin_id(ikey: str, skey: str, host: str, email: str, log=None) -> str:
    """Return the admin_id for the given email from the Duo Admin API."""
    _log = log or (lambda s: print(f"     [duo-admin-id] {s}"))
    resp = _duo_request(ikey, skey, host, "GET", "/admin/v1/admins")
    admins = resp.get("response", [])
    for a in admins:
        if a.get("email", "").lower() == email.lower():
            _log(f"found admin_id={a['admin_id']} for {email}")
            return a["admin_id"]
    raise RuntimeError(f"Admin user {email!r} not found in org (got {len(admins)} admins)")


def _duo_create_bypass_code(ikey: str, skey: str, host: str,
                             admin_id: str, log=None) -> str:
    """Create a one-time bypass code for a Duo admin user. Returns the code string."""
    _log = log or (lambda s: print(f"     [bypass-code] {s}"))
    resp = _duo_request(ikey, skey, host, "POST",
                        f"/admin/v1/admins/{admin_id}/bypass_codes",
                        params={"count": "1", "reuse_count": "0"})
    codes = resp.get("response", [])
    if not codes:
        raise RuntimeError(f"no bypass codes returned. Full response: {resp}")
    code = codes[0].get("bypass_code", "")
    if not code:
        raise RuntimeError(f"bypass_code field empty in response: {codes[0]}")
    _log(f"bypass code created (len={len(code)})")
    return code


def duo_activate_and_get_sessions(pod_id: str, db_path: str, log=None) -> dict:
    """
    Per-session Duo admin account activation + bypass-code login.

    Since dCloud Duo orgs are torn down after each session, every new session
    needs a fresh activation.  TOTP enrollment is NOT used — it requires a
    cryptographic signature from the real Duo Mobile binary.  Instead:

      1.  Load iDAC URL + Duo Admin API credentials from DB
      2.  Playwright: navigate iDAC, activate admin account (set password),
          skip 2FA enrollment — password is saved server-side at this point
      3.  Admin API: look up the admin user by email, create a one-time bypass code
      4.  Playwright: log into admin portal with email + password + bypass code
      5.  Persist (email, password) in DB for audit (never read back)
      6.  Return session dict compatible with get_browser_sessions()

    Returns dict with keys: duo_sid, duo_xsrf, admin_host, okta_token, email.

    Raises RuntimeError on failure.
    """
    import sqlite3 as _sq
    import re as _re

    _log = log or (lambda s: print(f"     [duo-activate] {s}"))

    # ── 1. Load credentials from DB ───────────────────────────────────────────
    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod_row = conn.execute(
            "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
        ).fetchone()
        if not pod_row:
            raise RuntimeError(f"POD {pod_id!r} not found in DB")
        scc_org = pod_row["scc_org"] or ""
        m = _re.search(r"pseudoco-(\d+)", scc_org)
        if not m:
            raise RuntimeError(f"Cannot determine org number from scc_org={scc_org!r}")
        org_num = m.group(1)
        oc_row = conn.execute(
            "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
        ).fetchone()
        if not oc_row:
            raise RuntimeError(f"No org credentials for org {org_num}")
        oc = dict(oc_row)

    idac_url  = oc.get("idac_url",  "").strip()
    duo_ikey  = oc.get("duo_ikey",  "").strip()
    duo_skey  = oc.get("duo_skey",  "").strip()
    duo_host  = oc.get("duo_host",  "").strip()

    if not idac_url:
        raise RuntimeError("iDAC URL not configured in org_credentials")
    if not duo_ikey or not duo_skey or not duo_host:
        raise RuntimeError("Duo Admin API credentials not configured")

    m2 = _re.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
    admin_host = (
        f"admin-{m2.group(1)}.duosecurity.com" if m2
        else duo_host.replace("api-", "admin-")
    )

    # ── 2. Playwright: activate account, set password, skip 2FA enrollment ────
    _log("starting Duo admin account activation (Playwright) ...")
    email, password = _pw_activate_duo_admin(idac_url, log=_log)

    # ── 3. Admin API: look up admin user, create bypass code ──────────────────
    _log(f"finding admin user {email!r} via Admin API ...")
    admin_id = _duo_get_admin_id(duo_ikey, duo_skey, duo_host, email, log=_log)
    _log("creating one-time bypass code ...")
    bypass_code = _duo_create_bypass_code(duo_ikey, duo_skey, duo_host, admin_id, log=_log)

    # ── 4. Playwright: login with bypass code ─────────────────────────────────
    _log(f"logging into admin portal with bypass code ...")
    sid, xsrf = _pw_duo_admin_login_totp(
        admin_host, email, password, bypass_code, log=_log
    )

    # ── 5. Persist credentials in DB (audit/debug only — never read back) ─────
    # Each dCloud session is a new Duo org; these values are stale the moment
    # the session ends.  We store them purely for post-run inspection.
    try:
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.execute(
                "UPDATE org_credentials SET "
                "duo_admin_email=?, duo_admin_password=?, "
                "updated_at=datetime('now') WHERE org_number=?",
                (email, password, org_num),
            )
        _log("activation credentials saved to DB")
    except Exception as e:
        _log(f"WARN: could not save activation credentials to DB: {e}")

    return {
        "duo_sid":    sid,
        "duo_xsrf":   xsrf,
        "admin_host": admin_host,
        "okta_token": "",   # not available via this path
        "email":      email,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Full SA + Duo SAML/SCIM setup orchestration
# ──────────────────────────────────────────────────────────────────────────────

def duo_saml_full_setup(pod_id: str, db_path: str,
                        log=None) -> tuple[bool, str]:
    """
    Full SA + Duo SAML/SCIM integration setup for a POD.

    Steps:
      1.  Load org credentials from DB
      2.  Playwright: authenticate SCC via iDAC URL → Okta token + Duo admin cookies
      3.  Exchange Okta token for SA management JWT
      4.  SA: ensure provisioning profile (label=Duo, source=/duo/scimv2)
      5.  SA: generate new SCIM token
      6.  SA: delete any existing Duo SAML profiles
      7.  Duo admin: get or create SAML SP app (sso_generic)
      8.  Duo admin: configure SAML SP app (SA entity ID + ACS URL)
      9.  Fetch Duo IdP metadata XML + SA SP cert serial
      10. SA: create SAML profile with Duo IdP metadata
      11. Duo admin: configure SCIM outbound integration with new SCIM token
      12. Persist app ikey + profile id to DB

    Returns (ok, result_string).
    """
    import sqlite3 as _sq
    import re as _re5

    _log = log or (lambda s: print(f"     [duo-saml] {s}"))
    _owned = _duo_scc_owner(pod_id, db_path)  # same DUO-SCC guard as duo_run_card
    if _owned:
        _log(f"✗ refused: {_owned}")
        return False, f"refused: {_owned}"

    # This is the one Duo entry point that does NOT go through duo_run_card —
    # the /api/duo/saml-setup button calls it directly — so the new-session check
    # has to happen here too. Without it a run started from that button on a new
    # lab session would authenticate with the PREVIOUS session's iDAC URL and
    # configure the Duo org that session created. Step 2 below opens SCC with
    # exactly that URL, so this must precede the credential load.
    try:
        with contextlib.closing(_sq.connect(db_path)) as _c0, _c0:
            _c0.row_factory = _sq.Row
            _p0 = _c0.execute("SELECT scc_org FROM pods WHERE pod_id=?",
                              (pod_id,)).fetchone()
        _m0 = _re5.search(r"pseudoco-(\d+)", (_p0["scc_org"] or "") if _p0 else "")
        if _m0 and duo_refresh_session_scope(
                pod_id, db_path, _m0.group(1), log=_log) == "unreadable":
            return False, _SESSION_UNREADABLE_MSG
    except Exception as e:
        _log(f"session-scope check did not complete ({type(e).__name__}: {e}) — "
             f"continuing with stored credentials")

    # ── 1. Load credentials ───────────────────────────────────────────────────
    _log("loading credentials from DB...")
    try:
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.row_factory = _sq.Row
            pod_row = conn.execute(
                "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
            ).fetchone()
            if not pod_row:
                return False, f"POD {pod_id!r} not found in DB"

            scc_org = pod_row["scc_org"] or ""
            m5 = _re5.search(r"pseudoco-(\d+)", scc_org)
            if not m5:
                return False, f"Cannot determine org number from scc_org={scc_org!r}"
            org_num = m5.group(1)

            oc_row = conn.execute(
                "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
            ).fetchone()
            if not oc_row:
                return False, f"No org credentials configured for org {org_num}"
            oc = dict(oc_row)
    except Exception as e:
        return False, f"DB read error: {e}"

    duo_ikey      = oc.get("duo_ikey", "").strip()
    duo_skey      = oc.get("duo_skey", "").strip()
    duo_host      = oc.get("duo_host", "").strip()
    sa_api_key    = oc.get("sa_api_key", "").strip()
    sa_api_sec    = oc.get("sa_api_secret", "").strip()
    sa_org_id     = oc.get("sa_org_id", "").strip()
    idac_url      = oc.get("idac_url", "").strip()
    scc_email     = oc.get("scc_email", "").strip()
    scc_password  = oc.get("scc_password", "").strip()

    import os as _os
    _in_docker = _os.path.exists("/.dockerenv")

    if not duo_ikey or not duo_skey or not duo_host:
        return False, "Duo Admin API credentials not configured for this org"

    ap_ikey = oc.get("authproxy_ikey", "").strip()
    ap_skey = oc.get("authproxy_skey", "").strip()

    # ── 2. SCC browser login (scc_email) → Duo admin session
    if not scc_email or not scc_password:
        return False, (
            "scc_email/scc_password not configured in org_credentials — "
            "cannot log in to SCC (set scc_email / scc_password for this org)"
        )
    import re as _re_ah
    _m_ah = _re_ah.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
    admin_host = (
        f"admin-{_m_ah.group(1)}.duosecurity.com" if _m_ah
        else duo_host.replace("api-", "admin-")
    )
    _log(f"SCC login ({scc_email}) → Duo admin panel ({admin_host}) ...")
    try:
        sessions = get_browser_sessions_mac(
            duo_host=duo_host,
            scc_email=scc_email,
            org_number=org_num,
            scc_password=scc_password,
            log=_log,
        )
        duo_sid    = sessions.get("duo_sid", "")
        duo_xsrf   = sessions.get("duo_xsrf", "")
        admin_host = sessions.get("admin_host", admin_host)
        okta_token = sessions.get("okta_token", "")
        duo_all_cookies = sessions.get("all_cookies", {})
    except Exception as e:
        return False, f"SCC browser login failed: {e}"
    if not duo_sid:
        return False, "Could not extract Duo admin session (sid missing after SCC login)"
    _log(f"Duo admin session obtained (host={admin_host})")

    # ── 3. SA management JWT (soft-fail — SA mgmt API may be unavailable) ─────
    mgmt_jwt = ""
    if okta_token and sa_api_key and sa_org_id:
        _log("obtaining SA management JWT from Okta token...")
        try:
            mgmt_jwt = sa_get_mgmt_jwt(okta_token, org_id=sa_org_id)
            _log("management JWT obtained")
        except Exception as e:
            _log(f"WARN: SA management JWT exchange failed ({e}) — SA steps will be skipped")
    else:
        _log("WARN: no Okta token or SA credentials — skipping SA management JWT")

    # ── 4. SA: ensure provisioning profile (soft-fail) ───────────────────────
    profile_id = ""
    if mgmt_jwt:
        _log("verifying SA provisioning profile (source=/duo/scimv2)...")
        try:
            profile_id = sa_ensure_provisioning_profile(mgmt_jwt, sa_org_id, log=_log)
            if not profile_id:
                _log("WARN: SA provisioning profile ID empty — SA SAML steps will be skipped")
        except Exception as e:
            _log(f"WARN: SA provisioning profile error ({e}) — SA SAML steps will be skipped")
    else:
        _log("WARN: skipping SA provisioning profile (no mgmt_jwt)")

    # ── 5. SA: generate SCIM token (soft-fail) ───────────────────────────────
    scim_token = ""
    if mgmt_jwt:
        _log("generating new SA SCIM token...")
        try:
            scim_token = sa_generate_scim_token(mgmt_jwt, sa_org_id, log=_log)
            if not scim_token:
                _log("WARN: SA SCIM token generation returned empty token")
        except Exception as e:
            _log(f"WARN: SA SCIM token generation failed ({e})")
    else:
        _log("WARN: skipping SA SCIM token (no mgmt_jwt)")

    # ── 6. SA: clear existing SAML profiles (soft-fail) ──────────────────────
    if mgmt_jwt:
        _log("clearing existing SA SAML IdP profiles...")
        try:
            profiles = sa_list_saml_profiles(mgmt_jwt, sa_org_id)
            for prof in profiles:
                pid = str(prof.get("idpid") or prof.get("id") or "")
                if pid:
                    sa_delete_saml_profile(mgmt_jwt, sa_org_id, pid, log=_log)
        except Exception as e:
            _log(f"WARN: could not clear SAML profiles: {e}")
    else:
        _log("WARN: skipping SA SAML profile clear (no mgmt_jwt)")

    # ── 7. Duo admin: get or create SAML SP app ───────────────────────────────
    _log("checking/creating Duo SAML SP app...")
    # Build extra cookies dict (excl. sid/_xsrf which are handled separately)
    _extra = {k: v for k, v in duo_all_cookies.items()
              if k not in ("sid", "_xsrf")}
    try:
        app_ikey = duo_admin_get_or_create_saml_app(
            duo_ikey, duo_skey, duo_host,
            duo_sid, duo_xsrf, extra_cookies=_extra, log=_log,
        )
    except Exception as e:
        return False, f"Duo SAML SP app error: {e}"

    # ── 8. Duo admin: configure SAML SP app ──────────────────────────────────
    _log(f"configuring Duo SAML SP app ({app_ikey}) with SA SP details...")
    try:
        ok8 = duo_admin_configure_saml_app(
            admin_host, app_ikey, duo_sid, duo_xsrf,
            entity_id=SA_SP_ENTITY_ID, acs_url=SA_SP_ACS_URL,
            extra_cookies=_extra, log=_log,
        )
        if not ok8:
            return False, "Duo SAML SP app configuration failed (HTTP error)"
    except Exception as e:
        return False, f"Duo SAML SP app configuration error: {e}"

    # ── 9. Fetch Duo IdP metadata XML + SA SP cert serial ─────────────────────
    _log("fetching Duo IdP metadata XML...")
    try:
        metadata_url = duo_admin_get_saml_metadata_url(duo_host, app_ikey)
        r_meta = requests.get(metadata_url, timeout=15)
        r_meta.raise_for_status()
        idp_metadata_xml = r_meta.text
        _log(f"Duo IdP metadata fetched (len={len(idp_metadata_xml)})")
    except Exception as e:
        return False, f"Could not fetch Duo IdP metadata: {e}"

    _log("fetching SA SP cert serial...")
    try:
        cert_serial = sa_get_sp_cert_serial(mgmt_jwt, sa_org_id)
        _log(f"SP cert serial: {cert_serial}")
    except Exception as e:
        cert_serial = SA_SP_CERT_SERIAL_DEFAULT
        _log(f"WARN: cert serial fetch failed ({e}), using default: {cert_serial}")

    # ── 10. SA: create SAML profile (soft-fail) ──────────────────────────────
    if mgmt_jwt and profile_id:
        _log("uploading Duo IdP metadata to SA as new SAML profile...")
        try:
            ok10 = sa_create_saml_profile(
                mgmt_jwt, sa_org_id, profile_id,
                idp_metadata_xml, cert_serial, log=_log,
            )
            if not ok10:
                _log("WARN: SA SAML profile creation failed (non-fatal)")
        except Exception as e:
            _log(f"WARN: SA SAML profile creation error ({e}) (non-fatal)")
    else:
        _log("WARN: skipping SA SAML profile creation (no mgmt_jwt or profile_id)")

    # ── 11. Duo admin: configure SCIM outbound ────────────────────────────────
    _log("configuring Duo SCIM outbound integration with new SA SCIM token...")
    try:
        ok11 = duo_admin_configure_scim(
            admin_host, app_ikey, duo_sid, duo_xsrf,
            scim_token=scim_token, extra_cookies=_extra, log=_log,
        )
        if not ok11:
            _log("WARN: SCIM configure returned non-OK (may already exist, non-fatal)")
    except Exception as e:
        _log(f"WARN: SCIM configure error (non-fatal): {e}")

    # ── 12. Persist app ikey + profile_id to DB ───────────────────────────────
    _log("persisting results to DB...")
    try:
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.execute(
                "UPDATE org_credentials "
                "SET duo_saml_app_ikey=?, sa_saml_profile_id=?, updated_at=datetime('now') "
                "WHERE org_number=?",
                (app_ikey, profile_id, org_num),
            )
    except Exception as e:
        _log(f"WARN: DB persist failed: {e}")

    # ── 13. Push [sso] section to authproxy.cfg + run enrollment ──────────────
    # Fetch the SAML app's secret key from the Duo Admin API, then build the
    # [sso] section and append it to the existing authproxy.cfg on AD1.
    # After writing, run 'authproxyctl enroll' which contacts Duo cloud and
    # inserts 'rikey=' into the [sso] section; then restart to activate.
    _log("fetching SAML app secret key from Duo Admin API ...")
    try:
        _integ_resp = _duo_request(
            duo_ikey, duo_skey, duo_host,
            "GET", f"/admin/v1/integrations/{app_ikey}",
        )
        app_skey = _integ_resp.get("response", {}).get("secret_key", "")
        if not app_skey:
            raise ValueError("secret_key empty in integration response")
        _log(f"SAML app skey fetched ({len(app_skey)} chars)")
    except Exception as e:
        _log(f"WARN: could not fetch SAML app skey ({e}) — skipping [sso] push")
        app_skey = ""

    if app_skey:
        try:
            _log("connecting to AD1 via WinRM for [sso] push ...")
            _sso_winrm = _winrm_connect_for_pod(pod_id, log=_log)

            # Read current authproxy.cfg, strip any prior [sso] block
            import re as _re_sso
            _current = _winrm_read_file(_sso_winrm, AUTHPROXY_CFG_PATH)
            _clean = _re_sso.sub(
                r'\[sso\].*?(?=\[|\Z)', '', _current, flags=_re_sso.DOTALL
            ).rstrip()

            # Append new [sso] section (rikey will be added by authproxyctl enroll)
            _sso_section = (
                "\n\n[sso]\n"
                f"ikey={app_ikey}\n"
                f"skey={app_skey}\n"
                f"api_host={duo_host}\n"
            )
            _new_cfg = _clean + _sso_section
            _log("appending [sso] to authproxy.cfg and restarting ...")
            _ok_sso, _msg_sso = _winrm_write_restart_cfg(_sso_winrm, _new_cfg, _log)
            if not _ok_sso:
                _log(f"WARN: [sso] write/restart failed: {_msg_sso}")
            else:
                _log(f"[sso] write: {_msg_sso}")
                # Run authproxyctl enroll — inserts rikey= into [sso]
                _log(f"running authproxyctl enroll on AD1 ...")
                _enroll_args = (
                    f"enroll --ikey {app_ikey} --skey {app_skey} "
                    f"--api-host {duo_host}"
                )
                _ok_enroll, _out_enroll = _winrm_run_cmd(
                    _sso_winrm,
                    f"'{AUTHPROXY_ENROLL_EXE}' {_enroll_args}",
                    _log,
                )
                _log(f"enroll output: {_out_enroll[:200]}")
                # Restart once more to pick up the rikey written by enroll
                _log("restarting DuoAuthProxy to activate rikey ...")
                _sso_winrm.run_ps(
                    "Restart-Service DuoAuthProxy -Force -ErrorAction SilentlyContinue; "
                    "Start-Sleep 5; "
                    "$s = Get-Service DuoAuthProxy -ErrorAction SilentlyContinue; "
                    "if ($s) { Write-Output \"STATUS:$($s.Status)\" }"
                )

            if hasattr(_sso_winrm, "close"):
                try:
                    _sso_winrm.close()
                except Exception:
                    pass
        except Exception as e:
            _log(f"WARN: [sso] push/enroll error (non-fatal): {e}")

    result = (
        f"Duo SAML/SSO setup complete | "
        f"duo_app={app_ikey}"
        + (f" | SA org={sa_org_id} profile={profile_id}" if profile_id else " | SA steps skipped (no mgmt_jwt)")
    )
    _log(result)
    return True, result


# ──────────────────────────────────────────────────────────────────────────────
# External Directory (AD sync) + SSO Auth Proxy Setup
# ──────────────────────────────────────────────────────────────────────────────

AD_DC_IP             = "198.18.5.102"
AD_DC_PORT           = "389"
AD_BASE_DN           = "DC=corp,DC=pseudoco,DC=com"
AD_GROUPS_TO_ADD     = ["IoT", "MAIN", "PROD"]
SSO_PERMITTED_DOMAIN = "corp.pseudoco.com"
AUTHPROXY_ENROLL_EXE = (
    r"C:\Program Files\Duo Security Authentication Proxy\bin\authproxyctl.exe"
)


# ── WinRM helpers ─────────────────────────────────────────────────────────────

def _winrm_connect(ad_ip: str = AD_DC_IP,
                   user: str = AD_WINRM_USER,
                   pw: str = AD_WINRM_PASS):
    """Return a winrm.Session or raise ImportError / RuntimeError."""
    try:
        import winrm as _wm
    except ImportError:
        raise ImportError("pywinrm not installed — run: pip install pywinrm")
    return _wm.Session(
        f"http://{ad_ip}:5985/wsman",
        auth=(user, pw),
        transport="ntlm",
        read_timeout_sec=90,
        operation_timeout_sec=85,
    )


def _winrm_read_file(session, path: str) -> str:
    """Read a text file from the remote machine. Returns content or ''."""
    ps = f"Get-Content '{path}' -Raw -ErrorAction SilentlyContinue"
    r = session.run_ps(ps)
    return r.std_out.decode(errors="replace")


def _winrm_write_restart_cfg(session, cfg_content: str, log) -> tuple[bool, str]:
    """Write authproxy.cfg to AD1 and restart DuoAuthProxy service."""
    import base64 as _b64w
    b64 = _b64w.b64encode(cfg_content.encode("ascii", errors="replace")).decode()
    write_ps = (
        f"$b = [Convert]::FromBase64String('{b64}'); "
        "$t = [System.Text.Encoding]::ASCII.GetString($b); "
        f"$p = '{AUTHPROXY_CFG_PATH}'; "
        "$d = Split-Path -Parent $p; "
        "if (!(Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }; "
        "[System.IO.File]::WriteAllText($p, $t, [System.Text.Encoding]::ASCII); "
        "Write-Output 'WRITE_OK'"
    )
    r = session.run_ps(write_ps)
    out = r.std_out.decode(errors="replace").strip()
    if "WRITE_OK" not in out:
        err = r.std_err.decode(errors="replace")[:200]
        return False, f"Write failed: {out} | {err}"
    log("authproxy.cfg written")

    restart_ps = (
        "try { Restart-Service DuoAuthProxy -Force -ErrorAction Stop } "
        "catch { try { "
        "Stop-Service DuoAuthProxy -Force -ErrorAction SilentlyContinue; "
        "Start-Sleep 2; "
        "Start-Service DuoAuthProxy -ErrorAction Stop "
        "} catch {} }"
    )
    # Use a longer WinRM op timeout — Restart-Service blocks until Running.
    # op_timeout/read_timeout are passed at session-creation time (see
    # _winrm_connect), so run_ps() here uses no extra kwargs.
    r2 = session.run_ps(restart_ps)
    restart_err = r2.std_err.decode(errors="replace")
    log("DuoAuthProxy service restarted — checking status ...")

    # Separate call to check status so we don't race the restart
    check_ps = (
        "Start-Sleep 3; "
        "$s = Get-Service DuoAuthProxy -ErrorAction SilentlyContinue; "
        "if ($s) { Write-Output \"STATUS:$($s.Status)\" } "
        "else { Write-Output 'STATUS:NotFound' }"
    )
    r3 = session.run_ps(check_ps)
    out3 = r3.std_out.decode(errors="replace").strip()
    import re as _rwr
    m = _rwr.search(r"STATUS:(\w+)", out3)
    status = m.group(1) if m else "Unknown"
    log(f"DuoAuthProxy service: {status}")
    if status.lower() == "running":
        return True, "cfg written | service Running"
    # CLIXML in stderr is PowerShell formatting, present on nearly every call —
    # so `restart_clixml or ...` accepted a DEFINITE "Stopped" as success. That
    # is how POD-5 carried on with the proxy down until sso_test failed four
    # steps later with a misleading "Invalid credentials". Only a genuinely
    # unknown status is inconclusive.
    if status == "Unknown":
        log(f"DuoAuthProxy service: {status} (status genuinely unknown — cfg written and restart issued)")
        return True, f"cfg written | service restart issued (status={status})"
    return False, f"cfg written but service={status} (restart_err={restart_err[:100]})"


def _winrm_run_cmd(session, cmd: str, log) -> tuple[bool, str]:
    """Run an arbitrary command on the remote machine. Returns (ok, stdout)."""
    r = session.run_ps(f"& {cmd}; Write-Output 'CMD_DONE'")
    out = r.std_out.decode(errors="replace").strip()
    err = r.std_err.decode(errors="replace").strip()
    if out:
        log(f"cmd stdout: {out[:300]}")
    if err:
        log(f"cmd stderr: {err[:200]}")
    return True, out


# ──────────────────────────────────────────────────────────────────────────────
# Docker WinRM proxy — routes WinRM calls through the POD's VPN container.
# Used when duo automation runs directly on the Mac (outside Docker) where
# 198.18.5.102 (AD1) is only reachable via the per-POD VPN namespace.
# ──────────────────────────────────────────────────────────────────────────────

class DockerWinRMSession:
    """
    Drop-in replacement for winrm.Session that proxies PowerShell commands
    through a Docker container running in the specified POD's VPN network
    namespace (network_mode: container:vpn-{pod_id}).

    Starts a single background container on first use and reuses it for all
    subsequent run_ps / run_cmd calls. Call .close() when done.
    """

    def __init__(self, ad_ip: str, user: str, pw: str,
                 pod_id: str, log=None):
        self._ad_ip  = ad_ip
        self._user   = user
        self._pw     = pw
        self._pod_id = pod_id
        self._log    = log or (lambda s: print(f"     [winrm-proxy] {s}"))
        self._container: Optional[str] = None
        self._start()

    def _start(self):
        import subprocess as _sp, time as _t
        name = f"winrm-proxy-{self._pod_id.lower()}-{int(_t.time())}"
        # --entrypoint sleep is REQUIRED. The image's entrypoint is
        # "python3 onboard.py", so without it this runs
        #     python3 onboard.py sleep 900
        # — the onboarding pipeline with "sleep" as the serial number. The
        # container then lives only until that bails, so the proxy vanishes
        # mid-session ("container ... is not running") at an unpredictable
        # moment, and an unrelated pipeline gets kicked off as a side effect.
        r = _sp.run(
            ["docker", "run", "-d", "--rm", "--name", name,
             "--network", f"container:vpn-{self._pod_id}",
             "--entrypoint", "sleep",
             "pod-automator:latest", "900"],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(
                f"DockerWinRMSession: could not start proxy container: "
                f"{(r.stderr or r.stdout).strip()[:200]}"
            )
        self._container = name
        self._log(f"WinRM proxy container started: {name}")

    def _exec_ps(self, ps_script: str, timeout: int = 60,
                 op_timeout: int = 25, read_timeout: int = 30):
        """Execute a PowerShell script inside the proxy container via WinRM."""
        import subprocess as _sp, json as _json
        py = (
            "import winrm, sys\n"
            f"s = winrm.Session("
            f"  'http://{self._ad_ip}:5985/wsman',"
            f"  auth=({_json.dumps(self._user)}, {_json.dumps(self._pw)}),"
            f"  transport='ntlm',"
            f"  read_timeout_sec={read_timeout}, operation_timeout_sec={op_timeout})\n"
            f"r = s.run_ps({_json.dumps(ps_script)})\n"
            "sys.stdout.buffer.write(r.std_out)\n"
            "sys.stderr.buffer.write(r.std_err)\n"
            "sys.exit(r.status_code)\n"
        )
        return _sp.run(
            ["docker", "exec", self._container, "python3", "-c", py],
            capture_output=True, timeout=timeout,
        )

    def run_ps(self, script: str, op_timeout: int = 25, read_timeout: int = 30):
        result = self._exec_ps(script,
                               timeout=max(op_timeout, read_timeout) + 10,
                               op_timeout=op_timeout,
                               read_timeout=read_timeout)
        class _R:
            std_out     = result.stdout
            std_err     = result.stderr
            status_code = result.returncode
        return _R()

    def run_cmd(self, cmd: str, args=(), op_timeout: int = 25, read_timeout: int = 30):
        """Run a command on the target host.

        The timeouts matter: run_ps derives the docker-exec subprocess timeout as
        max(op_timeout, read_timeout) + 10, so the defaults give a 40-second hard
        kill. Anything slower than that must raise them or it dies mid-flight
        with a CalledProcessError that looks like a transport fault rather than a
        timeout.
        """
        ps = cmd + " " + " ".join(str(a) for a in args)
        return self.run_ps(ps, op_timeout=op_timeout, read_timeout=read_timeout)

    def close(self):
        if self._container:
            import subprocess as _sp
            _sp.run(["docker", "rm", "-f", self._container],
                    capture_output=True)
            self._log(f"WinRM proxy container removed: {self._container}")
            self._container = None

    # 9 of the 11 _winrm_connect_for_pod call sites do not wrap close() in a
    # finally, so a raise anywhere in a step leaves the proxy container running.
    # `docker run --rm ... sleep 900` bounds that at 15 minutes, but across 30
    # PODs that is 30 stray containers at a time, and the log then shows a
    # "started" with no matching "removed" which reads like a hang.
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def __del__(self):
        # Best effort only: interpreter shutdown may already have torn down the
        # modules close() needs, and a __del__ that raises is worse than a leak.
        try:
            self.close()
        except Exception:
            pass


def winrm_sweep_stale(pod_id: str, log=None) -> int:
    """Remove leftover WinRM proxy containers for a POD. Returns how many.

    Call this where no session for the POD can legitimately be open — at the
    start of a card run — never mid-run: a live session's container is
    indistinguishable by name from an abandoned one, and killing it breaks the
    step that is using it.
    """
    import subprocess as _sp
    _log = log or (lambda m: None)
    try:
        r = _sp.run(["docker", "ps", "-q", "--filter",
                     f"name=winrm-proxy-{pod_id.lower()}-"],
                    capture_output=True, text=True, timeout=15)
        ids = [x for x in r.stdout.split() if x]
        for cid in ids:
            _sp.run(["docker", "rm", "-f", cid], capture_output=True, timeout=20)
        if ids:
            _log(f"swept {len(ids)} stale WinRM proxy container(s) for {pod_id}")
        return len(ids)
    except Exception as e:
        _log(f"WinRM proxy sweep failed (continuing): {e}")
        return 0


def _winrm_connect_for_pod(pod_id: str,
                            ad_ip: str = AD_DC_IP,
                            user: str = AD_WINRM_USER,
                            pw: str = AD_WINRM_PASS,
                            log=None):
    """
    Return a WinRM session appropriate for the current runtime context.

    - Inside Docker (pipeline container): connect directly to AD1 — the
      container's VPN tunnel already routes 198.18.x.x.
    - Outside Docker (Mac / dashboard process): connect via DockerWinRMSession
      which proxies through the pod's vpn-{pod_id} container.
    """
    import os as _os
    if _os.path.exists("/.dockerenv"):
        return _winrm_connect(ad_ip, user, pw)
    return DockerWinRMSession(ad_ip, user, pw, pod_id, log=log)


# Which account authenticated last, per POD — so the fallback is paid for once
# rather than on every connect. Each attempt on the Mac spins a proxy container.
_JUMP_CRED_CACHE: dict[str, tuple[str, str]] = {}


def _jump_cred_candidates() -> list[tuple[str, str]]:
    """Accounts to try on the jump host, in order.

    Pods are not consistent about this: POD-3 (2026-09-02) rejects administrator
    outright and authenticates corp.pseudoco.com\\demouser, while POD-5 earlier
    the same day authenticated administrator and returned
    corp-pseudoco\\administrator from whoami. Rather than pick one and be wrong
    half the time, try the configured account first and fall back.

    The name must be DOMAIN QUALIFIED — bare "demouser" is rejected the same way
    a wrong password is.
    """
    primary = JUMP_HOST_WINRM_CREDS
    pw = primary[1]
    extras = [u.strip() for u in os.environ.get(
        "JUMP_HOST_WINRM_FALLBACK_USERS",
        "corp.pseudoco.com\\administrator,administrator").split(",") if u.strip()]
    out = [primary]
    for u in extras:
        if u != primary[0]:
            out.append((u, pw))
    return out


def _winrm_connect_jump(pod_id: str, log=None):
    """WinRM session to the POD's jump host, valid from either runtime context.

    The 198.18.x.x lab addresses only resolve inside a POD's VPN namespace. The
    dashboard runs duo_run_card in a thread on the Mac, which has no VPN, so a
    raw winrm.Session to JUMP_HOST_IP fails there. Mirror
    _winrm_connect_for_pod: direct inside the pipeline container, proxied
    through vpn-{pod_id} otherwise.

    Tries each candidate account until one AUTHENTICATES. Constructing a session
    proves nothing — winrm defers auth to the first command — so each candidate
    is probed with a trivial command and rejected on a non-zero rc. That matters:
    a rejected credential otherwise surfaces much later as an empty result from
    whatever real command ran, which reads as "the command did nothing".
    """
    import os as _os

    def _mk(user, pw):
        if _os.path.exists("/.dockerenv"):
            return _winrm_connect(JUMP_HOST_IP, user, pw)
        return DockerWinRMSession(JUMP_HOST_IP, user, pw, pod_id, log=log)

    _log = log or (lambda m: None)
    cached = _JUMP_CRED_CACHE.get(pod_id)
    candidates = _jump_cred_candidates()
    if cached:
        candidates = [cached] + [c for c in candidates if c[0] != cached[0]]

    errors = []
    for user, pw in candidates:
        sess = None
        try:
            sess = _mk(user, pw)
            r = sess.run_ps("$env:USERNAME")
            if getattr(r, "status_code", 1) == 0:
                if _JUMP_CRED_CACHE.get(pod_id) != (user, pw):
                    _log(f"jump host authenticated as {user}")
                _JUMP_CRED_CACHE[pod_id] = (user, pw)
                return sess
            errors.append(f"{user}: rc={getattr(r, 'status_code', '?')}")
        except Exception as e:
            errors.append(f"{user}: {type(e).__name__}")
        try:
            if sess:
                sess.close()
        except Exception:
            pass
        _JUMP_CRED_CACHE.pop(pod_id, None)

    raise RuntimeError(
        f"no jump host credentials worked for {pod_id} at {JUMP_HOST_IP} — tried "
        + "; ".join(errors)
        + ". Set JUMP_HOST_WINRM_USER / LAB_PASS, or add accounts to "
          "JUMP_HOST_WINRM_FALLBACK_USERS. Names must be domain qualified.")


# ──────────────────────────────────────────────────────────────────────────────
# Mac-native browser session — visible Chrome, no iDAC required.
# Used when duo automation is triggered directly on the Mac (dashboard process).
# ──────────────────────────────────────────────────────────────────────────────

def get_browser_sessions_mac(
        duo_host: str,
        scc_email: str,
        org_number: str,
        timeout_ms: int = 180_000,
        log=None,
        scc_password: str = "",
        before_close=None) -> dict:
    """Optional *before_close* hook: callable(ctx, duo_page, log) invoked after
    Duo admin cookies are extracted but before browser.close().  Use to run
    browser-automation tasks (e.g. External Directory setup) inside the same
    Playwright session so the user only needs one MFA approval."""
    """
    Obtain SCC Okta token + Duo admin session cookies.  Skips iDAC entirely.

    If scc_password is provided the login is fully automated (email + password,
    no MFA wait) and works both on Mac and headless in Docker.  Otherwise opens
    a visible Chrome window and waits up to timeout_ms for manual SSO/MFA.

    Flow:
      1. Launch Chrome (headless when scc_password set and running in Docker,
         otherwise visible channel="chrome" on Mac).
      2. Navigate to https://security.cisco.com.
      3. Fill email; if scc_password provided fill password immediately,
         otherwise wait up to timeout_ms for manual SSO/MFA completion.
      4. Handle the org-selection page — pick tile for org_number.
      5. Extract Okta token from sessionStorage.
      6. Navigate Products → Duo Security to open the Duo admin panel;
         if the admin panel redirects to a login page and scc_password is
         set, log in directly with email + password.
      7. Extract sid + _xsrf cookies from the Duo admin domain.

    Returns same dict as get_browser_sessions():
        okta_token, duo_sid, duo_xsrf, admin_host
    """
    _log = log or (lambda s: print(f"     [mac-browser] {s}"))

    from playwright.sync_api import sync_playwright
    import re as _re5

    m5 = _re5.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
    expected_admin = f"admin-{m5.group(1)}.duosecurity.com" if m5 else None

    with sync_playwright() as p:
        import os as _os5
        _in_docker5 = _os5.path.exists("/.dockerenv")
        if scc_password:
            # Use fresh headless-capable Playwright Chromium — NOT system Chrome.
            # System Chrome retains cookies/sessions that cause stale Okta prompts.
            # Headless in Docker, headed (visible) on Mac so the user can see the
            # browser and approve the phone MFA if needed.
            _launch_kw = {
                "headless": bool(_in_docker5),
                "args": ["--disable-blink-features=AutomationControlled"],
            }
        else:
            # No password — open visible system Chrome for manual SSO/MFA
            _launch_kw = {
                "headless": False,
                "channel": "chrome",
                "args": ["--disable-blink-features=AutomationControlled"],
            }
        browser = p.chromium.launch(**_launch_kw)
        ctx = browser.new_context(
            ignore_https_errors=True,
            viewport={"width": 1400, "height": 900},
            **_scc_session_kwargs(),
        )
        page = ctx.new_page()

        # ── Step 1: open SCC ────────────────────────────────────────────────
        _log("opening https://security.cisco.com ...")
        page.goto("https://security.cisco.com/",
                  timeout=60_000, wait_until="domcontentloaded")

        # ── Step 2: handle login if redirected ──────────────────────────────
        # Wait for post-load redirect to settle before checking URL
        page.wait_for_timeout(3000)
        _log(f"URL after goto+3s: {page.url[:80]}")
        _need_scc_login = ("security.cisco.com" not in page.url
                           or "sign-on" in page.url
                           or "login" in page.url)
        if _need_scc_login:
            # Wait for Okta SPA to render the login widget (async JS load)
            _log(f"login redirect detected — waiting for email field (Okta SPA) ...")
            _email_filled = False
            for sel in [
                "input[name='identifier']",
                "input[autocomplete='username']",
                "input[type='email']",
                "input[name='email']",
                "input[id*='email' i]",
                "input[placeholder*='email' i]",
            ]:
                try:
                    lc = page.locator(sel).first
                    lc.wait_for(state="visible", timeout=15_000)
                    lc.fill(scc_email)
                    lc.press("Enter")
                    _log(f"email filled via {sel!r}")
                    _email_filled = True
                    break
                except Exception:
                    continue
            if not _email_filled:
                _log(f"WARNING: no email field found — URL: {page.url[:80]}")

            if scc_password:
                # Automated: wait for password field to appear after email submit
                # (Okta SPA reveals it on the same page; 10s timeout)
                _log("waiting for password field to appear ...")
                _pw_lc = None
                for sel in [
                    "input[type='password']",
                    "input[name='password']",
                    "input[id*='password' i]",
                    "input[placeholder*='password' i]",
                ]:
                    try:
                        lc = page.locator(sel).first
                        lc.wait_for(state="visible", timeout=10_000)
                        _pw_lc = lc
                        _log(f"password field visible via {sel!r}")
                        break
                    except Exception:
                        continue
                _log(f"URL before password fill: {page.url[:80]}")
                if _pw_lc:
                    _pw_lc.fill(scc_password)
                    _pw_lc.press("Enter")
                    _log("password submitted")
                else:
                    _log("WARNING: no password field found")
                _log("waiting for post-password redirect (SCC or Duo MFA, up to 30s) ...")
                try:
                    page.wait_for_url(
                        lambda url: (url.startswith("https://security.cisco.com/")
                                     and "sign-on" not in url)
                                    or "launchpad" in url
                                    or "duosecurity.com/prompt" in url,
                        timeout=30_000,
                    )
                except Exception:
                    pass
                # Handle MFA step — may be Duo push, passkey (Touch ID), or hardware key
                if "duosecurity.com/prompt" in page.url:
                    # Force the Chromium window to the front on macOS
                    try:
                        page.bring_to_front()
                    except Exception:
                        pass
                    try:
                        import subprocess as _sp
                        _sp.run(
                            ["osascript", "-e",
                             'tell application "System Events" to set frontmost of '
                             'first process whose name contains "Chromium" to true'],
                            capture_output=True, timeout=3,
                        )
                    except Exception:
                        pass
                    # Try to click passkey / Touch ID / WebAuthn button if present
                    _passkey_clicked = False
                    for _sel in [
                        "button:has-text('Use a passkey')",
                        "button:has-text('Touch ID')",
                        "button:has-text('Passkey')",
                        "button:has-text('passkey')",
                        "button[aria-label*='passkey' i]",
                        "button[aria-label*='Touch ID' i]",
                        "[data-factor='webauthn']",
                        "button:has-text('Verify with Touch ID')",
                        "button:has-text('Use Touch ID')",
                    ]:
                        try:
                            _lc = page.locator(_sel).first
                            _lc.wait_for(state="visible", timeout=2_000)
                            _lc.click(timeout=2_000)
                            _log(f"passkey button clicked via {_sel!r}")
                            _passkey_clicked = True
                            break
                        except Exception:
                            continue
                    if not _passkey_clicked:
                        _log("no passkey button found — Touch ID prompt may appear automatically")
                    _log("*** MFA required — look at the Chromium browser window and "
                         "complete your fingerprint / passkey scan (waiting up to 3 min) ***")
                    try:
                        page.wait_for_url(
                            lambda url: (url.startswith("https://security.cisco.com/")
                                         and "sign-on" not in url)
                                        or "launchpad" in url,
                            timeout=180_000,
                        )
                    except Exception:
                        pass
            else:
                _log("waiting for SSO / MFA completion (up to 3 min) ...")
                try:
                    page.wait_for_url("*security.cisco.com*", timeout=timeout_ms)
                except Exception:
                    pass

            if ("security.cisco.com" not in page.url or "sign-on" in page.url) \
                    and "launchpad" not in page.url:
                raise RuntimeError(
                    f"Login did not reach SCC — stuck at: {page.url[:100]}"
                )

        _log(f"on SCC: {page.url[:80]}")
        _save_scc_session(ctx, _log)

        # ── Step 3: org selection modal ──────────────────────────────────────
        # SCC shows an org picker when the account manages multiple orgs.
        # The tile is labelled with the org slug (e.g. "pseudoco-504").
        page.wait_for_timeout(3000)
        if org_number:
            org_slug = f"pseudoco-{org_number}"
            _log(f"looking for org tile '{org_slug}' ...")
            org_selectors = [
                f"[data-testid*='{org_number}']",
                f"button:has-text('{org_slug}')",
                f"a:has-text('{org_slug}')",
                f"div[role='button']:has-text('{org_slug}')",
                f"li:has-text('{org_slug}')",
                f":has-text('{org_slug}')",
                # fallback — any element containing just the number
                f"button:has-text('{org_number}')",
                f"a:has-text('{org_number}')",
            ]
            org_clicked = False
            for sel in org_selectors:
                try:
                    lc = page.locator(sel).first
                    lc.wait_for(state="visible", timeout=5_000)
                    lc.click(timeout=5_000)
                    _log(f"org tile clicked via: {sel!r}")
                    org_clicked = True
                    page.wait_for_timeout(3000)
                    break
                except Exception:
                    continue
            if not org_clicked:
                _log("WARN: org selector not found — may already be on correct org")

        # ── Step 4: extract Okta token ───────────────────────────────────────
        def _get_okta_token():
            try:
                return page.evaluate(
                    "(() => { try {"
                    "  const raw = sessionStorage.getItem('okta-token-storage');"
                    "  if (!raw) return '';"
                    "  const obj = JSON.parse(raw);"
                    "  return (obj.accessToken && obj.accessToken.accessToken) || '';"
                    "} catch(e) { return ''; } })()"
                )
            except Exception:
                return ""

        okta_token = _get_okta_token()
        if not okta_token:
            page.wait_for_timeout(3000)
            okta_token = _get_okta_token()
        if not okta_token:
            # Also try localStorage (some Okta versions store there)
            try:
                okta_token = page.evaluate(
                    "(() => { try {"
                    "  const raw = localStorage.getItem('okta-token-storage');"
                    "  if (!raw) return '';"
                    "  const obj = JSON.parse(raw);"
                    "  return (obj.accessToken && obj.accessToken.accessToken) || '';"
                    "} catch(e) { return ''; } })()"
                )
            except Exception:
                pass
        if not okta_token:
            _log("WARN: Okta token not in SCC sessionStorage/localStorage — "
                 "SA steps will be skipped (non-fatal for Duo-only setup)")
        else:
            _log("Okta token extracted from SCC sessionStorage")

        # ── Step 5: navigate to Duo admin via Products → Duo Security → Duo Admin ──
        # Correct path: Products → "Duo Security" lands on security.cisco.com/duo/dashboard/
        # Then from that page click the "Duo Admin" / "Admin Panel" link to reach
        # admin-XXXX.duosecurity.com
        _log("navigating Products → Duo Security ...")
        duo_page = None

        # Open the Products menu
        for prod_sel in [
            "a:has-text('Products')",
            "button:has-text('Products')",
            "nav >> text=Products",
            "[aria-label='Products']",
            "text=Products",
        ]:
            try:
                lc = page.locator(prod_sel)
                if lc.count() > 0:
                    lc.first.click(timeout=5_000)
                    page.wait_for_timeout(800)
                    _log(f"Products menu opened via: {prod_sel!r}")
                    break
            except Exception:
                continue

        # Click "Duo Security" in the Products menu — this lands on
        # security.cisco.com/duo/dashboard/ (NOT directly on admin-XXXX.duosecurity.com)
        for duo_sel in [
            "a:has-text('Duo Security')",
            "a:has-text('Duo')",
            "text=Duo Security",
            "text=Duo",
        ]:
            try:
                lc = page.locator(duo_sel)
                if lc.count() > 0:
                    lc.first.click(timeout=5_000)
                    page.wait_for_load_state("domcontentloaded", timeout=20_000)
                    _log(f"Duo Security page: {page.url[:80]}")
                    break
            except Exception:
                continue

        # Ensure we're on the Duo Security page within SA — if not, navigate directly
        if "duo" not in page.url.lower():
            _log("Products menu click did not navigate to Duo — going directly to /duo/dashboard/")
            page.goto("https://security.cisco.com/duo/dashboard/",
                      timeout=timeout_ms, wait_until="domcontentloaded")
        page.wait_for_timeout(2000)
        _log(f"Duo Security dashboard page: {page.url[:80]}")

        # ── Step 5b: click "Duo Admin" / "Admin Panel" link on the Duo Security page ──
        _log("looking for Duo Admin link on Duo Security page ...")
        for admin_sel in [
            f"a[href*='{expected_admin}']" if expected_admin else "",
            "a[href*='admin-'][href*='duosecurity']",
            "a:has-text('Duo Admin')",
            "a:has-text('Admin Panel')",
            "a:has-text('Open Duo')",
            "a:has-text('Launch')",
            "button:has-text('Admin')",
        ]:
            if not admin_sel:
                continue
            try:
                lc = page.locator(admin_sel)
                if lc.count() > 0:
                    try:
                        with ctx.expect_page(timeout=15_000) as new_pg:
                            lc.first.click(timeout=5_000)
                        duo_page = new_pg.value
                        duo_page.wait_for_load_state("load", timeout=timeout_ms)
                        _log(f"Duo admin opened in new tab: {duo_page.url[:80]}")
                    except Exception:
                        # same-tab navigation
                        try:
                            page.wait_for_url("*duosecurity.com*", timeout=20_000)
                        except Exception:
                            pass
                        if "duosecurity.com" in page.url:
                            duo_page = page
                            _log(f"Duo admin loaded in same tab: {duo_page.url[:80]}")
                    if duo_page:
                        break
            except Exception:
                continue

        # Fallback: navigate directly to expected admin host
        if duo_page is None and expected_admin:
            _log(f"Duo Admin link not found — navigating directly to {expected_admin}")
            duo_page = ctx.new_page()
            duo_page.goto(f"https://{expected_admin}/",
                          timeout=timeout_ms, wait_until="load")

        if duo_page is None:
            raise RuntimeError("Could not open Duo admin panel via any method")

        if "login" in duo_page.url:
            if scc_password:
                _log("Duo admin landed on login page — attempting direct login ...")
                _duo_admin_direct_login(duo_page, scc_email, scc_password, _log)
            else:
                raise RuntimeError(
                    f"Duo admin landed on login page — SCC SSO did not carry "
                    f"over: {duo_page.url[:80]}"
                )

        # ── Step 6: extract Duo admin session cookies ─────────────────────────
        admin_host_actual = duo_page.url.split("/")[2]
        _log(f"Duo admin host: {admin_host_actual}")

        all_cookies = ctx.cookies()
        duo_cookies = {
            c["name"]: c["value"]
            for c in all_cookies
            if admin_host_actual in c.get("domain", "")
            or c.get("domain", "").lstrip(".") in admin_host_actual
        }
        sid  = duo_cookies.get("sid", "")
        xsrf = duo_cookies.get("_xsrf", "")
        if not sid:
            all_dict = {c["name"]: c["value"] for c in all_cookies}
            sid  = all_dict.get("sid", "")
            xsrf = all_dict.get("_xsrf", "")
            duo_cookies = all_dict  # use full cookie dict for extra_cookies

        # ── Optional pre-close hook (e.g. External Directory setup) ──────────
        if before_close is not None and duo_page is not None:
            try:
                before_close(ctx, duo_page, _log)
            except Exception as _bc_err:
                _log(f"WARN: before_close hook raised: {_bc_err}")

        browser.close()

        if not sid:
            raise RuntimeError(
                "Could not extract 'sid' cookie from Duo admin session"
            )

        _log("Duo admin session cookies extracted — browser closed")
        return {
            "okta_token":   okta_token,
            "duo_sid":      sid,
            "duo_xsrf":     xsrf,
            "admin_host":   admin_host_actual,
            "all_cookies":  duo_cookies,  # all admin-domain cookies (incl. AWSALB sticky)
        }


# ── Playwright UI helpers ─────────────────────────────────────────────────────

def _pw_click_first(page, selectors: list, timeout: int = 8000, log=None) -> bool:
    """Try clicking the first matching selector. Returns True on success."""
    for sel in selectors:
        if not sel:
            continue
        try:
            loc = page.locator(sel).first
            if loc.count() > 0:
                loc.click(timeout=timeout)
                return True
        except Exception as e:
            if log:
                log(f"  selector {sel!r} → {e}")
    return False


def _pw_fill_first(page, selectors: list, value: str, timeout: int = 8000) -> bool:
    """Fill the first matching input/textarea. Returns True on success."""
    for sel in selectors:
        if not sel:
            continue
        try:
            loc = page.locator(sel).first
            if loc.count() > 0:
                loc.fill(value, timeout=timeout)
                return True
        except Exception:
            pass
    return False


def _duo_admin_direct_login(page, email: str, password: str, log=None) -> None:
    """
    Fill the Duo admin login form with email + password.
    page should already be on (or redirecting to) admin-xxx.duosecurity.com/login.
    Raises RuntimeError if still on login page after submission.
    """
    _l = log or (lambda s: print(f"[duo-login] {s}"))
    _l(f"filling Duo admin login form (email={email}) ...")

    # Fill email
    for sel in [
        "input[name='email']",
        "input[type='email']",
        "input[id*='email' i]",
        "input[placeholder*='email' i]",
    ]:
        try:
            lc = page.locator(sel)
            if lc.count() > 0:
                lc.first.fill(email)
                lc.first.press("Enter")
                _l(f"email filled via {sel!r}")
                break
        except Exception:
            continue

    page.wait_for_timeout(2000)

    # Fill password (appears on same page or after email submission)
    for sel in [
        "input[type='password']",
        "input[name='password']",
        "input[id*='password' i]",
        "input[placeholder*='password' i]",
    ]:
        try:
            lc = page.locator(sel)
            if lc.count() > 0:
                lc.first.fill(password)
                lc.first.press("Enter")
                _l(f"password filled via {sel!r}")
                break
        except Exception:
            continue

    # Wait for redirect away from login page
    page.wait_for_timeout(3000)
    if "/login" in page.url:
        raise RuntimeError(
            f"Duo admin login failed — still on login page after credentials: {page.url[:100]}"
        )
    _l(f"Duo admin login successful: {page.url[:80]}")


import re as _re

def _looks_like_sso_stanza(text: str) -> bool:
    """Is this actually an [sso] config stanza, and not something else entirely?

    _pw_get_copy_content matches on a label like "1.2", and :has-text() matches
    ANCESTORS as well as the element, so it can return the wrong node's content.
    On POD-5 it returned the config FILE PATH — 69 characters of
    "C:\\Program Files\\Duo Security Authentication Proxy\\conf\\authproxy.cfg" —
    which was then appended into authproxy.cfg. That invalidated the [cloud]
    section, Duo logged "No valid cloud sections could be found", the service
    died mid-run, and the failure surfaced four steps later as sso_test
    "Invalid credentials".

    A real stanza names the section or carries its key; a filesystem path is
    never either.
    """
    import re as _re_chk
    if not text:
        return False
    t = text.strip()
    if len(t) < 30:                      # the real stanza is ~350 chars
        return False
    if _re_chk.match(r'^[A-Za-z]:\\', t):   # a bare Windows path
        return False
    low = t.lower()
    return ("[sso]" in low) or ("rikey" in low)


def _pw_get_copy_content(page, hint: str, log=None) -> str:
    """
    Extract the text content that a 'Copy' button in a step is copying.
    Tries reading nearby <pre>/<code>/<textarea> before falling back to
    the system clipboard (unreliable in headless mode).
    """
    # Strategy 1: find pre/code/textarea inside any element containing the hint
    for container_sel in [
        f"*:has-text('{hint}') pre",
        f"*:has-text('{hint}') code",
        f"*:has-text('{hint}') textarea",
        f"*:has-text('{hint}') .highlight",
    ]:
        try:
            loc = page.locator(container_sel).first
            if loc.count() > 0:
                text = loc.inner_text(timeout=3000).strip()
                if text and len(text) > 10:
                    if log:
                        log(f"  content from {container_sel!r}: {text[:80]}")
                    return text
        except Exception:
            pass

    # Strategy 2: click the nearby copy button, read clipboard
    try:
        btn = page.locator(f"*:has-text('{hint}') button:has-text('Copy')").first
        if btn.count() > 0:
            btn.click(timeout=5000)
            page.wait_for_timeout(500)
            text = page.evaluate(
                "() => { try { return navigator.clipboard.readText ? "
                "navigator.clipboard.readText() : Promise.resolve(''); } catch(e) { return ''; } }"
            )
            if isinstance(text, str) and len(text) > 10:
                if log:
                    log(f"  content from clipboard: {text[:80]}")
                return text
    except Exception:
        pass

    # Strategy 3: scan all <pre>/<code> on page for known markers
    try:
        for el in reversed(page.locator("pre, code").all()):
            try:
                t = el.inner_text(timeout=2000).strip()
                if any(m in t for m in ("[cloud]", "[sso]", "rikey=", "authproxyctl", "enroll")):
                    if log:
                        log(f"  content from code scan: {t[:80]}")
                    return t
            except Exception:
                pass
    except Exception:
        pass

    return ""


def _open_duo_admin_page(ctx, scc_page, admin_host: str, duo_host: str, log,
                          admin_email: str = "", admin_pass: str = ""):
    """
    Open Duo Admin panel from an already-authenticated SCC browser context.
    Returns the Duo admin Page object.
    """
    import re as _ro2
    duo_page = None

    # Try via SCC Duo dashboard → click admin link
    try:
        scc_page.goto(
            "https://security.cisco.com/duo/dashboard/",
            timeout=60_000,
            wait_until="networkidle",
        )
        scc_page.wait_for_timeout(2000)
        for sel in [
            f"a[href*='{admin_host}']" if admin_host else "",
            "a[href*='admin-'][href*='duosecurity']",
            "a:has-text('Duo Admin')",
            "a:has-text('Admin Panel')",
            "a:has-text('Open Duo')",
        ]:
            if not sel:
                continue
            try:
                lc = scc_page.locator(sel)
                if lc.count() > 0:
                    with ctx.expect_page(timeout=30_000) as new_page_info:
                        lc.first.click(timeout=10_000)
                    duo_page = new_page_info.value
                    duo_page.wait_for_load_state("networkidle", timeout=60_000)
                    log(f"Duo admin opened via SCC link: {duo_page.url[:80]}")
                    break
            except Exception:
                continue
    except Exception as e:
        log(f"WARN: SCC Duo dashboard approach failed: {e}")

    # Fallback: direct navigation to admin host
    if duo_page is None and admin_host:
        log(f"trying direct navigation to https://{admin_host}/ ...")
        duo_page = ctx.new_page()
        duo_page.goto(f"https://{admin_host}/", timeout=60_000, wait_until="networkidle")
        if "login" in duo_page.url.lower():
            if admin_email and admin_pass:
                _duo_admin_direct_login(duo_page, admin_email, admin_pass, log)
            else:
                raise RuntimeError(
                    f"Direct Duo admin navigation landed on login page — {duo_page.url[:80]}"
                )
        log(f"Duo admin loaded directly: {duo_page.url[:80]}")

    if duo_page is None:
        raise RuntimeError("Could not open Duo admin panel via any method")
    return duo_page


# ── Part 1: External Directory setup ─────────────────────────────────────────

def _pw_ext_dir_setup(
    duo_page,
    ap_ikey: str,
    ap_skey: str,
    ap_host: str,
    winrm_session,
    log,
    ad_ip:     str = AD_DC_IP,
    ad_port:   str = AD_DC_PORT,
    ad_base_dn: str = AD_BASE_DN,
) -> tuple[bool, str]:
    """
    Playwright flow: Users → External Directories → Add AD, push [cloud] to
    AD1, Test Connection, configure DC / groups / attrs, Sync Now.
    """
    import re as _rx
    import tempfile as _tmp2
    import os as _os2

    T  = 15_000   # standard element timeout
    TS = 5_000    # short timeout

    # ── Navigate to External Directories ──────────────────────────────────────
    log("navigating to Users → External Directories...")
    try:
        base_url = "/".join(duo_page.url.split("/")[:3])
        duo_page.goto(
            f"{base_url}/admin/directory-sync",
            timeout=T, wait_until="networkidle",
        )
        duo_page.wait_for_timeout(1000)
    except Exception:
        pass

    # If URL nav didn't work, click through nav
    if "directory" not in duo_page.url.lower():
        _pw_click_first(duo_page, [
            "nav a:has-text('Users')", "a:has-text('Users')",
        ], timeout=T, log=log)
        duo_page.wait_for_timeout(800)
        if not _pw_click_first(duo_page, [
            "a:has-text('Directory Sync')",
            "a:has-text('External Directories')",
            "a:has-text('Directories')",
        ], timeout=T, log=log):
            return False, "Could not navigate to External Directories"
        duo_page.wait_for_timeout(1500)

    log(f"page: {duo_page.url[:80]}")
    page_text = duo_page.inner_text("body")

    # ── Idempotency: skip creation if AD directory already exists ─────────────
    dir_exists = (
        "Active Directory" in page_text
        and "Add External Directory" in page_text  # button still present = list loaded
    )

    if dir_exists and "No directories" not in page_text:
        log("AD directory already present — skipping creation, going to Sync Now")
        # Navigate into the existing AD directory
        _pw_click_first(duo_page, [
            "a:has-text('Active Directory')",
            "td:has-text('Active Directory') a",
        ], timeout=TS, log=log)
        duo_page.wait_for_timeout(1500)
    else:
        log("no existing AD directory — starting fresh setup")

        # ── Add External Directory → Active Directory ─────────────────────────
        if not _pw_click_first(duo_page, [
            "button:has-text('Add External Directory')",
            "a:has-text('Add External Directory')",
        ], timeout=T, log=log):
            return False, absent_message("'Add External Directory' button", duo_page)
        duo_page.wait_for_timeout(1000)

        if not _pw_click_first(duo_page, [
            "button:has-text('Active Directory')",
            "a:has-text('Active Directory')",
            "li:has-text('Active Directory')",
            ".card:has-text('Active Directory')",
        ], timeout=T, log=log):
            return False, absent_message("the 'Active Directory' option", duo_page)
        duo_page.wait_for_timeout(1000)

        # Select "Add new connection" radio
        _pw_click_first(duo_page, [
            "input[value='new']",
            "label:has-text('Add new connection') input",
            "input[type='radio']:first-of-type",
        ], timeout=TS, log=log)

        if not _pw_click_first(duo_page, [
            "button:has-text('Continue')",
            "input[type='submit'][value='Continue']",
            "button[type='submit']",
        ], timeout=T, log=log):
            return False, "Could not click Continue"
        duo_page.wait_for_timeout(2000)
        log(f"after Continue: {duo_page.url[:80]}")

        # ── Download pre-configured authproxy.cfg to get [cloud] credentials ─
        log("downloading pre-configured authproxy.cfg ...")
        cloud_ikey, cloud_skey, cloud_host = ap_ikey, ap_skey, ap_host
        try:
            tmp_dir = _tmp2.mkdtemp()
            with duo_page.expect_download(timeout=20_000) as dl_info:
                _pw_click_first(duo_page, [
                    "a:has-text('download a pre-configured file')",
                    "button:has-text('download a pre-configured file')",
                    "a:has-text('pre-configured')",
                    "a[download]",
                ], timeout=T, log=log)
            dl = dl_info.value
            tmp_path = _os2.path.join(tmp_dir, "authproxy_dl.cfg")
            dl.save_as(tmp_path)
            with open(tmp_path) as fh:
                dl_content = fh.read()
            log(f"downloaded {len(dl_content)} bytes")
            m_ik = _rx.search(r'ikey\s*=\s*(\S+)', dl_content)
            m_sk = _rx.search(r'skey\s*=\s*(\S+)', dl_content)
            m_ah = _rx.search(r'api_host\s*=\s*(\S+)', dl_content)
            if m_ik:
                cloud_ikey = m_ik.group(1)
                log(f"  cloud ikey from file: {cloud_ikey}")
            if m_sk:
                cloud_skey = m_sk.group(1)
            if m_ah:
                cloud_host = m_ah.group(1)
        except Exception as e:
            log(f"WARN: could not download authproxy.cfg ({e}), using existing ap_creds")

        # ── Push clean [cloud] section to AD1 (no service_account_* fields) ──
        log("pushing clean [cloud] authproxy.cfg to AD1 ...")
        clean_cfg = (
            "[cloud]\n"
            f"ikey={cloud_ikey}\n"
            f"skey={cloud_skey}\n"
            f"api_host={cloud_host}\n"
        )
        ok_push, msg_push = _winrm_write_restart_cfg(winrm_session, clean_cfg, log)
        if not ok_push:
            return False, f"authproxy.cfg push failed: {msg_push}"
        log(f"authproxy push: {msg_push}")

        # ── Test Connection ───────────────────────────────────────────────────
        log("clicking Test Connection in Duo Admin ...")
        duo_page.wait_for_timeout(4000)   # give proxy time to start
        _pw_click_first(duo_page, [
            "button:has-text('Test Connection')",
            "a:has-text('Test Connection')",
            "input[value='Test Connection']",
        ], timeout=T, log=log)
        log("waiting for Test Connection result (up to 60 s) ...")
        for _ in range(12):
            duo_page.wait_for_timeout(5000)
            ct = duo_page.inner_text("body")
            if any(kw in ct for kw in ["Connected", "✓", "check", "Success", "connected"]):
                log("Test Connection: ✓ Connected")
                break
        else:
            log("WARN: Test Connection did not confirm within 60 s — continuing")

        # ── Configure DC ─────────────────────────────────────────────────────
        log("configuring domain controller ...")
        _pw_fill_first(duo_page, [
            "input[name='dc_ip']", "input[name='host']",
            "input[placeholder*='Hostname']", "input[placeholder*='hostname']",
            "input[placeholder*='IP address']", "input[id*='host']",
        ], ad_ip)
        _pw_fill_first(duo_page, [
            "input[name='dc_port']", "input[name='port']",
            "input[placeholder*='port']", "input[placeholder*='Port']",
        ], ad_port)
        _pw_fill_first(duo_page, [
            "input[name='base_dn']", "input[name='base']",
            "input[placeholder*='Base DN']", "input[placeholder*='base_dn']",
        ], ad_base_dn)

        _pw_click_first(duo_page, [
            "button:has-text('Save')", "input[type='submit'][value='Save']",
        ], timeout=T, log=log)
        duo_page.wait_for_timeout(2000)
        log("DC config saved")

        # Navigate back to the directory sync page if needed
        _pw_click_first(duo_page, [
            "a:has-text('Back to AD Sync')",
            "a:has-text('Back to Directory')",
            "a:has-text('Back')",
        ], timeout=TS, log=log)
        duo_page.wait_for_timeout(1500)

    # ── Add groups: IoT, MAIN, PROD ───────────────────────────────────────────
    log("adding groups: IoT, MAIN, PROD ...")
    for grp in AD_GROUPS_TO_ADD:
        _pw_click_first(duo_page, [
            "button:has-text('Add')",
            "a:has-text('Add Group')", "button:has-text('Add Group')",
        ], timeout=TS, log=log)
        duo_page.wait_for_timeout(400)
        _pw_fill_first(duo_page, [
            "input[placeholder*='group']", "input[placeholder*='Group']",
            "input[type='text']:last-of-type",
        ], grp)
        duo_page.wait_for_timeout(300)
        try:
            duo_page.keyboard.press("Enter")
        except Exception:
            pass
        duo_page.wait_for_timeout(600)
        log(f"  group added: {grp}")

    # ── Add synced attributes ─────────────────────────────────────────────────
    log("adding synced attributes: givenname, sn ...")
    for attr, _disp in [("givenname", "First Name"), ("sn", "Last Name")]:
        _pw_click_first(duo_page, [
            "button:has-text('Add Attribute')", "a:has-text('Add Attribute')",
        ], timeout=TS, log=log)
        duo_page.wait_for_timeout(400)
        _pw_fill_first(duo_page, [
            "input[placeholder*='attribute']", "input[placeholder*='Attribute']",
            "input[type='text']:last-of-type",
        ], attr)
        duo_page.wait_for_timeout(300)
        try:
            duo_page.keyboard.press("Enter")
        except Exception:
            pass
        duo_page.wait_for_timeout(600)
        log(f"  attribute added: {attr}")

    # ── Complete Setup ────────────────────────────────────────────────────────
    log("clicking Complete Setup ...")
    _pw_click_first(duo_page, [
        "button:has-text('Complete Setup')", "a:has-text('Complete Setup')",
        "input[value='Complete Setup']",
    ], timeout=T, log=log)
    duo_page.wait_for_timeout(2000)

    # ── Sync Now ──────────────────────────────────────────────────────────────
    log("clicking Sync Now ...")
    _pw_click_first(duo_page, [
        "button:has-text('Sync Now')", "a:has-text('Sync Now')",
        "button:has-text('Sync')",
    ], timeout=T, log=log)
    duo_page.wait_for_timeout(3000)

    log("External Directory setup complete")
    return True, "AD directory configured, groups/attrs added, Sync Now triggered"


# ── Part 2: SSO Auth Proxy setup ─────────────────────────────────────────────

def _pw_sso_ext_auth_setup(
    duo_page,
    winrm_session,
    permitted_domain: str,
    log,
    ad_ip:      str = AD_DC_IP,
    ad_port:    str = AD_DC_PORT,
    ad_base_dn: str = AD_BASE_DN,
) -> tuple[bool, str]:
    """
    Playwright flow: Applications → SSO Settings → External Auth Sources →
    Add Active Directory → copy [sso] config → push to AD1 → run enrollment
    → verify Connected → configure DC → permitted domain → routing rule.
    """
    import re as _rs2

    T  = 15_000
    TS = 5_000

    # ── Navigate to Applications → SSO Settings ───────────────────────────────
    log("navigating to Applications → SSO Settings ...")
    try:
        base_url = "/".join(duo_page.url.split("/")[:3])
        # /admin/sso is a legacy path that does not carry the sources table —
        # the "Add source" button simply is not on it, which is why creating
        # the source failed with "Could not find '+ Add Source' button" even
        # though the button exists on the real page.
        duo_page.goto(
            f"{base_url}/sso?selected_tab=authentication_sources",
            timeout=T, wait_until="load",
        )
        duo_page.wait_for_timeout(9_000)
    except Exception:
        pass

    if "sso" not in duo_page.url.lower():
        _pw_click_first(duo_page, [
            "nav a:has-text('Applications')", "a:has-text('Applications')",
        ], timeout=T, log=log)
        duo_page.wait_for_timeout(800)
        if not _pw_click_first(duo_page, [
            "a:has-text('SSO Settings')", "a:has-text('SSO')",
            "a:has-text('Single Sign-On')",
        ], timeout=T, log=log):
            return False, "Could not navigate to SSO Settings"
        duo_page.wait_for_timeout(2000)
    log(f"SSO Settings: {duo_page.url[:80]}")

    # ── External Authentication Sources tab ───────────────────────────────────
    log("clicking External Authentication Sources tab ...")
    _pw_click_first(duo_page, [
        "a:has-text('External Authentication Sources')",
        "button:has-text('External Authentication Sources')",
        "[role='tab']:has-text('External')",
        ".nav-tabs a:has-text('External')",
    ], timeout=T, log=log)
    duo_page.wait_for_timeout(1500)

    page_text = duo_page.inner_text("body")
    ad_already_added = (
        "Active Directory" in page_text
        and ("Enabled" in page_text or "Connected" in page_text)
    )

    if ad_already_added:
        log("AD ext auth source already present — skipping add flow")
        _pw_click_first(duo_page, [
            "a:has-text('Active Directory')",
            "td:has-text('Active Directory') a",
        ], timeout=TS, log=log)
        duo_page.wait_for_timeout(1500)
    else:
        # ── Add Source → Add Active Directory ────────────────────────────────
        log("adding Active Directory as external auth source ...")
        if not _pw_click_first(duo_page, [
            "button:has-text('Add source')", "a:has-text('Add source')",
            "button:has-text('Add Source')", "a:has-text('Add Source')",
            "button:has-text('+ Add Source')",
        ], timeout=T, log=log):
            return False, absent_message("the '+ Add Source' button", duo_page)
        duo_page.wait_for_timeout(800)

        if not _pw_click_first(duo_page, [
            "button:has-text('Add Active Directory')",
            "a:has-text('Add Active Directory')",
            "li:has-text('Active Directory')",
        ], timeout=T, log=log):
            return False, absent_message("the '+ Add Active Directory' option", duo_page)
        duo_page.wait_for_timeout(1500)

        # Accept the Privacy Statement. It is a CHECKBOX (id/name
        # "tos-checkbox"), not an Accept/Agree button — and "Configure Active
        # Directory" stays disabled until it is ticked, which is why clicking
        # that button timed out with "Could not click 'Configure Active
        # Directory'". Verified against the live page.
        ticked = duo_page.evaluate("""() => {
            const i = Array.from(document.querySelectorAll('input[type=checkbox]'))
                .find(x => x.getClientRects().length &&
                           /tos|privacy|agree|accept/i.test((x.name||'') + (x.id||'')));
            if (!i) return 'absent';
            if (i.checked) return 'already';
            i.setAttribute('data-tos', '1');
            return 'todo';
        }""")
        if ticked == "todo":
            _duo_mclick(duo_page, selector='input[data-tos="1"]')
            duo_page.wait_for_timeout(1500)
            duo_page.evaluate("""() => document.querySelectorAll('[data-tos]')
                .forEach(e => e.removeAttribute('data-tos'))""")
        log(f"privacy statement checkbox: {ticked}")
        if ticked != "absent" and not duo_page.evaluate("""() => Array.from(
                document.querySelectorAll('input[type=checkbox]'))
                .some(x => x.getClientRects().length && x.checked &&
                           /tos|privacy|agree|accept/i.test((x.name||'') + (x.id||'')))"""):
            return False, "could not accept the Privacy Statement checkbox"
        duo_page.wait_for_timeout(800)

        # Configure Active Directory
        if not _pw_click_first(duo_page, [
            "button:has-text('Configure Active Directory')",
            "a:has-text('Configure Active Directory')",
        ], timeout=T, log=log):
            return False, "Could not click 'Configure Active Directory'"
        duo_page.wait_for_timeout(2000)
        log(f"after Configure AD: {duo_page.url[:80]}")

    # The Authentication Proxy is NOT enrolled here. An inline copy of that used
    # to live here: it read the config FILE PATH out of the wrong <pre> and ran
    # `authproxyctl.exe <path>`, a usage error on every POD. Enrolment belongs to
    # duo_enroll_sso_authproxy(), which sso_authsource runs after this.

    # ── Configure AD server: hostname, port, base DN ──────────────────────────
    log("configuring Active Directory server settings ...")
    # Navigate back to External Auth Sources → Active Directory
    _pw_click_first(duo_page, [
        "a:has-text('External Authentication Sources')",
    ], timeout=TS, log=log)
    duo_page.wait_for_timeout(1000)
    _pw_click_first(duo_page, [
        "a:has-text('Active Directory')",
        "td:has-text('Active Directory') a",
    ], timeout=TS, log=log)
    duo_page.wait_for_timeout(1500)
    try:
        duo_page.evaluate("window.scrollTo(0, document.body.scrollHeight / 2)")
    except Exception:
        pass

    _pw_fill_first(duo_page, [
        "input[name='host']", "input[name='dc_ip']",
        "input[placeholder*='Hostname']", "input[placeholder*='hostname']",
        "input[placeholder*='IP']",
    ], ad_ip)
    _pw_fill_first(duo_page, [
        "input[name='port']", "input[name='dc_port']",
        "input[placeholder*='port']", "input[placeholder*='Port']",
    ], ad_port)
    _pw_fill_first(duo_page, [
        "input[name='base_dn']", "input[name='base']",
        "input[placeholder*='Base DN']", "input[placeholder*='Base DN(s)']",
    ], ad_base_dn)
    _pw_click_first(duo_page, [
        "button:has-text('Save and enable')",
        "button:has-text('Save and Enable')",
        "input[value='Save and enable']",
        "button:has-text('Save')",
    ], timeout=T, log=log)
    duo_page.wait_for_timeout(2000)
    log("AD server settings saved + enabled")

    # ── Permitted Domains ─────────────────────────────────────────────────────
    log(f"adding permitted email domain: {permitted_domain} ...")
    # Navigate to SSO Settings main page
    try:
        base_url = "/".join(duo_page.url.split("/")[:3])
        duo_page.goto(f"{base_url}/admin/sso", timeout=T, wait_until="networkidle")
    except Exception:
        _pw_click_first(duo_page, [
            "a:has-text('SSO Settings')", "a:has-text('Single Sign-On')",
        ], timeout=TS, log=log)
    duo_page.wait_for_timeout(1500)

    # Scroll to Permitted Domains section
    try:
        duo_page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
    except Exception:
        pass
    duo_page.wait_for_timeout(500)

    _pw_click_first(duo_page, [
        "button:has-text('Add email domain')",
        "a:has-text('Add email domain')",
        "button:has-text('+ Add email domain')",
    ], timeout=T, log=log)
    duo_page.wait_for_timeout(400)
    _pw_fill_first(duo_page, [
        "input[placeholder*='domain']", "input[placeholder*='Domain']",
        "input[type='text']:last-of-type",
    ], permitted_domain)
    duo_page.wait_for_timeout(300)
    _pw_click_first(duo_page, [
        "button:has-text('Add')", "input[type='submit'][value='Add']",
    ], timeout=TS, log=log)
    duo_page.wait_for_timeout(1000)
    log(f"permitted domain '{permitted_domain}' added")

    # ── Routing Rules: set Active Directory as default ─────────────────────────
    log("setting Active Directory as default authentication source ...")
    _pw_click_first(duo_page, [
        "[role='tab']:has-text('Routing')", "a:has-text('Routing Rules')",
        "button:has-text('Routing Rules')",
    ], timeout=T, log=log)
    duo_page.wait_for_timeout(1500)

    try:
        sel_loc = duo_page.locator("select").first
        if sel_loc.count() > 0:
            sel_loc.select_option(label="Active Directory")
        else:
            # Try a custom select widget
            _pw_click_first(duo_page, [
                ".select2-selection", "[class*='select']",
            ], timeout=TS, log=log)
            duo_page.wait_for_timeout(500)
            _pw_click_first(duo_page, [
                "li:has-text('Active Directory')",
                "option:has-text('Active Directory')",
            ], timeout=TS, log=log)
    except Exception as e:
        log(f"WARN: routing rule dropdown: {e}")

    _pw_click_first(duo_page, [
        "button:has-text('Save')", "input[type='submit'][value='Save']",
    ], timeout=T, log=log)
    duo_page.wait_for_timeout(1500)
    log("routing rule saved: Active Directory as default")

    # ── Verify Active Directory is Enabled ────────────────────────────────────
    log("verifying Active Directory source is Enabled ...")
    _pw_click_first(duo_page, [
        "a:has-text('External Authentication Sources')",
    ], timeout=TS, log=log)
    duo_page.wait_for_timeout(1000)
    _pw_click_first(duo_page, [
        "a:has-text('Active Directory')",
    ], timeout=TS, log=log)
    duo_page.wait_for_timeout(1500)

    body = duo_page.inner_text("body")
    if "Enabled" not in body:
        log("enabling Active Directory source ...")
        _pw_click_first(duo_page, [
            "button:has-text('Enable Source')",
            "a:has-text('Enable Source')",
            "button:has-text('Enable')",
        ], timeout=T, log=log)
        duo_page.wait_for_timeout(1500)
        log("Active Directory source enabled")
    else:
        log("Active Directory source already Enabled ✓")

    return True, "SSO Auth Proxy: AD source enabled, permitted domain added, routing rule set"


# ── Pure-API authproxy config push (no browser required) ─────────────────────

AD_CLIENT_HOST    = "198.18.5.102"
AD_CLIENT_PORT    = "389"
AD_CLIENT_BASE_DN = "DC=corp,DC=pseudoco,DC=com"


def duo_push_authproxy_config(
    pod_id: str,
    db_path: str,
    log=None,
) -> tuple[bool, str]:
    """
    Push authproxy.cfg to AD1 via WinRM, then restart DuoAuthProxy.

    Priority:
      1. If org_credentials.authproxy_cfg is non-empty in the DB, push it verbatim.
         This is the preferred path — the file was downloaded from Duo Admin portal
         once per org (includes [cloud], [ad_client], and optionally [sso]).
      2. Otherwise, fall back to building the cfg dynamically from authproxy_ikey/skey
         (fetching/creating an Auth Proxy integration via Duo Admin API if needed).

    Does NOT require a browser session or Cisco Okta MFA.

    Returns (ok, message).
    """
    import sqlite3 as _sq4
    import re as _re4

    _log = log or (lambda s: print(f"     [authproxy-push] {s}"))
    _owned = _duo_scc_owner(pod_id, db_path)
    if _owned:
        _log(f"✗ refused: {_owned}")
        return False, f"refused: {_owned}"

    # ── 1. Load credentials from DB ──────────────────────────────────────────
    _log("loading credentials from DB ...")
    try:
        with contextlib.closing(_sq4.connect(db_path)) as conn, conn:
            conn.row_factory = _sq4.Row
            pod_row = conn.execute(
                "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
            ).fetchone()
            if not pod_row:
                return False, f"POD {pod_id!r} not found in DB"
            scc_org = pod_row["scc_org"] or ""
            m = _re4.search(r"pseudoco-(\d+)", scc_org)
            if not m:
                return False, f"Cannot determine org number from scc_org={scc_org!r}"
            org_num = m.group(1)
            oc_row = conn.execute(
                "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
            ).fetchone()
            if not oc_row:
                return False, f"No org credentials for org {org_num}"
            oc = dict(oc_row)
    except Exception as e:
        return False, f"DB read error: {e}"

    # ── 2. Determine authproxy.cfg content ───────────────────────────────────────
    # Path A: pre-stored cfg from DB (downloaded from Duo Admin portal).
    #   Use this when authproxy_cfg is populated — includes [cloud], [ad_client],
    #   and optionally [sso].  No Admin API call needed.
    # Path B: build dynamically — session-scoped org; fetch/create auth proxy
    #   integration via Admin API (only [cloud] + [ad_client]).
    stored_cfg = oc.get("authproxy_cfg", "").strip()
    if stored_cfg:
        _log(f"using pre-stored authproxy.cfg from DB ({len(stored_cfg)} bytes) ...")
        cfg = stored_cfg
    else:
        _log("building authproxy.cfg dynamically (no pre-stored cfg in DB) ...")

        duo_ikey = oc.get("duo_ikey",  "").strip()
        duo_skey = oc.get("duo_skey",  "").strip()
        duo_host = oc.get("duo_host",  "").strip()

        if not duo_host:
            return False, "duo_host not configured for this org — run duo_setup first"
        if not duo_ikey or not duo_skey:
            return False, "Duo Admin API credentials not configured — run duo_setup first"

        _log("fetching Auth Proxy integration from Duo API ...")
        creds = duo_get_authproxy_creds(duo_ikey, duo_skey, duo_host)
        if not creds:
            _log("no existing auth proxy integration — creating new one ...")
            creds = duo_create_authproxy_integration(duo_ikey, duo_skey, duo_host, log=_log)
        if not creds:
            return False, "Could not find or create Auth Proxy integration in Duo"
        ap_ikey = creds["ikey"]
        ap_skey = creds["skey"]
        _log(f"auth proxy ikey: {ap_ikey}")
        try:
            with contextlib.closing(_sq4.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE org_credentials SET authproxy_ikey=?, authproxy_skey=? "
                    "WHERE org_number=?",
                    (ap_ikey, ap_skey, org_num),
                )
                conn.commit()
            _log("saved authproxy_ikey/skey to DB")
        except Exception as e:
            _log(f"WARN: could not save authproxy creds to DB: {e}")

        # The guide's authproxy.cfg is [cloud] + [sso] ONLY — it has students
        # "select all and delete the [sso] and [cloud] configuration" and paste
        # those two back, expecting Validate to report "There are no
        # configuration problems" and "No issues detected". [ad_client] is a
        # RADIUS/LDAP client section this lab never uses (ISE serves RADIUS),
        # and its simple bind fails against this DC, so shipping it guarantees
        # the connectivity tool and the Proxy Manager both report problems that
        # nothing in the lab depends on.
        cfg = (
            "[cloud]\n"
            f"ikey={ap_ikey}\n"
            f"skey={ap_skey}\n"
            f"api_host={duo_host}\n"
        )
        _log(f"built authproxy.cfg ({len(cfg)} bytes): [cloud]")

    # ── 3. Connect to AD1 via WinRM ──────────────────────────────────────────
    _log(f"connecting to AD1 ({AD_CLIENT_HOST}) via WinRM ...")
    try:
        winrm_sess = _winrm_connect_for_pod(pod_id, log=_log)
    except Exception as e:
        return False, f"WinRM connect failed: {e}"

    # ── 4. Push cfg + restart service ────────────────────────────────────────
    _log("pushing authproxy.cfg to AD1 and restarting DuoAuthProxy ...")
    ok, msg = _winrm_write_restart_cfg(winrm_sess, cfg, _log)
    if hasattr(winrm_sess, "close"):
        try:
            winrm_sess.close()
        except Exception:
            pass

    path_label = "pre-stored" if stored_cfg else "dynamic"
    if ok:
        _log(f"authproxy push ({path_label}): {msg}")
        return True, f"authproxy.cfg pushed ({path_label}) | {msg}"
    return False, f"authproxy push ({path_label}) failed: {msg}"


def duo_authproxy_enroll_and_update(
    pod_id: str,
    db_path: str,
    log=None,
) -> tuple[bool, str]:
    """
    On fresh AD1 (session reset), run authproxyctl.exe enroll to register
    this proxy instance with Duo and get a fresh rikey.

    Steps:
    1. Load duo_saml_app_ikey from DB
    2. Fetch SAML app secret_key from Duo Admin API
    3. Strip old [sso] from authproxy.cfg on AD1; append new [sso] with ikey/skey/api_host
    4. Run authproxyctl.exe enroll --ikey --skey --api-host → get rikey
    5. Update authproxy.cfg in DB with new rikey
    6. Restart DuoAuthProxy

    Returns (ok, rikey_or_message).
    """
    import sqlite3 as _sq, re as _re
    _log = log or (lambda s: print(f"     [authproxy-enroll] {s}"))
    _owned = _duo_scc_owner(pod_id, db_path)
    if _owned:
        _log(f"✗ refused: {_owned}")
        return False, f"refused: {_owned}"

    # ── 1. Load creds from DB ──────────────────────────────────────────────────
    try:
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.row_factory = _sq.Row
            pod_row = conn.execute(
                "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
            ).fetchone()
            if not pod_row:
                return False, f"POD {pod_id} not found in DB"
            scc_org = pod_row["scc_org"] or ""
            m = _re.search(r"pseudoco-(\d+)", scc_org)
            if not m:
                return False, "Cannot determine org number from scc_org"
            org_num = m.group(1)
            oc = dict(conn.execute(
                "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
            ).fetchone() or {})
    except Exception as e:
        return False, f"DB read error: {e}"

    duo_ikey      = oc.get("duo_ikey", "").strip()
    duo_skey      = oc.get("duo_skey", "").strip()
    duo_host      = oc.get("duo_host", "").strip()
    app_ikey      = oc.get("duo_saml_app_ikey", "").strip()
    authproxy_cfg = oc.get("authproxy_cfg", "").strip()

    if not app_ikey:
        return False, "duo_saml_app_ikey not set in DB — complete step 4 first"
    if not authproxy_cfg:
        return False, "authproxy_cfg not set in DB — complete step 2 first"

    # ── 2. Fetch SAML app secret_key from Duo Admin API ───────────────────────
    _log(f"fetching SAML app secret_key from Duo Admin API (ikey={_mask_key(app_ikey)}) ...")
    try:
        resp = _duo_request(duo_ikey, duo_skey, duo_host,
                            "GET", f"/admin/v1/integrations/{app_ikey}")
        app_skey = resp.get("response", {}).get("secret_key", "")
        if not app_skey:
            raise ValueError("secret_key empty in API response")
        _log(f"secret_key fetched ({len(app_skey)} chars)")
    except Exception as e:
        return False, f"Could not fetch SAML app secret_key: {e}"

    # ── 3. WinRM connect to AD1 ────────────────────────────────────────────────
    _log("WinRM-connecting to AD1 ...")
    try:
        winrm_sess = _winrm_connect_for_pod(pod_id, log=_log)
    except Exception as e:
        return False, f"WinRM connect failed: {e}"

    try:
        # Read current authproxy.cfg from AD1, strip any stale [sso] block
        _log("reading current authproxy.cfg from AD1 ...")
        current_cfg = _winrm_read_file(winrm_sess, AUTHPROXY_CFG_PATH)
        clean_cfg = _re.sub(
            r'\[sso\].*?(?=\[|\Z)', '', current_cfg, flags=_re.DOTALL
        ).rstrip()

        # Append fresh [sso] section (rikey will be written by authproxyctl enroll)
        new_cfg = (
            clean_cfg
            + "\n\n[sso]\n"
            + f"ikey={app_ikey}\n"
            + f"skey={app_skey}\n"
            + f"api_host={duo_host}\n"
        )
        _log("writing updated authproxy.cfg with [sso] section ...")
        ok_write, msg_write = _winrm_write_restart_cfg(winrm_sess, new_cfg, _log)
        if not ok_write:
            return False, f"authproxy.cfg write failed: {msg_write}"
        _log(f"cfg write: {msg_write}")

        # ── 4. Run authproxyctl enroll ─────────────────────────────────────────
        _log("running authproxyctl enroll on AD1 ...")
        enroll_cmd = (
            f"& '{AUTHPROXY_ENROLL_EXE}' enroll "
            f"--ikey {app_ikey} --skey {app_skey} --api-host {duo_host}"
        )
        ok_enroll, enroll_out = _winrm_run_cmd(winrm_sess, enroll_cmd, _log)
        _log(f"enroll output: {enroll_out[:300]}")

        # ── 5. Extract rikey from output and update DB ─────────────────────────
        rikey_m = _re.search(r'rikey[=\s:]+([A-Z0-9]{20,})', enroll_out, _re.IGNORECASE)
        if rikey_m:
            rikey = rikey_m.group(1)
            _log(f"rikey extracted: {rikey}")
            # Update authproxy_cfg in DB with the new rikey
            updated_cfg = _re.sub(
                r'(^\[sso\][^\[]*)',
                lambda mo: mo.group(0).rstrip() + f"\nrikey={rikey}\n",
                new_cfg, flags=_re.MULTILINE | _re.DOTALL,
            )
            try:
                with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                    conn.execute(
                        "UPDATE org_credentials SET authproxy_cfg=?, updated_at=datetime('now') "
                        "WHERE org_number=?",
                        (updated_cfg, org_num)
                    )
                _log("authproxy_cfg updated in DB with new rikey")
            except Exception as e:
                _log(f"WARN: could not update DB: {e}")
        else:
            rikey = ""
            _log("WARN: rikey not found in enroll output — proxy may not be enrolled")

        # ── 6. Restart DuoAuthProxy to activate ───────────────────────────────
        _log("restarting DuoAuthProxy to activate enrollment ...")
        winrm_sess.run_ps(
            "Restart-Service DuoAuthProxy -Force -ErrorAction SilentlyContinue; "
            "Start-Sleep 5; "
            "$s = Get-Service DuoAuthProxy -ErrorAction SilentlyContinue; "
            "if ($s) { Write-Output \"STATUS:$($s.Status)\" }"
        )
        _log("DuoAuthProxy restarted")

    except Exception as e:
        return False, f"Enrollment error: {e}"
    finally:
        try:
            winrm_sess.close()
        except Exception:
            pass

    if rikey:
        return True, f"enrolled OK — rikey={rikey}"
    return False, "enrollment ran but no rikey in output — check AD1 manually"


def duo_admin_portal_configure(
    pod_id: str,
    db_path: str,
    log=None,
) -> tuple[bool, str]:
    """Use Playwright + saved SCC DT cookies to perform Duo admin portal actions.

    Navigates: SCC (DT cookies) → Duo Dashboard → Duo Admin panel, then:
    1. Enables AD auth source at /sso/authsources/ldap/{rikey}
    2. Adds permitted domain corp.pseudoco.com at /sso (Settings tab)
    3. Configures Default routing rule → Active Directory (Routing Rules tab)

    Always returns ok=True (soft-fail on any error).
    """
    import sqlite3 as _sq, re as _re
    _log = log or (lambda s: print(f"     [duo-portal] {s}"))

    # ── Load org creds ─────────────────────────────────────────────────────────
    try:
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.row_factory = _sq.Row
            pod_row = conn.execute(
                "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
            ).fetchone()
            if not pod_row:
                return True, f"POD {pod_id} not found — portal configure skipped"
            scc_org = pod_row["scc_org"] or ""
            m = _re.search(r"pseudoco-(\d+)", scc_org)
            if not m:
                return True, "Cannot determine org number — portal configure skipped"
            org_num = m.group(1)
            oc = dict(conn.execute(
                "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
            ).fetchone() or {})
    except Exception as e:
        return True, f"DB read error (non-fatal): {e}"

    duo_host     = oc.get("duo_host", "").strip()
    scc_org_uuid = oc.get("scc_org_uuid", "").strip()
    authproxy_cfg = oc.get("authproxy_cfg", "").strip()

    if not duo_host:
        return True, "duo_host not set — portal configure skipped"

    m2 = _re.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
    if not m2:
        return True, f"Cannot parse admin host from duo_host={duo_host}"
    admin_host = f"admin-{m2.group(1)}.duosecurity.com"

    rikey = ""
    if authproxy_cfg:
        rm = _re.search(r"^\s*rikey\s*=\s*(\S+)", authproxy_cfg, _re.MULTILINE)
        if rm:
            rikey = rm.group(1)

    if not rikey:
        return True, "No rikey in authproxy_cfg — portal configure skipped"

    if not os.path.exists(_SCC_SESSION_FILE):
        return True, "No saved SCC session — portal configure skipped"

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return True, "Playwright not available — portal configure skipped"

    results = []
    TIMEOUT = 30_000

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--disable-blink-features=AutomationControlled"],
            )
            ctx = browser.new_context(
                ignore_https_errors=True,
                user_agent=(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                ),
                viewport={"width": 1400, "height": 900},
                **_scc_session_kwargs(),
            )
            page = ctx.new_page()
            try:
                # ── Step 1: Authenticate to SCC via DT cookies ────────────────
                _log("loading SCC with saved DT cookies ...")
                try:
                    page.goto("https://security.cisco.com",
                              timeout=60_000, wait_until="domcontentloaded")
                except Exception:
                    page.wait_for_timeout(3000)
                page.wait_for_timeout(3000)

                if "security.cisco.com" not in page.url or "sign-on" in page.url:
                    return True, f"SCC DT session expired (url={page.url[:60]}) — portal configure skipped (re-auth needed)"

                # ── Step 2: Navigate to Duo dashboard to establish admin auth ──
                duo_dash_url = "https://security.cisco.com/duo/dashboard/"
                if scc_org_uuid:
                    duo_dash_url += f"?enterpriseId={scc_org_uuid}"
                _log(f"navigating to Duo dashboard ({duo_dash_url}) ...")
                page.goto(duo_dash_url, timeout=60_000, wait_until="domcontentloaded")
                # Wait up to 20s for SPA to render admin links
                try:
                    page.wait_for_selector(
                        f'a[href*="{admin_host}"], a[href*="duosecurity.com"]',
                        timeout=20_000,
                    )
                    _log(f"admin link appeared on dashboard (url={page.url[:80]})")
                except Exception:
                    _log(f"WARN: no admin link appeared after 20s (url={page.url[:80]})")
                    # Log page title for debugging
                    _log(f"page title: {page.title()[:80]}")

                # ── Step 3: Find admin link and open Duo admin portal ──────────
                admin_page = None
                for link_sel in [
                    f'a[href*="{admin_host}"]',
                    'a[href*="duosecurity.com"]',
                ]:
                    try:
                        link = page.locator(link_sel).first
                        link.wait_for(state="visible", timeout=3000)
                        href = link.get_attribute("href") or ""
                        _log(f"clicking admin link ({link_sel}): {href[:80]} ...")
                        try:
                            with ctx.expect_page(timeout=12_000) as popup_info:
                                link.click()
                            admin_page = popup_info.value
                            admin_page.wait_for_load_state("domcontentloaded", timeout=TIMEOUT)
                            _log(f"admin popup opened: {admin_page.url[:80]}")
                        except Exception as _pe:
                            _log(f"popup exception ({_pe}); checking same-tab navigation ...")
                            page.wait_for_timeout(3000)
                            if admin_host in page.url:
                                admin_page = page
                                _log("admin opened in same tab")
                        break
                    except Exception:
                        continue

                # Fallback: extract admin link from page source
                if not admin_page:
                    _log("no visible admin link — scanning page source ...")
                    content = page.content()
                    found_urls = _re.findall(
                        rf'https?://{_re.escape(admin_host)}/[^"\'\s<>]*', content
                    )
                    if found_urls:
                        admin_url = found_urls[0]
                        _log(f"found admin URL in source: {admin_url[:80]}")
                        try:
                            with ctx.expect_page(timeout=12_000) as popup_info:
                                page.evaluate(f"window.open('{admin_url}', '_blank')")
                            admin_page = popup_info.value
                            admin_page.wait_for_load_state("domcontentloaded", timeout=TIMEOUT)
                            _log(f"admin page opened via window.open: {admin_page.url[:80]}")
                        except Exception as _we:
                            _log(f"window.open failed ({_we}); trying goto ...")
                            page.goto(admin_url, timeout=TIMEOUT, wait_until="domcontentloaded")
                            page.wait_for_timeout(2000)
                            if admin_host in page.url:
                                admin_page = page

                if not admin_page:
                    # Last resort: direct navigation (works if SCC set an SSO cookie)
                    _log(f"trying direct nav to https://{admin_host}/ ...")
                    page.goto(f"https://{admin_host}/", timeout=TIMEOUT,
                              wait_until="domcontentloaded")
                    page.wait_for_timeout(2000)
                    if admin_host in page.url:
                        admin_page = page
                        _log("direct admin navigation succeeded")
                    else:
                        return True, f"cannot reach Duo admin portal (url={page.url[:60]})"

                ap = admin_page  # short alias

                # ── Parse DC/baseDN from authproxy_cfg [ad_client] ────────────
                dc_host = AD_DC_IP
                dc_port = "389"
                base_dn = AD_BASE_DN
                if authproxy_cfg:
                    _h = _re.search(r"^\s*host\s*=\s*(\S+)", authproxy_cfg, _re.MULTILINE)
                    _p = _re.search(r"^\s*port\s*=\s*(\d+)", authproxy_cfg, _re.MULTILINE)
                    _b = _re.search(r"^\s*base_dn\s*=\s*(\S+)", authproxy_cfg, _re.MULTILINE)
                    if _h: dc_host = _h.group(1)
                    if _p: dc_port = _p.group(1)
                    if _b: base_dn = _b.group(1)

                # ── Action 0: Enrollment — generate code if proxy not connected ─
                # Navigate to auth source page, find the auth proxy row, check
                # connection status. If "Not connected", generate a fresh
                # enrollment code from the portal and run the exe via WinRM.
                authsrc_url = f"https://{admin_host}/sso/authsources/ldap/{rikey}"
                _log(f"navigating to auth source page: {authsrc_url}")
                ap.goto(authsrc_url, timeout=TIMEOUT, wait_until="domcontentloaded")
                ap.wait_for_timeout(2000)

                try:
                    # Find and navigate to the auth proxy detail page.
                    # The proxy link in the table uses data-testid='link-component'
                    # inside the ldap-authproxies-table. Extract href and navigate
                    # directly to avoid clicking docs/external links.
                    proxy_page_url = None
                    for proxy_link_sel in [
                        "[data-testid='ldap-authproxies-table'] [data-testid='link-component']",
                        "[data-testid='ldap-authproxies-table'] a[href*='authproxies']",
                        "a[href*='/sso/authsources/ldap/'][href*='/authproxies/']",
                    ]:
                        try:
                            pl = ap.locator(proxy_link_sel).first
                            pl.wait_for(state="visible", timeout=5000)
                            href = pl.get_attribute("href") or ""
                            if "/authproxies/" in href:
                                proxy_page_url = href if href.startswith("http") else f"https://{admin_host}{href}"
                                _log(f"found auth proxy page: {proxy_page_url}")
                                break
                        except Exception:
                            continue

                    if not proxy_page_url:
                        _log("WARN: auth proxy link not found in table — skipping enrollment check")
                        results.append("WARN: auth proxy link not found")
                    else:
                        ap.goto(proxy_page_url, timeout=TIMEOUT, wait_until="domcontentloaded")
                        ap.wait_for_timeout(1500)

                        proxy_content = ap.content()
                        if "Not connected" in proxy_content or "not connected" in proxy_content.lower():
                            _log("proxy is NOT connected — generating enrollment code ...")

                            # Click "Generate command" button
                            gen_btn = ap.locator("button:has-text('Generate command')").first
                            gen_btn.wait_for(state="visible", timeout=6000)
                            gen_btn.click()
                            ap.wait_for_timeout(1000)

                            # Confirm dialog
                            confirm_btn = ap.locator(
                                "dialog button:has-text('Generate command'), "
                                "[role='dialog'] button:has-text('Generate command')"
                            ).first
                            confirm_btn.wait_for(state="visible", timeout=6000)
                            confirm_btn.click()
                            ap.wait_for_timeout(2000)

                            # Extract the full command text (contains base64 code)
                            cmd_text = None
                            for cmd_sel in [
                                "[data-testid*='enrollment'], [data-testid*='command']",
                                "pre, code",
                            ]:
                                try:
                                    el = ap.locator(cmd_sel).first
                                    el.wait_for(state="visible", timeout=4000)
                                    cmd_text = el.inner_text()
                                    break
                                except Exception:
                                    continue

                            # Fallback: scan page source for authproxy_update_sso
                            if not cmd_text:
                                content_after = ap.content()
                                m_cmd = _re.search(
                                    r'authproxy_update_sso_enrollment_code\.exe["\s]+([A-Za-z0-9+/=]+)',
                                    content_after
                                )
                                if m_cmd:
                                    cmd_text = m_cmd.group(0)

                            if cmd_text:
                                # Extract the base64 code (long alphanumeric+/= string)
                                m_b64 = _re.search(r'([A-Za-z0-9+/]{40,}={0,2})', cmd_text)
                                if m_b64:
                                    enroll_code = m_b64.group(1)
                                    _log(f"extracted enrollment code ({len(enroll_code)} chars)")

                                    # Run enrollment exe + restart via WinRM
                                    try:
                                        ws = _winrm_connect_for_pod(pod_id, log=_log)
                                        bin_dir = r"C:\Program Files\Duo Security Authentication Proxy\bin"
                                        enroll_exe = rf"{bin_dir}\authproxy_update_sso_enrollment_code.exe"
                                        ps_cmd = (
                                            f"& '{enroll_exe}' '{enroll_code}' 2>&1; "
                                            f"net stop duoauthproxy; net start duoauthproxy"
                                        )
                                        r = ws.run_ps(ps_cmd)
                                        out = r.std_out.decode(errors="replace").strip()
                                        _log(f"enrollment+restart: {out[:300]}")
                                        results.append(f"enrollment code applied: {out[:80]}")
                                    except Exception as _we:
                                        _log(f"WARN: WinRM enrollment failed: {_we}")
                                        results.append(f"WARN: enrollment WinRM error: {_we}")

                                    # Wait and verify connection
                                    ap.wait_for_timeout(15000)
                                    ap.reload()
                                    ap.wait_for_timeout(2000)
                                    post_content = ap.content()
                                    if "Connected to Duo" in post_content:
                                        _log("proxy now Connected to Duo ✓")
                                        results.append("proxy enrolled and Connected to Duo")
                                    else:
                                        _log("WARN: proxy still not connected after enrollment")
                                        results.append("WARN: proxy not connected after enrollment")
                                else:
                                    _log(f"WARN: could not extract base64 from command: {cmd_text[:200]}")
                                    results.append("WARN: enrollment code extraction failed")
                            else:
                                _log("WARN: Generate command UI changed — cannot extract code")
                                results.append("WARN: enrollment code not found in portal")
                        else:
                            _log("proxy already Connected to Duo — skipping enrollment")
                            results.append("proxy Connected to Duo (no enrollment needed)")
                except Exception as _e0:
                    _log(f"WARN: enrollment check error: {_e0}")
                    results.append(f"WARN: enrollment check: {_e0}")

                # ── Action 1: Enable AD auth source ───────────────────────────
                _log(f"navigating to auth source page: {authsrc_url}")
                ap.goto(authsrc_url, timeout=TIMEOUT, wait_until="domcontentloaded")
                ap.wait_for_timeout(2000)

                page_content = ap.content()
                if "Disabled" in page_content and "Enabled" not in page_content.replace("Successfully enabled", ""):
                    _log("auth source is Disabled — clicking Enable source ...")
                    try:
                        enable_btn = ap.locator("button:has-text('Enable source')").first
                        enable_btn.wait_for(state="visible", timeout=6000)
                        enable_btn.click()
                        ap.wait_for_timeout(2000)

                        # Dialog appears — fill domain controller form
                        dialog = ap.locator("dialog, [role='dialog']").first
                        dialog.wait_for(state="visible", timeout=6000)

                        # Fill hostname
                        hostname_input = dialog.locator(
                            "input[placeholder*='Hostname'], input[placeholder*='hostname'], "
                            "input[placeholder*='IP'], input[placeholder*='address']"
                        ).first
                        hostname_input.wait_for(state="visible", timeout=4000)
                        hostname_input.fill(dc_host)

                        # Fill port
                        try:
                            port_input = dialog.locator("input[placeholder*='Port'], input[placeholder*='port']").first
                            port_input.wait_for(state="visible", timeout=3000)
                            port_input.fill(dc_port)
                        except Exception:
                            pass

                        # Fill base DN
                        try:
                            basedn_input = dialog.locator(
                                "input[placeholder*='Base DN'], input[placeholder*='base_dn'], "
                                "input[placeholder*='DC=']"
                            ).first
                            basedn_input.wait_for(state="visible", timeout=3000)
                            basedn_input.fill(base_dn)
                        except Exception:
                            pass

                        # Click "Enable source" in dialog
                        dialog_enable = dialog.locator("button:has-text('Enable source')").first
                        dialog_enable.wait_for(state="visible", timeout=4000)
                        dialog_enable.click()
                        ap.wait_for_timeout(3000)

                        post = ap.content()
                        if "Successfully enabled" in post or "Enabled" in post:
                            results.append("AD auth source enabled")
                            _log("AD auth source enabled ✓")
                        else:
                            results.append("WARN: Enable source — result unclear")
                            _log("WARN: Enable source clicked but outcome unclear")
                    except Exception as _e1:
                        results.append(f"WARN: Enable source error: {_e1}")
                        _log(f"WARN: Enable source exception: {_e1}")
                else:
                    results.append("AD auth source already enabled")
                    _log("auth source already enabled")

                # ── Action 2: Permitted domain (soft-fail) ────────────────────
                try:
                    ap.goto(f"https://{admin_host}/sso?selected_tab=settings",
                            timeout=TIMEOUT, wait_until="domcontentloaded")
                    ap.wait_for_timeout(2000)
                    if "corp.pseudoco.com" in ap.content():
                        results.append("permitted domain corp.pseudoco.com already present")
                        _log("permitted domain already present")
                    else:
                        domain_added = False
                        for input_sel in [
                            "input[placeholder*='domain' i]",
                            "input[name*='domain' i]",
                            "input[id*='domain' i]",
                            "input[type='text'][placeholder*='Add' i]",
                        ]:
                            try:
                                inp = ap.locator(input_sel).first
                                inp.wait_for(state="visible", timeout=4000)
                                inp.fill("corp.pseudoco.com")
                                for confirm_sel in [
                                    "button:has-text('Add domain')",
                                    "button:has-text('Add')",
                                ]:
                                    try:
                                        ap.locator(confirm_sel).first.click()
                                        ap.wait_for_timeout(1500)
                                        domain_added = True
                                        break
                                    except Exception:
                                        continue
                                if not domain_added:
                                    inp.press("Enter")
                                    ap.wait_for_timeout(1500)
                                    domain_added = True
                                break
                            except Exception:
                                continue
                        if domain_added:
                            results.append("permitted domain corp.pseudoco.com added")
                        else:
                            results.append("WARN: permitted domain input not found")
                            _log("WARN: domain input not found")
                except Exception as _e2:
                    results.append(f"WARN: permitted domain error: {_e2}")
                    _log(f"WARN: permitted domain exception: {_e2}")


                # ── Action 3: Configure Default routing rule → Active Directory ──
                # The Default rule uses a React Select (not native <select>).
                # Correct flow: navigate to routing_rules tab → click combobox →
                # click "Active Directory" option → click Save.
                _log("navigating to SSO Routing Rules tab ...")
                ap.goto(
                    f"https://{admin_host}/sso?selected_tab=routing_rules",
                    timeout=TIMEOUT, wait_until="domcontentloaded"
                )
                ap.wait_for_timeout(2000)

                rule_configured = False
                try:
                    # Check current value — skip if already Active Directory
                    routing_content = ap.content()
                    if '"Active Directory"' in routing_content or ">Active Directory<" in routing_content:
                        # Check the default rule row specifically
                        default_row = ap.locator(
                            "tr:has-text('Default'), [class*='default']:has-text('Active Directory')"
                        ).first
                        try:
                            row_txt = default_row.inner_text()
                            if "Active Directory" in row_txt:
                                _log("routing rule Default already set to Active Directory")
                                results.append("routing rule Default already Active Directory")
                                rule_configured = True
                        except Exception:
                            pass

                    if not rule_configured:
                        # Click the React Select combobox for the Default rule
                        combobox = ap.locator(
                            "[data-testid='routing-rules-default-authsource-input'] [role='combobox'], "
                            "[data-testid='routing-rules-default-authsource-input'] input"
                        ).first
                        combobox.wait_for(state="visible", timeout=6000)
                        combobox.click()
                        ap.wait_for_timeout(1000)
                        _log("clicked routing rule combobox")

                        # Click "Active Directory" option
                        ad_option = ap.locator(
                            "[role='option']:has-text('Active Directory'), "
                            "[class*='option']:has-text('Active Directory')"
                        ).first
                        ad_option.wait_for(state="visible", timeout=5000)
                        ad_option.click()
                        ap.wait_for_timeout(1000)
                        _log("selected Active Directory from dropdown")

                        # Click Save
                        save_btn = ap.locator("button:has-text('Save')").first
                        save_btn.wait_for(state="visible", timeout=4000)
                        save_btn.click()
                        ap.wait_for_timeout(2000)

                        # Verify saved
                        post_routing = ap.content()
                        if "Changes have been saved" in post_routing or "Active Directory" in post_routing:
                            rule_configured = True
                            _log("routing rule saved: Active Directory ✓")
                            results.append("routing rule Default→Active Directory saved")
                        else:
                            results.append("WARN: routing rule Save clicked but outcome unclear")
                            _log("WARN: routing rule save outcome unclear")
                except Exception as _e3:
                    results.append(f"WARN: routing rule error: {_e3}")
                    _log(f"WARN: routing rule exception: {_e3}")

            except Exception as e:
                results.append(f"portal error: {e}")
                _log(f"WARN: Duo admin portal error: {e}")
                import traceback as _tb
                _log(_tb.format_exc()[:400])
            finally:
                try:
                    browser.close()
                except Exception:
                    pass
    except Exception as e:
        return True, f"Playwright launch error: {e}"

    return True, " | ".join(results) if results else "no portal actions taken"


def duo_trigger_ad_sync(
    duo_ikey: str,
    duo_skey: str,
    duo_host: str,
    log=None,
) -> tuple[bool, str]:
    """
    Trigger AD directory sync via Duo Admin API.

    Lists all registered AD sync connectors and triggers syncuser for the first
    one found.  Soft-fails (returns True with warning) if no connector is
    registered yet — the auth proxy may not have called home after restart.

    Returns (ok, message).  Always returns ok=True (soft-fail on any error)
    so it never blocks the pipeline.
    """
    _log = log or (lambda s: print(f"     [duo-dirsync] {s}"))

    if not duo_ikey or not duo_skey or not duo_host:
        _log("WARN: Duo Admin API credentials missing — skipping directory sync")
        return True, "directory sync skipped (no credentials)"

    try:
        resp = _duo_request(duo_ikey, duo_skey, duo_host, "GET",
                            "/admin/v1/users/directorysync")
        directories = resp.get("response", [])
    except Exception as e:
        _log(f"WARN: could not list AD sync connectors ({e}) — skipping sync trigger")
        return True, f"directory sync skipped (list failed: {e})"

    if not directories:
        _log("WARN: no AD sync connectors registered yet — auth proxy may not have called home")
        return True, "directory sync skipped (no connectors registered yet)"

    connector = directories[0]
    # Duo API may use 'directory_key', 'connector_id', or 'integration_key'
    directory_key = (
        connector.get("directory_key")
        or connector.get("connector_id")
        or connector.get("integration_key")
    )
    if not directory_key:
        _log(f"WARN: connector has no key field — keys: {list(connector.keys())}")
        return True, "directory sync skipped (no key in connector response)"

    connector_name = connector.get("name", directory_key)
    _log(f"triggering per-user directory sync for connector {connector_name!r} ({directory_key}) ...")

    # Build user list: try Duo API first, fall back to known lab users
    usernames: list[str] = []
    try:
        all_users = _paginate(duo_ikey, duo_skey, duo_host, "/admin/v1/users")
        usernames = [u.get("username", "") for u in all_users if u.get("username")]
        _log(f"found {len(usernames)} users in Duo")
    except Exception as e:
        _log(f"WARN: could not list Duo users ({e}) — using known lab user list")

    if not usernames:
        usernames = ["kit", "lee", "pat", "nik", "produser", "iotuser", "mainuser", "lin"]
        _log(f"using fallback user list: {usernames}")

    synced, failed = [], []
    from concurrent.futures import ThreadPoolExecutor, as_completed as _asc

    def _sync_one(username):
        try:
            _duo_request(duo_ikey, duo_skey, duo_host, "POST",
                         f"/admin/v1/users/directorysync/{directory_key}/syncuser",
                         {"username": username}, timeout=8)
            return username, True, None
        except Exception as exc:
            return username, False, exc

    with ThreadPoolExecutor(max_workers=len(usernames)) as _pool:
        futures = [_pool.submit(_sync_one, u) for u in usernames]
        for fut in _asc(futures):
            uname, ok, err = fut.result()
            if ok:
                synced.append(uname)
                _log(f"synced: {uname}")
            else:
                failed.append(uname)
                _log(f"WARN: sync failed for {uname!r}: {err}")

    if synced:
        msg = f"directory sync triggered for {len(synced)}/{len(usernames)} users ({','.join(synced)})"
        if failed:
            msg += f"; failed: {','.join(failed)}"
        return True, msg
    # A total failure must not report green. This previously returned ok=True,
    # so the card showed ad_sync ✓ while every syncuser call 404'd and the Duo
    # org stayed empty — the card looked healthy with zero users synced.
    # A partial failure is still tolerated above; only "nothing worked" fails.
    return False, (f"directory sync failed for all {len(failed)} users — "
                   f"the Auth Proxy is not registered as a directory-sync "
                   f"connector (check the [cloud] ikey/skey in authproxy.cfg): {failed}")


# ── Orchestrator ──────────────────────────────────────────────────────────────

def duo_ext_dir_and_sso_setup(
    pod_id: str,
    db_path: str,
    log=None,
) -> tuple[bool, str]:
    """
    Full External Directory (AD sync) + SSO Auth Proxy setup for a POD's Duo org.

    Prerequisite: duo_setup step must have already run (auth proxy installed on
    AD1, ap_ikey/skey stored in org_credentials, idac_url configured).

    Steps:
      Part 1 – External Directory:
        • Users → External Directories → Add AD connection
        • Download pre-configured authproxy.cfg → push clean [cloud] to AD1
        • Test Connection → configure DC (198.18.5.102:389) → add groups/attrs
        • Sync Now
      Part 2 – SSO Auth Proxy:
        • Applications → SSO Settings → External Auth Sources → Add Active Directory
        • Capture [sso] config → append to authproxy.cfg on AD1 → restart
        • Capture enrollment command → run on AD1
        • Verify Connected → configure DC → add permitted domain → set routing rule

    Returns (ok, result_string).
    """
    import sqlite3 as _sq3
    import re as _re3

    _log = log or (lambda s: print(f"     [ext-dir] {s}"))

    # ── 1. Load credentials ───────────────────────────────────────────────────
    _log("loading credentials from DB ...")
    try:
        with contextlib.closing(_sq3.connect(db_path)) as conn, conn:
            conn.row_factory = _sq3.Row
            pod_row = conn.execute(
                "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
            ).fetchone()
            if not pod_row:
                return False, f"POD {pod_id!r} not found in DB"
            scc_org = pod_row["scc_org"] or ""
            m = _re3.search(r"pseudoco-(\d+)", scc_org)
            if not m:
                return False, f"Cannot determine org number from scc_org={scc_org!r}"
            org_num = m.group(1)
            oc_row = conn.execute(
                "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
            ).fetchone()
            if not oc_row:
                return False, f"No org credentials for org {org_num}"
            oc = dict(oc_row)
    except Exception as e:
        return False, f"DB read error: {e}"

    duo_host     = oc.get("duo_host", "").strip()
    idac_url     = oc.get("idac_url", "").strip()
    ap_ikey      = oc.get("authproxy_ikey", "").strip()
    ap_skey      = oc.get("authproxy_skey", "").strip()
    scc_email    = oc.get("scc_email", "").strip()
    scc_password = oc.get("scc_password", "").strip()

    import os as _os
    _in_docker = _os.path.exists("/.dockerenv")

    if not duo_host:
        return False, "Duo host not configured for this org"
    has_direct_creds = bool(scc_email and scc_password)
    if not has_direct_creds:
        if _in_docker and not idac_url:
            return False, "iDAC URL not configured — set it in Org Credentials"
        if not _in_docker and not scc_email:
            return False, "scc_email not configured — set it in Org Credentials"
    if not ap_ikey or not ap_skey:
        return False, "Auth proxy credentials missing — run duo_setup step first"

    import re as _re3b
    m2 = _re3b.search(r"api-([a-z0-9]+)\.duosecurity\.com", duo_host)
    admin_host = f"admin-{m2.group(1)}.duosecurity.com" if m2 else None

    # ── 2. WinRM session (direct in Docker, proxied via VPN container on Mac) ──
    _log(f"connecting to AD1 ({AD_DC_IP}) via WinRM ...")
    try:
        winrm_sess = _winrm_connect_for_pod(pod_id, log=_log)
    except Exception as e:
        return False, f"WinRM connect failed: {e}"

    # ── 3. Playwright browser session ─────────────────────────────────────────
    from playwright.sync_api import sync_playwright

    ok1 = ok2 = False
    msg1 = msg2 = "not started"
    browser_err = None

    with sync_playwright() as p:
        if scc_password:
            # Password mode: use fresh Playwright Chromium (NOT system Chrome) so
            # there are no cached/expired SCC sessions to confuse the login flow.
            # Headless in Docker, visible on Mac.
            _headless_ext = _os.path.exists("/.dockerenv")
            browser = p.chromium.launch(
                headless=bool(_headless_ext),
                args=["--disable-blink-features=AutomationControlled"],
            )
            ctx = browser.new_context(
                ignore_https_errors=True,
                viewport={"width": 1400, "height": 900},
                accept_downloads=True,
                **_scc_session_kwargs(),
            )
        elif _in_docker:
            browser = p.chromium.launch(
                headless=True,
                args=["--disable-blink-features=AutomationControlled"],
            )
            ctx = browser.new_context(
                ignore_https_errors=True,
                user_agent=(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                ),
                viewport={"width": 1400, "height": 900},
                accept_downloads=True,
                **_scc_session_kwargs(),
            )
        else:
            # Mac mode: visible Chrome, no iDAC needed
            browser = p.chromium.launch(
                headless=False,
                channel="chrome",
                args=["--disable-blink-features=AutomationControlled"],
            )
            ctx = browser.new_context(
                ignore_https_errors=True,
                viewport={"width": 1400, "height": 900},
                accept_downloads=True,
                **_scc_session_kwargs(),
            )
        scc_page = ctx.new_page()
        try:
            # Authenticate and open Duo Admin panel
            if scc_password:
                # Automated SCC login with email+password — no manual MFA wait
                _log(f"SCC password login (email={scc_email}) ...")
                scc_page.goto("https://security.cisco.com/",
                              timeout=60_000, wait_until="domcontentloaded")
                # Wait for any post-load redirect to settle (SCC may redirect to
                # sign-on.security.cisco.com even if domcontentloaded fires early)
                scc_page.wait_for_timeout(3000)
                _log(f"URL after goto+3s: {scc_page.url[:80]}")
                _need_login = ("security.cisco.com" not in scc_page.url
                               or "sign-on" in scc_page.url
                               or "login" in scc_page.url)
                if _need_login:
                    # Wait for Okta SPA to render the login widget (async JS load)
                    _log(f"login page — waiting for email field (Okta SPA) ...")
                    _email_filled = False
                    for _esel in [
                        "input[name='identifier']",
                        "input[autocomplete='username']",
                        "input[type='email']",
                        "input[name='email']",
                        "input[placeholder*='email' i]",
                    ]:
                        try:
                            _lc = scc_page.locator(_esel).first
                            _lc.wait_for(state="visible", timeout=15_000)
                            _lc.fill(scc_email)
                            _lc.press("Enter")
                            _log(f"email filled via {_esel!r}")
                            _email_filled = True
                            break
                        except Exception:
                            continue
                    if not _email_filled:
                        _log(f"WARNING: no email field found — URL: {scc_page.url[:80]}")
                    # After email submit wait for password field to appear (Okta SPA
                    # reveals it on the same page) — up to 10s
                    _log("waiting for password field to appear ...")
                    _pw_lc = None
                    for _psel in [
                        "input[type='password']",
                        "input[name='password']",
                        "input[id*='password' i]",
                        "input[placeholder*='password' i]",
                    ]:
                        try:
                            _lc = scc_page.locator(_psel).first
                            _lc.wait_for(state="visible", timeout=10_000)
                            _pw_lc = _lc
                            _log(f"password field visible via {_psel!r}")
                            break
                        except Exception:
                            continue
                    _log(f"URL before password fill: {scc_page.url[:80]}")
                    if _pw_lc:
                        _pw_lc.fill(scc_password)
                        _pw_lc.press("Enter")
                        _log("password submitted")
                    else:
                        _log("WARNING: no password field found")
                    _log("waiting for post-password redirect (SCC or Duo MFA, up to 30s) ...")
                    try:
                        scc_page.wait_for_url(
                            lambda url: (url.startswith("https://security.cisco.com/")
                                         and "sign-on" not in url)
                                        or "launchpad" in url
                                        or "duosecurity.com/prompt" in url,
                            timeout=30_000,
                        )
                    except Exception:
                        pass
                    # Handle Duo MFA — poll URL every 10s so we can see what the
                    # browser is doing after the push is approved (up to 5 min)
                    if "duosecurity.com/prompt" in scc_page.url or "sign-on" in scc_page.url:
                        _log("*** Duo MFA — LOOK AT THE CHROME BROWSER and approve the push (up to 5 min) ***")
                        import time as _time_mfa
                        _mfa_deadline = _time_mfa.time() + 300
                        while _time_mfa.time() < _mfa_deadline:
                            scc_page.wait_for_timeout(10_000)
                            _cur = scc_page.url
                            _log(f"  browser URL: {_cur[:80]}")
                            if "security.cisco.com" in _cur and "sign-on" not in _cur:
                                _log("  → SCC reached!")
                                break
                            if "launchpad" in _cur:
                                _log("  → Launchpad reached!")
                                break
                        else:
                            _log("  → 5-min timeout waiting for SCC")
                    _log(f"URL after login: {scc_page.url[:80]}")
                    # Guard: must be on SCC — not still on Duo MFA page
                    if ("security.cisco.com" not in scc_page.url
                            or "sign-on" in scc_page.url):
                        raise RuntimeError(
                            f"Did not reach SCC after Duo MFA (push not approved?) "
                            f"— stuck at: {scc_page.url[:80]}"
                        )
                # Org selection
                scc_page.wait_for_timeout(3000)
                org_slug = f"pseudoco-{org_num}"
                _log(f"selecting org tile '{org_slug}' ...")
                for _osel in [
                    f"button:has-text('{org_slug}')",
                    f"a:has-text('{org_slug}')",
                    f"div[role='button']:has-text('{org_slug}')",
                    f"li:has-text('{org_slug}')",
                    f"button:has-text('{org_num}')",
                    f"a:has-text('{org_num}')",
                ]:
                    try:
                        _lc = scc_page.locator(_osel).first
                        _lc.wait_for(state="visible", timeout=5_000)
                        _lc.click(timeout=5_000)
                        _log(f"org clicked via: {_osel!r}")
                        scc_page.wait_for_timeout(3000)
                        break
                    except Exception:
                        continue
                _log(f"SCC loaded: {scc_page.url[:60]}")
                _save_scc_session(ctx, _log)
                # Navigate to Duo admin via SCC SSO
                _log("opening Duo Admin panel via SCC SSO ...")
                duo_page = _open_duo_admin_page(ctx, scc_page, admin_host, duo_host, _log,
                                                admin_email=scc_email, admin_pass=scc_password)
            else:
                # Fall back to SCC-based authentication
                if _in_docker:
                    # Docker: use iDAC URL (handles direct autologin + adaptive card)
                    _log("authenticating via iDAC auto-login URL ...")
                    scc_page = _idac_navigate_to_scc(ctx, scc_page, idac_url, 90_000, _log)
                else:
                    # Mac: navigate directly to security.cisco.com, fill email, select org
                    _log(f"navigating directly to SCC (email={scc_email}, org={org_num}) ...")
                    scc_page.goto("https://security.cisco.com/",
                                  timeout=60_000, wait_until="domcontentloaded")
                    if "security.cisco.com" not in scc_page.url:
                        _log(f"login page detected — filling email: {scc_email}")
                        for _esel in ["input[type='email']", "input[name='email']",
                                      "input[name='identifier']",
                                      "input[placeholder*='email' i]"]:
                            try:
                                _lc = scc_page.locator(_esel)
                                if _lc.count() > 0:
                                    _lc.first.fill(scc_email)
                                    _lc.first.press("Enter")
                                    break
                            except Exception:
                                continue
                        _log("waiting for SSO / MFA (up to 3 min) ...")
                        try:
                            scc_page.wait_for_url("*security.cisco.com*", timeout=180_000)
                        except Exception:
                            if "security.cisco.com" not in scc_page.url:
                                raise RuntimeError(
                                    f"Login did not reach SCC — stuck at: {scc_page.url[:100]}"
                                )
                    # Org selection
                    scc_page.wait_for_timeout(3000)
                    org_slug = f"pseudoco-{org_num}"
                    _log(f"selecting org tile '{org_slug}' ...")
                    for _osel in [
                        f"button:has-text('{org_slug}')",
                        f"a:has-text('{org_slug}')",
                        f"div[role='button']:has-text('{org_slug}')",
                        f"li:has-text('{org_slug}')",
                        f"button:has-text('{org_num}')",
                    ]:
                        try:
                            _lc = scc_page.locator(_osel).first
                            _lc.wait_for(state="visible", timeout=5_000)
                            _lc.click(timeout=5_000)
                            _log(f"org clicked via: {_osel!r}")
                            scc_page.wait_for_timeout(3000)
                            break
                        except Exception:
                            continue
                _log(f"SCC loaded: {scc_page.url[:60]}")
                _save_scc_session(ctx, _log)
                # Open Duo Admin panel
                _log("opening Duo Admin panel ...")
                duo_page = _open_duo_admin_page(ctx, scc_page, admin_host, duo_host, _log,
                                                admin_email=scc_email, admin_pass=scc_password)

            # Part 1: External Directory
            _log("=== Part 1: External Directory (AD sync) ===")
            try:
                ok1, msg1 = _pw_ext_dir_setup(
                    duo_page, ap_ikey, ap_skey, duo_host, winrm_sess, _log,
                )
            except Exception as e:
                ok1, msg1 = False, f"exception: {e}"
            _log(f"Part 1: {'OK' if ok1 else 'FAILED'} — {msg1}")

            # Part 2: SSO Auth Proxy
            _log("=== Part 2: SSO Auth Proxy ===")
            try:
                ok2, msg2 = _pw_sso_ext_auth_setup(
                    duo_page, winrm_sess, SSO_PERMITTED_DOMAIN, _log,
                )
            except Exception as e:
                ok2, msg2 = False, f"exception: {e}"
            _log(f"Part 2: {'OK' if ok2 else 'FAILED'} — {msg2}")

        except Exception as e:
            browser_err = str(e)
            _log(f"browser error: {e}")
        finally:
            browser.close()

    if browser_err:
        return False, f"Browser error: {browser_err}"
    if not ok1 and not ok2:
        return False, f"Both parts failed — Part1: {msg1} | Part2: {msg2}"
    if not ok1:
        return False, f"Partial — Part1 FAILED ({msg1}) | Part2: {msg2}"
    if not ok2:
        return False, f"Partial — Part1 OK | Part2 FAILED ({msg2})"
    return True, f"External Directory + SSO Auth Proxy configured | {msg1} | {msg2}"



# ──────────────────────────────────────────────────────────────────────────────
# Lab guide section 4 — SAML metadata exchange between Duo and Secure Access.
#
# The two sides each need the other's metadata, and neither value can be
# derived:
#   * Duo's entity_id/acs_url are HIDDEN fields populated only by uploading
#     Secure Access's Service Provider XML. Until they are set, Duo silently
#     refuses to persist "Enable for all users".
#   * Secure Access needs Duo's IdP metadata XML, which is offered as a
#     download on the application page. It is NOT at a derivable URL — the
#     SSO host carries a different hash and an extra segment than the admin
#     host (admin-demodemo… vs sso-3d52ddf2.demo.sso…).
#
# Order therefore matters: pull the SP XML from the Secure Access wizard,
# feed it to Duo, and only then take Duo's IdP XML back to Secure Access.
# ──────────────────────────────────────────────────────────────────────────────

# cds comboboxes render their options as plain visible leaves — not <li>,
# not [role=option] — so match on text among leaf nodes.
_LEAF_HIT = """(pat) => {
    const rx = new RegExp(pat, 'i');
    const e = Array.from(document.querySelectorAll('*'))
        .filter(x => x.getClientRects().length && x.children.length === 0 &&
                     rx.test((x.innerText||'').trim()) &&
                     !x.closest('nav') && !x.closest('header'))
        .pop();
    if (!e) return null;
    e.scrollIntoView({block:'center'});
    const r = e.getBoundingClientRect();
    return {x:r.x+r.width/2, y:r.y+r.height/2, txt:(e.innerText||'').trim().slice(0,40)};
}"""


def _leaf_click(page, pattern: str, wait: int = 3_000) -> bool:
    hit = page.evaluate(_LEAF_HIT, pattern)
    if not hit:
        return False
    page.mouse.click(hit["x"], hit["y"])
    page.wait_for_timeout(wait)
    return True


def _duo_form_submit(page, form_id: str = "modify-integration-form") -> bool:
    """Submit a Duo settings form directly.

    Duo's application page is ~5,400px tall and its Save button sits at the
    very bottom. Neither a coordinate click nor Playwright's locator click
    reaches it (scroll_into_view_if_needed times out on the sticky layout),
    and both fail silently — no POST is issued at all. requestSubmit() posts
    the form and its attached file the same way the button would.
    """
    res = page.evaluate("""(fid) => {
        const f = document.getElementById(fid);
        if (!f) return 'missing';
        f.requestSubmit ? f.requestSubmit() : f.submit();
        return 'ok';
    }""", form_id)
    if res != "ok":
        return False
    page.wait_for_timeout(12_000)
    return True


def _duo_read_field(page, name: str) -> str:
    return page.evaluate("""(k) => {
        const i = Array.from(document.querySelectorAll('input,textarea'))
            .find(x => (x.name||'') === k);
        return i ? i.value : '';
    }""", name)


def duo_download_idp_metadata(page, dest: str, log=None) -> str:
    """Save Duo's IdP Security Metadata XML for the current application.

    Replaces the old URL derivation, which guessed sso-{api-hash}.sso and was
    wrong on both the hash and the host shape.
    """
    _log = log or (lambda s: print(f"     [duo-idp] {s}"))
    with page.expect_download(timeout=40_000) as dl:
        page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('button,a'))
                .find(x => /^download xml$/i.test((x.innerText||'').trim()));
            if (b) b.click();
        }""")
    xml = open(dl.value.path(), "rb").read().decode("utf-8", "replace")
    if "EntityDescriptor" not in xml:
        raise RuntimeError(f"downloaded file is not SAML metadata ({len(xml)} bytes)")
    with open(dest, "w") as fh:
        fh.write(xml)
    _log(f"IdP metadata saved ({len(xml)} bytes)")
    return dest


def duo_upload_sp_metadata(page, sp_path: str, log=None) -> tuple[bool, str]:
    """Upload Secure Access's SP XML into Duo and confirm it took.

    entity_id/acs_url are hidden fields; writing to them directly is discarded
    on save, so the file control is the only way in.
    """
    _log = log or (lambda s: print(f"     [duo-sp] {s}"))
    import re as _re

    xml = open(sp_path).read()
    m_e = _re.search(r'entityID="([^"]+)"', xml)
    m_a = _re.search(r'AssertionConsumerService[^>]*Location="([^"]+)"', xml)
    if not (m_e and m_a):
        return False, "SP XML has no entityID / AssertionConsumerService"
    want_e, want_a = m_e.group(1), m_a.group(1)

    if page.locator('input[name="xml_file"]').count() == 0:
        return False, "no Service Provider XML upload control on the application page"
    page.locator('input[name="xml_file"]').first.set_input_files(sp_path)
    page.wait_for_timeout(3_000)
    if not _duo_form_submit(page):
        return False, "could not submit the integration form"

    page.reload(wait_until="load", timeout=45_000)
    page.wait_for_timeout(9_000)
    got_e, got_a = _duo_read_field(page, "entity_id"), _duo_read_field(page, "acs_url")
    if got_e != want_e or got_a != want_a:
        return False, (f"SP metadata did not persist — entity_id={got_e!r} "
                       f"acs_url={got_a!r} (expected {want_e!r} / {want_a!r})")
    _log(f"entity_id={got_e}")
    return True, f"SP metadata applied (entity_id {got_e})"


_EFAU = """() => {
    const i = Array.from(document.querySelectorAll('input[type=checkbox],input[type=radio]'))
        .find(x => { let n = x, t = '';
            for (let k=0;k<4&&n;k++){ n=n.parentElement; if(!n) break;
                t=(n.innerText||''); if(t) break; }
            return /enable for all users/i.test(t); });
    if (!i) return null;
    i.setAttribute('data-ef','1');
    return i.checked;
}"""


def duo_enable_for_all_users(page, log=None) -> tuple[bool, str]:
    """Tick User Access -> Enable for all users, and prove it stuck.

    This silently refuses to save while entity_id/acs_url are unset, so it
    must run after duo_upload_sp_metadata().
    """
    _log = log or (lambda s: print(f"     [duo-access] {s}"))
    state = page.evaluate(_EFAU)
    if state is None:
        return False, "'Enable for all users' control not present"
    if state:
        return True, "already enabled"
    _duo_mclick(page, selector='input[data-ef="1"]')
    page.wait_for_timeout(2_000)
    if not _duo_form_submit(page):
        return False, "could not submit the integration form"
    page.reload(wait_until="load", timeout=45_000)
    page.wait_for_timeout(9_000)
    if not page.evaluate(_EFAU):
        return False, ("'Enable for all users' did not persist — Duo drops it "
                       "when the Service Provider XML is missing")
    _log("enabled for all users")
    return True, "enabled for all users"


def duo_map_username_to_email(page, log=None) -> tuple[bool, str]:
    """Provisioning -> Attribute mapping: userName carries the email address.

    Lab guide: "Edit the userName Application attribute to be Email Address."
    Without it the UPN reaching Secure Access is the sAMAccountName and SSO
    cannot match the user. The visible table is read-only; the editable
    control is the cds combobox on the row, identified by the hidden
    attributeMapping.0.internalName field. Do NOT open "Edit mappings" — that
    is the checklist of WHICH attributes to send, and its modal covers the row.
    """
    _log = log or (lambda s: print(f"     [duo-attr] {s}"))
    page.evaluate("""() => {const b=Array.from(document.querySelectorAll('a,button,[role=tab]'))
        .find(x => (x.innerText||'').trim().toLowerCase()==='provisioning'); if(b)b.click();}""")
    page.wait_for_timeout(8_000)

    if _duo_read_field(page, "attributeMapping.0.internalName") == "email":
        return True, "already mapped to Email Address"

    hit = page.evaluate("""() => {
        const h = document.querySelector('input[name="attributeMapping.0.internalName"]');
        if (!h) return null;
        let row = h;
        for (let k=0;k<8&&row;k++){ row=row.parentElement; if(!row) break;
            if (row.querySelector('[role=combobox]')) break; }
        const cb = row && row.querySelector('[role=combobox]');
        if (!cb) return null;
        cb.scrollIntoView({block:'center'});
        const r = cb.getBoundingClientRect();
        return {x:r.x+r.width/2, y:r.y+r.height/2, cur:(cb.innerText||'').trim()};
    }""")
    if not hit:
        return False, absent_message("the attribute-mapping combobox on the "
                                     "Provisioning tab", page)
    page.mouse.click(hit["x"], hit["y"])
    page.wait_for_timeout(4_000)
    if not _leaf_click(page, "^email address$"):
        return False, absent_message("'Email Address' in the attribute combobox", page)
    if not _duo_form_submit(page, "outbound-scim-configuration"):
        return False, "could not submit the SCIM configuration form"

    page.reload(wait_until="load", timeout=45_000)
    page.wait_for_timeout(9_000)
    page.evaluate("""() => {const b=Array.from(document.querySelectorAll('a,button,[role=tab]'))
        .find(x => (x.innerText||'').trim().toLowerCase()==='provisioning'); if(b)b.click();}""")
    page.wait_for_timeout(8_000)
    got = _duo_read_field(page, "attributeMapping.0.internalName")
    if got != "email":
        return False, f"attribute mapping did not persist (internalName={got!r})"
    _log("userName -> Email Address")
    return True, "userName mapped to Email Address"


# ── Secure Access SSO wizard ──────────────────────────────────────────────────

def sa_sso_already_configured(t, sa_org: str, ent: str) -> bool:
    """True when the SSO authentication card already lists a configuration.

    Re-running the wizard over a live configuration is not idempotent — the
    card switches its action from "Add SSO authentication" to "Configure",
    which opens an edit view rather than the three-step wizard.
    """
    # Must go through the render-verified navigation. Doing its own goto and
    # reading the text too early makes an unrendered page look like "no SSO
    # configuration", after which the caller walks into the wizard and dies on
    # "no Configure / Add SSO authentication control". Raise rather than
    # guess — an unsettled page is UNKNOWN, not absent.
    if not _sa_config_page(t, sa_org, ent):
        raise RuntimeError("Secure Access configuration page never rendered its "
                           "cards — cannot tell whether SSO is already configured")
    return "DuoSSO" in (_scc_text(t) or "").split("SSO authentication")[-1]


def _saml_entity_host(xml: str) -> str:
    """Lower-cased host of the entityID in SAML metadata; '' if there is none.

    For Duo's IdP metadata this is the org's SSO host (sso-<hash>.demo.sso...),
    which is what tells one Duo org apart from another — every org on the lab
    deployment shares api-demodemo, so the API host cannot.
    """
    m = re.search(r'entityID\s*=\s*"([^"]+)"', xml or "")
    return urllib.parse.urlparse(m.group(1)).netloc.lower() if m else ""


def _sa_sp_metadata_xml() -> str:
    """Secure Access's Service Provider metadata, built from its constants.

    Used when Secure Access already holds an SSO configuration, so its wizard
    (the normal source of this file) cannot be walked. entity/ACS are the same
    for every org, and they are all duo_upload_sp_metadata() reads.
    """
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
        f'entityID="{SA_SP_ENTITY_ID}">\n'
        '  <md:SPSSODescriptor protocolSupportEnumeration='
        '"urn:oasis:names:tc:SAML:2.0:protocol">\n'
        '    <md:AssertionConsumerService '
        'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location="{SA_SP_ACS_URL}" index="0"/>\n'
        '  </md:SPSSODescriptor>\n'
        '</md:EntityDescriptor>\n'
    )


def sa_sso_idp_host(t, sa_org: str, ent: str, name: str = "DuoSSO",
                    log=None) -> str:
    """Host of the Duo SSO endpoint Secure Access's SSO configuration sends
    users to, or '' when it cannot be determined.

    Secure Access does not show the IdP entity on the card ("Entity Id
    Disabled"), so ask the configuration itself: Test Configuration opens the
    IdP's login page, and its host names the Duo org. Nothing is typed into it.

    Why this exists (POD-8, 2026-09-28): Secure Access kept an SSO
    configuration from a Duo org that dCloud had since replaced. "Is SSO
    configured?" said yes, so sso_saml skipped, and every login went to the
    dead org — where the password came back "Invalid credentials" without the
    auth proxy ever seeing a request.
    """
    _log = log or (lambda s: print(f"     [sa-sso] {s}"))
    if not _sa_config_page(t, sa_org, ent):
        _log("IdP check: configuration page never rendered")
        return ""
    if not _sa_expand_row(t, name):
        _log(f"IdP check: could not expand the {name} row")
        return ""
    hit = t.evaluate(_LEAF_HIT, "^test configuration$")
    if not hit:
        _log("IdP check: no Test Configuration control on the expanded row")
        return ""
    with t.context.expect_page(timeout=30_000) as info:
        t.mouse.click(hit["x"], hit["y"])
    popup = info.value
    try:
        popup.wait_for_load_state("load", timeout=30_000)
        # The popup can pass through Secure Access's own redirect first.
        for _ in range(10):
            host = urllib.parse.urlparse(popup.url).netloc.lower()
            if host.endswith("duosecurity.com"):
                return host
            popup.wait_for_timeout(2_000)
        _log(f"IdP check: popup never reached Duo ({popup.url[:90]})")
        return ""
    finally:
        popup.close()


def _sa_duo_directory_names(page_text: str) -> list:
    """The Duo-NNNNN directory names on a rendered Configuration management page.

    sa_generate_scim_token_ui names every directory it creates Duo-<digits>,
    so this is what a live one looks like.
    """
    import re as _re
    return sorted(set(_re.findall(r"\bDuo-\d+\b", page_text or "")),
                  key=lambda n: int(n.split("-")[1]))


def sa_live_duo_directory(pod_id: str, db_path: str, log=None) -> tuple:
    """Does this pod's Secure Access org still hold a Duo directory?

    Returns (known, name). known=False means the page could not be read, which
    proves nothing — the caller must keep what it has. known=True with name ""
    means the page rendered and no Duo-NNNNN directory is on it.

    Needed because a 200 from SCIM /Users does not prove the directory exists:
    on POD-7 (org 529, 2026-10-11) the stored token kept accepting writes after
    a session reset had deleted its directory — the IoT/MAIN/PROD groups showed
    "(deleted)" in the org — so users were provisioned into a directory nothing
    can see and sso_saml then had no directory to pick.
    """
    import sqlite3 as _sq
    from playwright.sync_api import sync_playwright
    _log = log or (lambda m: None)
    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        m = _re.search(r"pseudoco-(\d+)", (pod["scc_org"] if pod else "") or "")
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (m.group(1),)).fetchone() or {}) if m else {}
        oc = _oc_for(pod_id, oc)
    idac = read_idac_url_from_session(pod_id, log=_log) or (oc.get("idac_url") or "").strip()
    sa_org = (oc.get("sa_org_id") or "").strip()
    if not (idac and sa_org):
        _log("directory check: no idac_url / sa_org_id — cannot look")
        return False, ""
    pw = br = None
    try:
        pw = sync_playwright().start()
        br = pw.chromium.launch(headless=True, args=["--no-sandbox"])
        ctx = br.new_context(ignore_https_errors=True,
                             viewport={"width": 1600, "height": 1200})
        t, ent = _scc_open_session(ctx, idac, log=_log)
        if not _sa_config_page(t, sa_org, ent):
            _log("directory check: Configuration management never rendered — unknown")
            return False, ""
        names = _sa_duo_directory_names(_scc_text(t) or "")
        return True, (names[-1] if names else "")
    except Exception as e:
        _log(f"directory check failed ({type(e).__name__}: {str(e)[:80]}) — unknown")
        return False, ""
    finally:
        if br:
            br.close()
        if pw:
            pw.stop()


def _sa_wizard_open(t, sa_org: str, ent: str, log=None) -> str:
    """Open Connect -> Configuration management -> SSO authentication wizard.

    Returns the Secure Access directory name (e.g. 'Duo-53678'), which is
    generated per-org and so cannot be hardcoded.
    """
    import re as _re
    _log = log or (lambda s: print(f"     [sa-sso] {s}"))
    # Same reason as above: wait for the cards, not just the heading, or the
    # control lookup below finds nothing on a page that simply had not painted.
    if not _sa_config_page(t, sa_org, ent):
        raise RuntimeError("Secure Access configuration page never rendered its cards")
    names = _sa_duo_directory_names(_scc_text(t) or "")
    if not names:
        # There used to be a fallback to the literal "Duo" here. No directory is
        # ever named that, so the wizard then failed as "name or user directory
        # not accepted", which hid the real cause: the org has no directory.
        raise RuntimeError(
            "no Duo-NNNNN directory in this Secure Access org — saml_scim_config "
            "must (re)generate the SCIM token, which creates one")
    dirname = names[-1]
    hit = t.evaluate("""() => {
        const els = Array.from(document.querySelectorAll('div,section'))
            .filter(e => /SSO authentication/i.test(e.innerText||'') &&
                         (e.innerText||'').length < 600);
        for (const e of els.reverse()) {
            const b = Array.from(e.querySelectorAll('button,a'))
                .find(x => /^(configure|add sso authentication)$/i.test((x.innerText||'').trim()));
            if (b) { const r = b.getBoundingClientRect();
                     return {x:r.x+r.width/2, y:r.y+r.height/2, t:(b.innerText||'').trim()}; }
        }
        return null;
    }""")
    if not hit:
        raise RuntimeError("no Configure / Add SSO authentication control on the SSO card")
    _log(f"wizard via {hit['t']!r}, directory {dirname}")
    t.mouse.click(hit["x"], hit["y"])
    t.wait_for_timeout(9_000)
    return dirname


def _sa_next_enabled(t) -> bool:
    return bool(t.evaluate("""() => {
        const b = Array.from(document.querySelectorAll('button'))
            .find(x => /^next$/i.test((x.innerText||'').trim()));
        return b ? !(b.disabled || b.getAttribute('aria-disabled')==='true') : false;
    }"""))


def _sa_wizard_to_step3(t, dirname: str, name: str = "DuoSSO", log=None) -> None:
    """Walk wizard steps 1 and 2.

    SAML is already selected on load — clicking the tile TOGGLES IT OFF, which
    leaves Next permanently disabled. "authName" is the input's id/placeholder,
    not its name attribute.
    """
    import re as _re
    _log = log or (lambda s: print(f"     [sa-sso] {s}"))
    t.evaluate("""(v) => {
        const i = Array.from(document.querySelectorAll('input'))
            .find(x => [x.name,x.id,x.placeholder]
                .some(k => (k||'').toLowerCase() === 'authname'));
        if (!i) return;
        Object.getOwnPropertyDescriptor(
            window.HTMLInputElement.prototype,'value').set.call(i, v);
        i.dispatchEvent(new Event('input',{bubbles:true}));
        i.dispatchEvent(new Event('change',{bubbles:true}));
    }""", name)
    t.wait_for_timeout(1_500)
    _leaf_click(t, "^select an option$", wait=4_000)     # User Directory
    _leaf_click(t, f"^{_re.escape(dirname)}$")
    if not _sa_next_enabled(t):
        # Secure Access allows one SSO configuration per directory, so a
        # directory already backing a configuration disappears from this
        # dropdown entirely ("No matches found") rather than erroring.
        if "No matches found" in (_scc_text(t) or ""):
            raise RuntimeError(
                f"user directory {dirname!r} is already bound to an SSO "
                "configuration — remove that configuration before re-running")
        raise RuntimeError("wizard step 1 incomplete — name or user directory not accepted")
    _scc_click(t, "Next")
    t.wait_for_timeout(9_000)

    _leaf_click(t, "^select$", wait=4_000)               # Select a Provider
    _leaf_click(t, "^duo$")
    if not _sa_next_enabled(t):
        raise RuntimeError("wizard step 2 incomplete — provider Duo not accepted")
    _log("step 2: provider Duo")
    _scc_click(t, "Next")
    t.wait_for_timeout(9_000)


def sa_download_sp_metadata(t, sa_org: str, ent: str, dest: str, log=None) -> str:
    """Wizard steps 1-3, then download the Service Provider XML.

    Abandoning the wizard here creates no configuration, so this can safely
    run before the Duo side is ready.
    """
    _log = log or (lambda s: print(f"     [sa-sso] {s}"))
    dirname = _sa_wizard_open(t, sa_org, ent, log=_log)
    _sa_wizard_to_step3(t, dirname, log=_log)
    with t.expect_download(timeout=45_000) as dl:
        hit = t.evaluate(_LEAF_HIT, "^download service provider xml file$")
        if not hit:
            raise RuntimeError(absent_message(
            "the 'Download Service Provider XML file' control at wizard step 3", t))
        t.mouse.click(hit["x"], hit["y"])
    xml = open(dl.value.path(), "rb").read().decode("utf-8", "replace")
    if "EntityDescriptor" not in xml:
        raise RuntimeError(f"SP download is not SAML metadata ({len(xml)} bytes)")
    with open(dest, "w") as fh:
        fh.write(xml)
    _log(f"SP metadata saved ({len(xml)} bytes)")
    return dirname


def sa_upload_idp_metadata(t, sa_org: str, ent: str, idp_path: str,
                           log=None) -> tuple[bool, str]:
    """Re-enter the wizard and finish it with Duo's IdP metadata."""
    _log = log or (lambda s: print(f"     [sa-sso] {s}"))
    dirname = _sa_wizard_open(t, sa_org, ent, log=_log)
    _sa_wizard_to_step3(t, dirname, log=_log)
    if t.locator('input[type=file]').count() == 0:
        return False, "no IdP metadata upload control at wizard step 3"
    t.locator('input[type=file]').first.set_input_files(idp_path)
    t.wait_for_timeout(8_000)

    hit = t.evaluate(_LEAF_HIT, "^done$")
    if not hit:
        return False, "no Done control at wizard step 3"
    t.mouse.click(hit["x"], hit["y"])
    t.wait_for_timeout(14_000)

    # Confirm from the configuration page rather than from the click, through
    # the render-verified navigation — a flat 6s wait sometimes beats the cards
    # onto the page, which would fail a wizard that actually succeeded.
    if not _sa_config_page(t, sa_org, ent):
        return False, ("wizard finished but the Secure Access configuration page "
                       "never rendered its cards — could not confirm")
    tail = ""
    for _ in range(6):
        tail = (_scc_text(t) or "").split("SSO authentication")[-1]
        if "DuoSSO" in tail:
            break
        t.wait_for_timeout(5_000)
    if "DuoSSO" not in tail:
        return False, "wizard finished but no SSO configuration is listed"
    _log(f"SSO configuration active, authenticating {dirname}")
    return True, f"SSO authentication configured (DuoSSO -> {dirname})"


def duo_setup_saml_sso(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Lab guide section 4: complete the SAML trust in both directions.

    Runs in three passes because the two consoles need separate browser
    sessions and each side's metadata depends on the other's:

      1. Secure Access wizard -> download the Service Provider XML.
         Abandoning the wizard at this point creates no configuration.
      2. Duo -> upload that XML (which populates entity_id/acs_url), tick
         "Enable for all users", map userName to Email Address, then download
         the IdP metadata XML.
      3. Secure Access wizard again -> upload the IdP XML and click Done.

    When Secure Access already holds a configuration, the Duo side still runs
    (it is idempotent) and the configuration is kept only if it points at the
    current Duo org's SSO host; one left over from a replaced org is deleted
    and recreated.

    Every stage is verified against re-read state, not against the click.
    """
    import re as _re
    import sqlite3 as _sq
    import tempfile as _tf

    from playwright.sync_api import sync_playwright as _spw

    _log = log or (lambda s: print(f"  [duo-sso] {s}"))

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (m.group(1),)).fetchone() or {})
        oc = _oc_for(pod_id, oc)

    # See sa_generate_scim_token_ui for why the live session's URL is
    # preferred over the stored one (2026-09-27 fix).
    idac = read_idac_url_from_session(pod_id, log=_log) or (oc.get("idac_url") or "").strip()
    sa_org = (oc.get("sa_org_id") or "").strip()
    app_ikey = (oc.get("duo_saml_app_ikey") or "").strip()
    if not (idac and sa_org):
        return False, "idac_url / sa_org_id missing from org_credentials"
    if not app_ikey:
        return False, ("duo_saml_app_ikey not set — the Cisco Secure Access "
                       "application must exist first (lab guide section 3)")

    tmp = _tf.mkdtemp(prefix="duosso-")
    sp_path, idp_path = f"{tmp}/sa_sp.xml", f"{tmp}/duo_idp.xml"

    # ── pass 1: Secure Access -> Service Provider XML ──
    # An existing configuration is NOT proof of a working one: it may belong
    # to a Duo org dCloud has since replaced (POD-8, 2026-09-28). Record which
    # Duo org it points at; pass 2 learns the current org, pass 3 compares.
    # Returning early here also skipped the whole Duo side, which is how
    # POD-8's app sat on "Disable for all users" with an empty entity_id.
    sa_configured, sa_idp = False, ""
    with _spw() as pw:
        br = pw.chromium.launch(headless=True, args=["--no-sandbox"])
        try:
            ctx = br.new_context(ignore_https_errors=True, accept_downloads=True,
                                 viewport={"width": 1600, "height": 1200})
            t, ent = _scc_open_session(ctx, idac, log=_log)
            sa_configured = sa_sso_already_configured(t, sa_org, ent)
            if sa_configured:
                sa_idp = sa_sso_idp_host(t, sa_org, ent, log=_log)
                _log(f"SSO authentication already configured — IdP {sa_idp or 'unknown'}")
                with open(sp_path, "w") as fh:
                    fh.write(_sa_sp_metadata_xml())
            else:
                sa_download_sp_metadata(t, sa_org, ent, sp_path, log=_log)
        except Exception as e:
            return False, f"could not obtain the Service Provider XML: {type(e).__name__}: {e}"
        finally:
            br.close()

    # ── pass 2: Duo ──
    pw = br = None
    try:
        pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)
        host = page.url.split("/")[2]
        app_url = f"https://{host}/applications/{app_ikey}"
        page.goto(app_url, wait_until="load", timeout=45_000)
        page.wait_for_timeout(9_000)

        if (sa_configured
                and _duo_read_field(page, "entity_id") == SA_SP_ENTITY_ID
                and _duo_read_field(page, "acs_url") == SA_SP_ACS_URL):
            _log("SP metadata: already applied")
        else:
            ok, msg = duo_upload_sp_metadata(page, sp_path, log=_log)
            if not ok:
                return False, msg
        ok, msg = duo_enable_for_all_users(page, log=_log)
        if not ok:
            return False, msg
        ok, attr_msg = duo_map_username_to_email(page, log=_log)
        if not ok:
            return False, attr_msg

        page.goto(app_url, wait_until="load", timeout=45_000)
        page.wait_for_timeout(9_000)
        duo_download_idp_metadata(page, idp_path, log=_log)
    except Exception as e:
        return False, f"Duo side failed: {type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception as e:
            _log(f"browser cleanup: {type(e).__name__}")

    # ── pass 3: Secure Access -> consume the IdP XML ──
    with open(idp_path) as fh:
        duo_idp = _saml_entity_host(fh.read())
    if sa_configured:
        if sa_idp and sa_idp == duo_idp:
            return True, (f"SSO authentication already configured in Secure Access "
                          f"(IdP {duo_idp} matches the Duo app) | {attr_msg}")
        if not sa_idp:
            # Unknown is not "stale": deleting a configuration on a probe
            # glitch would break a working POD. sso_test checks end to end.
            _log("WARN: could not read Secure Access's IdP host — leaving the "
                 "existing SSO configuration in place")
            return True, (f"SSO authentication already configured in Secure Access "
                          f"(IdP host unverified) | {attr_msg}")
        _log(f"Secure Access SSO points at {sa_idp}, but the Duo app is on "
             f"{duo_idp} — replacing the stale configuration")

    with _spw() as pw2:
        br2 = pw2.chromium.launch(headless=True, args=["--no-sandbox"])
        try:
            ctx2 = br2.new_context(ignore_https_errors=True, accept_downloads=True,
                                   viewport={"width": 1600, "height": 1200})
            t2, ent2 = _scc_open_session(ctx2, idac, log=_log)
            if sa_configured:
                ok, msg = sa_delete_sso_config(t2, sa_org, ent2, log=_log)
                if not ok:
                    return False, f"could not remove the stale SSO configuration: {msg}"
            ok, msg = sa_upload_idp_metadata(t2, sa_org, ent2, idp_path, log=_log)
            if ok:
                # Prove the new configuration reaches the current Duo org,
                # rather than trusting that the wizard's Done took.
                now = sa_sso_idp_host(t2, sa_org, ent2, log=_log)
                if now and now != duo_idp:
                    return False, (f"SSO configuration recreated but still points at "
                                   f"{now}, not the Duo app's {duo_idp}")
                if sa_configured:
                    msg = f"replaced stale SSO configuration ({sa_idp} -> {duo_idp}); {msg}"
        except Exception as e:
            return False, f"could not upload the IdP XML: {type(e).__name__}: {e}"
        finally:
            br2.close()

    if not ok:
        return False, msg
    return True, f"{msg} | {attr_msg}"


def duo_disable_lab_mfa(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Lab guide: turn off Duo's MFA requirement so the lab can be tested.

    "By default, MFA is required for all users authenticating through Duo."
    Under the GLOBAL policy the guide sets New user policy to "Allow access
    without MFA" and Authentication policy to "Skip MFA". Without this the
    SSO test is rejected with "Account disabled" before any authentication
    event is even logged, because the AD-synced users have no enrolled
    devices.

    The guide warns not to edit the default policy *under* the Global Policy
    (the Default Self-Service Portal Policy is a separate row), so this
    reaches the editor through the Global Policy row's own Actions -> Edit
    and refuses to touch anything unless the editor says "Editing Global
    Policy".
    """
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-mfa] {s}"))

    # value -> the label the guide names, for logging
    WANT = {
        "sections.new_user.new_user_behavior": ("no-mfa", "Allow access without MFA"),
        "sections.authentication_policy.user_auth_behavior": ("bypass", "Skip MFA"),
    }
    SECTION_OF = {
        "sections.new_user.new_user_behavior": "New user policy",
        "sections.authentication_policy.user_auth_behavior": "Authentication policy",
    }

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (m.group(1),)).fetchone() or {})
        oc = _oc_for(pod_id, oc)

    host = (oc.get("duo_admin_host") or "").strip()
    if not host:
        return False, "duo_admin_host missing from org_credentials"

    def read_state(page):
        return page.evaluate("""() => {
            const out = {};
            document.querySelectorAll('input[type=radio]').forEach(i => {
                if (i.name && i.name.startsWith('sections.') && i.checked) out[i.name] = i.value;
            });
            return out;
        }""")

    pw = br = None
    try:
        pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)

        # Reach the editor the way the guide does: the Global Policy ROW's
        # Actions menu, never the neighbouring self-service policy.
        page.goto(f"https://{host}/policies", wait_until="load", timeout=45_000)
        page.wait_for_timeout(9_000)
        hit = page.evaluate("""() => {
            const cell = Array.from(document.querySelectorAll('td'))
                .find(td => /^global policy$/i.test((td.innerText||'').trim()));
            if (!cell) return null;
            const row = cell.closest('tr');
            const btns = Array.from(row.querySelectorAll('button,[role=button],a'))
                .filter(e => e.getClientRects().length);
            const b = btns[btns.length - 1];
            if (!b) return null;
            const r = b.getBoundingClientRect();
            return {x:r.x+r.width/2, y:r.y+r.height/2};
        }""")
        if not hit:
            return False, "no Actions control on the Global Policy row"
        page.mouse.click(hit["x"], hit["y"])
        page.wait_for_timeout(4_000)
        if not _leaf_click(page, "^edit$", wait=12_000):
            return False, "no Edit item in the Global Policy Actions menu"
        page.wait_for_timeout(6_000)

        editing = page.evaluate(
            """() => (/Editing ([^|\\n]+)/.exec(document.body.innerText||'') || [])[1] || ''""")
        if "global policy" not in (editing or "").strip().lower():
            return False, (f"refusing to edit — editor says {editing.strip()!r}, "
                           "expected the Global Policy")
        _log(f"editing {editing.strip()!r}")
        # Saving navigates back to the policy table, so remember the editor's
        # own URL — verifying against page.url afterwards reads the table and
        # finds no radios at all.
        editor_url = page.url.split("#")[0]

        # The first-run overlay blocks the section nav underneath it.
        _leaf_click(page, "^dismiss$", wait=4_000)

        changed = []
        for field, (value, label) in WANT.items():
            # The section list is inside a <nav>, which _leaf_click excludes.
            nav = page.evaluate("""(name) => {
                const e = Array.from(document.querySelectorAll('*'))
                    .filter(x => x.getClientRects().length && x.children.length === 0 &&
                                 (x.innerText||'').trim().toLowerCase() === name.toLowerCase())
                    .pop();
                if (!e) return null;
                e.scrollIntoView({block:'center'});
                const r = e.getBoundingClientRect();
                return {x:r.x+r.width/2, y:r.y+r.height/2};
            }""", SECTION_OF[field])
            if not nav:
                return False, f"policy section {SECTION_OF[field]!r} not found"
            page.mouse.click(nav["x"], nav["y"])
            page.wait_for_timeout(7_000)

            state = page.evaluate("""(cfg) => {
                const i = Array.from(document.querySelectorAll('input[type=radio]'))
                    .find(x => x.name === cfg.field && x.value === cfg.value);
                if (!i) return 'missing';
                if (i.checked) return 'already';
                i.setAttribute('data-mfa', '1');
                return 'todo';
            }""", {"field": field, "value": value})
            if state == "missing":
                return False, (f"option {label!r} not offered in {SECTION_OF[field]}; "
                           + absent_message(f"option {label!r}", page))
            if state == "already":
                _log(f"{label}: already set")
                continue
            _duo_mclick(page, selector='input[data-mfa="1"]')
            page.wait_for_timeout(2_000)
            page.evaluate("""() => document.querySelectorAll('[data-mfa]')
                .forEach(e => e.removeAttribute('data-mfa'))""")
            changed.append(label)
            _log(f"{label}: selected")

        if changed:
            if not _leaf_click(page, "^save$", wait=12_000):
                return False, "no Save control in the policy editor"

        # Verify from a reloaded editor, not from the clicks.
        page.goto(editor_url, wait_until="load", timeout=45_000)
        page.wait_for_timeout(12_000)
        _leaf_click(page, "^dismiss$", wait=3_000)
        final = {}
        for field in WANT:
            nav = page.evaluate("""(name) => {
                const e = Array.from(document.querySelectorAll('*'))
                    .filter(x => x.getClientRects().length && x.children.length === 0 &&
                                 (x.innerText||'').trim().toLowerCase() === name.toLowerCase())
                    .pop();
                if (!e) return null;
                const r = e.getBoundingClientRect();
                return {x:r.x+r.width/2, y:r.y+r.height/2};
            }""", SECTION_OF[field])
            if nav:
                page.mouse.click(nav["x"], nav["y"])
                page.wait_for_timeout(6_000)
            final.update(read_state(page))

        bad = [f"{SECTION_OF[f]}={final.get(f)!r} (wanted {v!r})"
               for f, (v, _lbl) in WANT.items() if final.get(f) != v]
        if bad:
            return False, "MFA policy did not persist — " + "; ".join(bad)
        return True, ("Global Policy: Allow access without MFA + Skip MFA"
                      + (f" (changed: {', '.join(changed)})" if changed else " (already set)"))
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception as e:
            _log(f"browser cleanup: {type(e).__name__}")


def duo_configure_sso_auth_source(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Lab guide section 2, the three steps that make Duo SSO able to log users in.

    Configuring the Active Directory external authentication source is not
    enough on its own. Without these the SSO flow is rejected outright with
    "Account disabled" — before any authentication event is logged, and
    before the user is ever asked for a password:

      1. The AD source must be ENABLED ("Verify that Active Directory is
         Enabled at the top of the page. If not, select Enable Source").
      2. Each user email domain must be a Permitted Domain — "Users must log
         in with an email address from a Permitted Domain."
      3. The Routing Rules default rule must point at Active Directory; it
         defaults to Duo, which cannot authenticate AD-synced users.

    Domains are taken from the users actually in Duo, because they are
    pod-specific (POD-17 carries both corp.pseudoco.com and
    rtp17.corp.pseudoco.com).
    """
    import re as _re
    import sqlite3 as _sq

    _log = log or (lambda s: print(f"  [duo-authsrc] {s}"))

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (m.group(1),)).fetchone() or {})
        oc = _oc_for(pod_id, oc)

    host = (oc.get("duo_admin_host") or "").strip()
    if not host:
        return False, "duo_admin_host missing from org_credentials"

    # The guide permits the base domain only. Deriving this from user emails
    # also picks up the per-pod subdomain (kit is kit@rtp17.corp.pseudoco.com),
    # which is not what the lab asks for — Duo matches the subdomain against
    # the permitted base domain.
    domains = [SSO_PERMITTED_DOMAIN]
    _log(f"permitted domain: {SSO_PERMITTED_DOMAIN}")

    notes = []
    pw = br = None
    try:
        pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)

        # ── 1. enable the Active Directory source ──
        page.goto(f"https://{host}/sso?selected_tab=authentication_sources",
                  wait_until="load", timeout=45_000)
        page.wait_for_timeout(8_000)
        href = page.evaluate("""() => {
            const a = Array.from(document.querySelectorAll('a'))
                .find(x => /^active directory$/i.test((x.innerText||'').trim()));
            return a ? a.getAttribute('href') : null;
        }""")
        if not href:
            # Create it rather than giving up. _pw_sso_ext_auth_setup() drives
            # Add Source -> Add Active Directory, and until now it was reachable
            # only from duo_ext_dir_and_sso_setup(), which nothing called — so
            # NOTHING in the card could build this object. A rollback that
            # removed it left the card permanently unable to recover.
            _log("no AD external authentication source — creating it")
            try:
                ws = _winrm_connect_for_pod(pod_id, log=_log)
            except Exception as e:
                return False, f"need WinRM to create the auth source: {e}"
            try:
                mk_ok, mk_msg = _pw_sso_ext_auth_setup(
                    page, ws, SSO_PERMITTED_DOMAIN, _log)
            finally:
                if hasattr(ws, "close"):
                    try:
                        ws.close()
                    except Exception as e:
                        _log(f"winrm close: {type(e).__name__}")
            if not mk_ok:
                return False, f"could not create the AD auth source: {mk_msg}"
            notes.append("AD auth source created")
            page.goto(f"https://{host}/sso?selected_tab=authentication_sources",
                      wait_until="load", timeout=45_000)
            page.wait_for_timeout(9_000)
            href = page.evaluate("""() => {
                const a = Array.from(document.querySelectorAll('a'))
                    .find(x => /^active directory$/i.test((x.innerText||'').trim()));
                return a ? a.getAttribute('href') : null;
            }""")
            if not href:
                return False, ("created the AD auth source but it is not listed "
                               "on External Authentication Sources")
        page.goto(f"https://{host}{href}", wait_until="load", timeout=45_000)
        page.wait_for_timeout(11_000)

        # ── 1a. the Active Directory server configuration ──
        # Enabling the source is not enough: with these blank the SSO flow
        # fails with "The authentication source is not configured".
        SET = """(cfg) => {
            const i = Array.from(document.querySelectorAll('input'))
                .find(x => (x.name||'') === cfg.name);
            if (!i) return null;
            Object.getOwnPropertyDescriptor(
                window.HTMLInputElement.prototype, 'value').set.call(i, cfg.val);
            i.dispatchEvent(new Event('input', {bubbles: true}));
            i.dispatchEvent(new Event('change', {bubbles: true}));
            return i.value;
        }"""
        server_cfg = {
            "servers[0].hostname": AD_DC_IP,
            "servers[0].port": "389",
            "base_dns[0]": AD_BASE_DN,
        }
        missing = [k for k, v in server_cfg.items()
                   if page.evaluate("""(n) => {
                       const i = Array.from(document.querySelectorAll('input'))
                           .find(x => (x.name||'') === n);
                       return i ? i.value.trim() : null;
                   }""", k) != v]
        if missing:
            for name, val in server_cfg.items():
                if page.evaluate(SET, {"name": name, "val": val}) != val:
                    return False, f"could not set the AD source field {name!r}"
            page.wait_for_timeout(2_000)
            # "Save and enable" appears while the source is disabled and does
            # both jobs; "Save changes" is the enabled-state equivalent.
            if not (_leaf_click(page, "^save and enable$", wait=12_000)
                    or _leaf_click(page, "^save changes$", wait=12_000)):
                return False, "no Save control on the AD source page"
            notes.append(f"AD server config {AD_DC_IP}:389 {AD_BASE_DN}")
            _log(f"AD server config set ({AD_DC_IP}:389, {AD_BASE_DN})")
            page.goto(f"https://{host}{href}", wait_until="load", timeout=45_000)
            page.wait_for_timeout(11_000)
        else:
            _log("AD server config: already set")

        hit = page.evaluate("""() => {
            const b = Array.from(document.querySelectorAll('button,a,[role=button]'))
                .find(x => x.getClientRects().length &&
                           /^enable source$/i.test((x.innerText||'').trim()));
            if (!b) return null;
            b.scrollIntoView({block:'center'});
            const r = b.getBoundingClientRect();
            return {x:r.x+r.width/2, y:r.y+r.height/2};
        }""")
        if hit:
            page.mouse.click(hit["x"], hit["y"])
            page.wait_for_timeout(6_000)
            _leaf_click(page, "^enable source$", wait=9_000)   # confirmation dialog
            notes.append("AD source enabled")
        page.goto(f"https://{host}{href}", wait_until="load", timeout=45_000)
        page.wait_for_timeout(9_000)
        # An enabled source offers "Disable source"; a disabled one offers "Enable source".
        enabled = page.evaluate("""() => Array.from(
            document.querySelectorAll('button,a,[role=button]'))
            .some(x => x.getClientRects().length &&
                       /^disable source$/i.test((x.innerText||'').trim()))""")
        if not enabled:
            return False, "Active Directory source is still not enabled"
        _log("AD source enabled")

        # ── 2. permitted email domains ──
        for dom in domains:
            page.goto(f"https://{host}/sso?selected_tab=settings",
                      wait_until="load", timeout=45_000)
            page.wait_for_timeout(9_000)
            # Match the domain in the list's own rows. Scoping to a
            # /permitted domain/ container picked the description block, which
            # never contains the entries, so this always reported "missing"
            # and re-added every run (Duo dedupes, so nothing broke visibly).
            # Compare the first cell exactly: rtp17.corp.pseudoco.com contains
            # corp.pseudoco.com as a substring.
            if page.evaluate(r"""(d) => Array.from(document.querySelectorAll('tr'))
                .some(r => {
                    const c = r.querySelector('td');
                    return c && (c.innerText||'').trim().split(/\s+/)[0] === d;
                })""", dom):
                _log(f"permitted domain {dom}: already present")
                continue
            # This button sits near the bottom of a long, lazily-rendered page;
            # a coordinate click computed before the layout settles misses it.
            # Playwright's locator click re-checks actionability as it goes.
            btn = page.locator(
                'button:has-text("Add email domain"), a:has-text("Add email domain")').last
            if btn.count() == 0:
                return False, "no 'Add email domain' control on the SSO settings tab"
            btn.scroll_into_view_if_needed(timeout=15_000)
            page.wait_for_timeout(1_500)
            btn.click(timeout=15_000)
            # "domainName" is the field's id/placeholder, not its name — an
            # input[name=...] selector matches nothing even with the dialog
            # plainly open. Match any of the three, and write through the
            # native setter so React registers the value.
            FILL = """(cfg) => {
                const i = Array.from(document.querySelectorAll('input'))
                    .find(x => x.getClientRects().length &&
                               [x.name, x.id, x.placeholder]
                                   .some(v => (v||'').toLowerCase() === 'domainname'));
                if (!i) return null;
                Object.getOwnPropertyDescriptor(
                    window.HTMLInputElement.prototype, 'value').set.call(i, cfg.val);
                i.dispatchEvent(new Event('input', {bubbles: true}));
                i.dispatchEvent(new Event('change', {bubbles: true}));
                return i.value;
            }"""
            for _ in range(8):
                page.wait_for_timeout(3_000)
                if page.evaluate(FILL, {"val": dom}) == dom:
                    break
            else:
                return False, "the Add email domain dialog did not open"
            page.wait_for_timeout(1_500)
            if not _leaf_click(page, "^add$", wait=9_000):
                return False, f"no Add control in the email-domain dialog for {dom}"
            notes.append(f"domain {dom} added")
            _log(f"permitted domain {dom}: added")

        # ── 3. routing rules default -> Active Directory ──
        page.goto(f"https://{host}/sso?selected_tab=routing_rules",
                  wait_until="load", timeout=45_000)
        page.wait_for_timeout(10_000)
        cur = page.evaluate("""() => {
            const t = (document.body.innerText||'');
            const m = /Use this authentication source[\\s\\S]{0,80}/.exec(t);
            return m ? m[0].replace(/\\s+/g,' ') : '';
        }""")
        if "Active Directory" not in cur:
            box = page.evaluate("""() => {
                const i = Array.from(document.querySelectorAll('input')).filter(x => x.type === 'text')
                    .filter(x => x.getClientRects().length &&
                                 x.id !== 'global-search-input' &&
                                 x.name !== 'primary_auth_expiration_value')[0];
                if (!i) return null;
                i.scrollIntoView({block:'center'});
                const r = i.getBoundingClientRect();
                return {x:r.x+r.width/2, y:r.y+r.height/2};
            }""")
            if not box:
                return False, "no authentication-source picker on the Routing Rules tab"
            page.mouse.click(box["x"], box["y"])
            page.wait_for_timeout(4_000)
            if not _leaf_click(page, "^active directory$", wait=3_000):
                return False, absent_message("'Active Directory' as a routing source", page)
            if not _leaf_click(page, "^save$", wait=10_000):
                return False, "no Save control on the Routing Rules tab"
            notes.append("default routing rule -> Active Directory")

        page.goto(f"https://{host}/sso?selected_tab=routing_rules",
                  wait_until="load", timeout=45_000)
        page.wait_for_timeout(10_000)
        row = page.evaluate("""() => {
            const r = Array.from(document.querySelectorAll('tr'))
                .find(x => /default rule/i.test(x.innerText||''));
            return r ? (r.innerText||'').replace(/\\s+/g,' ').trim() : '';
        }""")
        if "Active Directory" not in row:
            return False, f"default routing rule did not persist — row reads {row!r}"
        _log("default routing rule -> Active Directory")

        return True, ("Duo SSO auth source ready: AD enabled, domains "
                      f"{', '.join(domains)}, default routing -> Active Directory"
                      + (f" (changed: {'; '.join(notes)})" if notes else " (already set)"))
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception as e:
            _log(f"browser cleanup: {type(e).__name__}")


def duo_enroll_sso_authproxy(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Connect the Authentication Proxy on AD1 to Duo Single Sign-On.

    Without this the SSO login reaches Duo's password prompt and fails with
    "Invalid credentials", because Duo has no route to Active Directory. The
    proxy log names the cause exactly:

        DuoAPIFailClosedError: 40112: Unable to connect to Duo Single Sign-On.
        Please generate a new enrollment command from the Authentication Proxy

    The enrollment code is single-use, so it is minted and applied in one
    pass. Note this is NOT authproxyctl.exe (what the older helper reached
    for) — Duo SSO uses authproxy_update_sso_enrollment_code.exe, and the
    code is only rendered on a freshly created proxy page, so the flow has to
    go through "Add Authentication Proxy" as the guide does.
    """
    import re as _re
    import sqlite3 as _sq
    import time as _t

    _log = log or (lambda s: print(f"  [duo-sso-proxy] {s}"))
    _owned = _duo_scc_owner(pod_id, db_path)
    if _owned:
        _log(f"✗ refused: {_owned}")
        return False, f"refused: {_owned}"

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        org_num = m.group(1)
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (org_num,)).fetchone() or {})
        oc = _oc_for(pod_id, oc)

    host = (oc.get("duo_admin_host") or "").strip()
    if not host:
        return False, "duo_admin_host missing from org_credentials"

    # ── mint the enrollment command ──
    cmd = ""
    pw = br = None
    try:
        pw, br, ctx, page = duo_passkey_login(pod_id, db_path, log=_log)
        page.goto(f"https://{host}/sso?selected_tab=authentication_sources",
                  wait_until="load", timeout=45_000)
        page.wait_for_timeout(8_000)
        href = page.evaluate("""() => {
            const a = Array.from(document.querySelectorAll('a'))
                .find(x => /^active directory$/i.test((x.innerText||'').trim()));
            return a ? a.getAttribute('href') : null;
        }""")
        if not href:
            return False, "no Active Directory authentication source to enrol against"
        page.goto(f"https://{host}{href}", wait_until="load", timeout=45_000)
        page.wait_for_timeout(11_000)

        # Every enrolment adds another proxy record, so stop early when one is
        # already connected — otherwise a re-run of the card litters the source.
        # DUO-SCC's org outlives PODs: a "connected" row may be an earlier POD's
        # proxy, so org mode always enrols this POD's AD1.
        if not _org_mode(pod_id) and page.evaluate("""() => Array.from(document.querySelectorAll('tr'))
                .some(r => /connected to duo/i.test(r.innerText||'') &&
                           !/not connected/i.test(r.innerText||''))"""):
            _log("an Authentication Proxy is already connected to Duo SSO")
            return True, "Authentication Proxy already connected to Duo Single Sign-On"

        add = page.locator('button:has-text("Add Authentication Proxy")').last
        if add.count() == 0:
            return False, "no 'Add Authentication Proxy' control on the AD source page"
        add.scroll_into_view_if_needed(timeout=15_000)
        page.wait_for_timeout(1_500)
        add.click(timeout=15_000)
        page.wait_for_timeout(10_000)

        # Step 1.2 on this page yields the [sso] stanza that must exist in
        # authproxy.cfg BEFORE the enrollment code is applied. Without it the
        # code is stored ("All secrets stored successfully") but the CloudSSO
        # module has no section to start, so the proxy never connects. This
        # only shows up from a truly clean state — a leftover [sso] block used
        # to mask it.
        # Identify the block by its CONTENT, not by a nearby heading.
        # _pw_get_copy_content(page, "1.2") uses *:has-text('1.2'), and
        # :has-text matches ancestors, so it selected a large container and
        # returned the FIRST <pre> inside it — step 1.1's file path. That got
        # appended to authproxy.cfg as a bare string, leaving [sso] still
        # absent while the log claimed the stanza was written.
        sso_cfg = page.evaluate(r"""() => {
            const cand = Array.from(document.querySelectorAll('pre,code,textarea,div,span'))
                .filter(e => e.getClientRects().length)
                .map(e => ((e.innerText || e.value || '')).trim())
                .filter(t => /^\[sso\]/m.test(t) && t.length < 4000);
            if (!cand.length) return '';
            // the tightest element containing the stanza
            return cand.sort((a, b) => a.length - b.length)[0];
        }""")
        if sso_cfg and not re.search(r"^\[sso\]", sso_cfg, re.M):
            _log(f"ignoring captured text — not an [sso] stanza: {sso_cfg[:60]!r}")
            sso_cfg = ""
        if sso_cfg:
            _log(f"[sso] stanza captured ({len(sso_cfg)} chars)")

        if not _leaf_click(page, "^generate command$", wait=10_000):
            return False, "no 'Generate command' control on the proxy page"
        for _ in range(6):
            page.wait_for_timeout(4_000)
            cmd = page.evaluate("""() => {
                const e = Array.from(document.querySelectorAll('*'))
                    .filter(x => x.children.length === 0 &&
                                 /authproxy_update_sso_enrollment_code/i
                                     .test(x.textContent||''))
                    .pop();
                return e ? (e.textContent||'').trim() : '';
            }""")
            if cmd:
                break
        if not cmd:
            return False, "Duo did not render an enrollment command"
    except Exception as e:
        return False, f"could not mint the enrollment command: {type(e).__name__}: {e}"
    finally:
        try:
            if br:
                br.close()
            if pw:
                pw.stop()
        except Exception as e:
            _log(f"browser cleanup: {type(e).__name__}")

    # The blob wraps across lines in the DOM, and contains characters
    # PowerShell treats specially — rejoin it and pass it as a quoted arg
    # rather than pasting the rendered line verbatim.
    exe, code = parse_sso_enrollment_command(cmd)
    if not exe:
        return False, f"could not parse the enrollment command ({code})"
    _log(f"enrollment code minted ({len(code)} chars)")
    if not sso_enrollment_code_looks_valid(code):
        _log(f"WARN: enrollment code is not standard base64 ({len(code)} chars) — trying it anyway; "
             f"the EXE's answer decides")

    # ── apply it on AD1 ──
    try:
        # MUST be the pod-aware helper. _winrm_connect() dials AD1 directly,
        # which only routes from inside the pod's container; the dashboard runs
        # on the Mac with no VPN and gets ConnectTimeout. Every test of this
        # function had been run inside a container, so the difference never
        # showed until the card was driven from the dashboard.
        s = _winrm_connect_for_pod(pod_id, log=_log)

        def ps(script):
            r = s.run_ps(script)
            return ((r.std_out or b"").decode("utf-8", "replace").strip(),
                    (r.std_err or b"").decode("utf-8", "replace").strip())

        if sso_cfg:
            current = _winrm_read_file(s, AUTHPROXY_CFG_PATH)
            cleaned = re.sub(r"\[sso\].*?(?=\[|\Z)", "", current,
                             flags=re.DOTALL).rstrip()
            merged = cleaned + "\n\n" + sso_cfg.strip() + "\n"
            ok_w, msg_w = _winrm_write_restart_cfg(s, merged, _log)
            if not ok_w:
                return False, f"could not add the [sso] stanza to authproxy.cfg: {msg_w}"
            _log("[sso] stanza written to authproxy.cfg")
            _oc_save(pod_id, db_path, org_num,
                     "UPDATE org_credentials SET authproxy_sso_cfg=?, "
                     "updated_at=datetime('now') WHERE org_number=?",
                     (sso_cfg.strip(), org_num), authproxy_sso_cfg=sso_cfg.strip())
        else:
            _log("WARN: no [sso] stanza captured — enrollment may not start the module")

        out, err = ps(f'& "{exe}" "{code}"')
        if err:
            return False, f"enrollment command failed on AD1: {err[:200]}"
        _log(f"enrollment applied: {out[:120] or 'no output'}")
        if re.search(r"incorrect padding|error|invalid|failed", out, re.I):
            # The EXE reports a bad code on stdout ("Incorrect padding") with an
            # empty stderr, so no stderr is not success. Seen 2026-12-16.
            return False, f"enrollment command rejected the code on AD1: {out[:160]}"

        ps("Restart-Service DuoAuthProxy -Force")
        _t.sleep(50)

        log_path = (r"C:\Program Files\Duo Security Authentication Proxy"
                    r"\log\authproxy.log")
        tail, _ = ps(f"Get-Content '{log_path}' -Tail 80")
        if "40112" in tail or "Rotate call failed" in tail:
            bad = [ln for ln in tail.splitlines() if "40112" in ln]
            return False, ("proxy still cannot reach Duo SSO: "
                           + (bad[0].strip()[:160] if bad else "rotate failed"))
        # A rejected enrollment shows as 401 "Invalid signature" right after the
        # restart. Only trusted when the restart's own marker is in the window,
        # so older lines can never decide it (see the scroll-out note below).
        if "CloudSSO Connector Module" in tail and "Invalid signature in request credentials" in \
                tail.rsplit("CloudSSO Connector Module", 1)[1]:
            return False, ("Duo SSO rejects the proxy's [sso] keys (401 Invalid signature): the "
                           "enrollment did not take — re-run this step for a fresh code")
        # Do NOT decide this from a log tail. "CloudSSO Connector Module" is
        # printed once at startup, and the proxy logs a directory-sync poll
        # every ~40s, so it scrolls out of an 80-line window and the step fails
        # on a working proxy — observed with sso_test and verify both green.
        # Ask the connectivity tool, exactly as step_verify does.
        cfg_now, _ = ps(f"Get-Content '{AUTHPROXY_CFG_PATH}' -Raw")
        if not re.search(r"^\[sso\]", cfg_now, re.M):
            return False, "authproxy.cfg still has no [sso] section after the write"
        tool = (r"C:\Program Files\Duo Security Authentication Proxy"
                r"\bin\authproxy_connectivity_tool.exe")
        conn_out, _ = ps(f"& '{tool}' 2>&1 | Out-String")
        if "SUMMARY" in conn_out:
            summary = conn_out.split("SUMMARY", 1)[1]
            cur, sso_bad = None, False
            for line in summary.splitlines():
                mm = re.search(r"Section \[([^\]]+)\]", line)
                if mm:
                    cur = mm.group(1).strip().lower()
                elif cur == "sso" and "[error]" in line:
                    sso_bad = True
            if sso_bad:
                return False, "the [sso] section reports connectivity errors"
        return True, "Authentication Proxy connected to Duo Single Sign-On"
    except Exception as e:
        return False, f"AD1 step failed: {type(e).__name__}: {e}"


def parse_sso_enrollment_command(cmd: str) -> tuple:
    """(exe, code) from Duo's "Generate command" text, or ("", reason).

    Since 2026-12 Duo renders a cmd.exe line:
        "C:\\...\\authproxy_update_sso_enrollment_code.exe" <code> & net stop DuoAuthProxy & net start DuoAuthProxy
    The code is the single base64 token after the exe. Taking everything after
    the exe glued the net stop/start onto it and the EXE answered "Incorrect
    padding" while the step still reported success (POD-18, 2026-12-16).
    """
    m = re.search(r'"([^"]+\.exe)"\s*(.*)$', cmd or "", re.S)
    if not m:
        return "", "no quoted .exe in the command"
    rest = m.group(2).split("&")[0]               # drop "& net stop ... & net start ..."
    code = re.sub(r"\s+", "", rest).strip('"')    # the blob may wrap across lines
    if not code:
        return "", "no code after the .exe"
    return m.group(1), code


def sso_enrollment_code_looks_valid(code: str) -> bool:
    """Standard base64, as Duo's codes have been. Advisory only: a mismatch is logged, and the EXE's own
    answer (checked after running it) decides, so an unexpected-but-valid format is still tried."""
    import base64 as _b64
    import binascii as _ba
    try:
        _b64.b64decode(code, validate=True)
        return True
    except (_ba.Error, ValueError):
        return False


def _pick_sso_test_user(duo_users: list, sa_usernames: list) -> str:
    """Choose the address to log in with for the SSO test.

    Order of trust:
      1. kit's email as the CURRENT Duo org has it (synced from this POD's AD);
      2. a Secure Access kit@ address that the Duo org also knows;
      3. the first Secure Access kit@, then any user — the old behaviour, kept
         only for when Duo's user list is unavailable.
    """
    def _email(u):
        return (u.get("email") or "").strip()

    for u in duo_users or []:
        if (u.get("username") or "").strip().lower() == "kit" and _email(u):
            return _email(u)
    duo_emails = {_email(u).lower() for u in duo_users or []} - {""}
    sa_kits = [u for u in sa_usernames or [] if u.lower().startswith("kit@")]
    for u in sa_kits:
        if u.lower() in duo_emails:
            return u
    if sa_kits:
        return sa_kits[0]
    return (sa_usernames or [""])[0]


def _kit_email_from_ad_verify(result: str) -> str:
    """kit's address from the pipeline's ad_verify result, or ''.

    ad_verify reads AD1 directly and records e.g.
    "All updated | Kit=kit@rtp10.corp.pseudoco.com [OK] | Lee=...".
    """
    m = re.search(r"\bKit=([\w.+-]+@[\w.-]+)", result or "")
    return m.group(1) if m else ""


def _pod_ad_kit_email(pod_id: str, db_path: str, log=None) -> str:
    """kit's email as THIS POD's Active Directory has it, or '' if unknown.

    From the pipeline's ad_verify result when there is one (free), otherwise
    straight from AD1 over WinRM — Duo-only PODs never ran the pipeline.
    """
    import sqlite3 as _sq
    _log = log or (lambda m: None)
    try:
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            row = conn.execute(
                "SELECT result FROM pipeline_steps WHERE pod_id=? AND step_name='ad_verify'",
                (pod_id,)).fetchone()
        email = _kit_email_from_ad_verify(row[0] if row else "")
        if email:
            return email
    except _sq.Error as e:
        _log(f"could not read ad_verify for {pod_id}: {e}")
    s = None
    try:
        s = _winrm_connect_for_pod(pod_id, log=lambda m: None)
        r = s.run_ps("(Get-ADUser kit -Properties mail).mail")
        out = (r.std_out or b"").decode(errors="replace").strip()
        return out if "@" in out else ""
    except Exception as e:   # WinRM has many failure types; unknown is fine here
        _log(f"could not read kit's AD address ({type(e).__name__}: {e})")
        return ""
    finally:
        if s is not None and hasattr(s, "close"):
            try:
                s.close()
            except Exception:
                pass


def duo_test_sso_login(pod_id: str, db_path: str, username: str = "",
                       password: str = "", log=None) -> tuple[bool, str]:
    """Run Secure Access's own "Test Configuration" and assert it succeeds.

    The SSO rows on the Configuration management page are collapsed
    accordions — the control only exists once the row is expanded, and
    clicking the label does nothing (the chevron is the target). Test
    Configuration opens the real Duo SSO flow, so a success here exercises
    the whole chain: SAML request, Duo, the auth proxy, Active Directory,
    and the assertion back to Secure Access.

    The password is read from LAB_USER_PASSWORD unless one is passed in;
    it is never logged.
    """
    import os as _os
    import re as _re
    import sqlite3 as _sq

    from playwright.sync_api import sync_playwright as _spw

    _log = log or (lambda s: print(f"  [duo-sso-test] {s}"))
    # Prefer the environment; fall back to the existing module constant rather
    # than copying the literal forward (see CLAUDE.md on credentials). The lab
    # users share the standard lab password.
    password = password or _os.environ.get("LAB_USER_PASSWORD", "") or AD_WINRM_PASS
    if not password:
        return False, ("no test password — set LAB_USER_PASSWORD "
                       "(the lab user password) in the environment")

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (m.group(1),)).fetchone() or {})
        oc = _oc_for(pod_id, oc)

    # See sa_generate_scim_token_ui for why the live session's URL is
    # preferred over the stored one (2026-09-27 fix).
    idac = read_idac_url_from_session(pod_id, log=_log) or (oc.get("idac_url") or "").strip()
    sa_org = (oc.get("sa_org_id") or "").strip()
    scim_tok = (oc.get("sa_scim_token") or "").strip()
    if not (idac and sa_org):
        return False, "idac_url / sa_org_id missing from org_credentials"

    # Default to kit, the user the lab guide tests with. The UPN is
    # pod-specific (kit@rtp17.corp.pseudoco.com), so read it rather than
    # assuming a domain. Prefer the current Duo org's own record: Secure
    # Access can still hold users provisioned from an org dCloud has since
    # replaced (POD-8 carried kit@rtp14 beside the real kit@sjc14), and the
    # first "kit@" there was the dead one.
    if not username:
        duo_users = []
        d_ikey, d_skey, d_host = ((oc.get(k) or "").strip()
                                  for k in ("duo_ikey", "duo_skey", "duo_host"))
        if d_ikey and d_skey and d_host:
            try:
                duo_users = _paginate(d_ikey, d_skey, d_host, "/admin/v1/users")
            except (requests.RequestException, RuntimeError, ValueError) as e:
                _log(f"could not list Duo users ({type(e).__name__}: {e}) — "
                     "falling back to Secure Access's list")
        try:
            r = requests.get("https://api.sse.cisco.com/identity/v2/scim/Users",
                             headers={"Authorization": f"Bearer {scim_tok}"}, timeout=20)
            users = [u.get("userName", "") for u in r.json().get("Resources", [])]
        except (requests.RequestException, ValueError) as e:
            return False, f"could not read a test user from Secure Access: {e}"
        username = _pick_sso_test_user(duo_users, users)
        # AD is what the proxy authenticates against, so it has the final say.
        # POD-27, 2026-09-29: the Duo org held another lab's kit@sjc02 while
        # POD-27's AD has kit@rtp10 — testing the Duo-side address could only
        # ever fail "Invalid credentials".
        ad_kit = _pod_ad_kit_email(pod_id, db_path, log=_log)
        if ad_kit and ad_kit.lower() != (username or "").lower():
            if username:
                _log(f"Duo/Secure Access offer {username} but this POD's AD has "
                     f"{ad_kit} — testing the AD address (the other is left over "
                     f"from another lab)")
            username = ad_kit
    if not username:
        return False, "no provisioned users in Secure Access to test with"
    _log(f"testing as {username}")

    with _spw() as pw:
        br = pw.chromium.launch(headless=True, args=["--no-sandbox"])
        try:
            ctx = br.new_context(ignore_https_errors=True,
                                 viewport={"width": 1600, "height": 1200})
            t, ent = _scc_open_session(ctx, idac, log=_log)
            # Go through the render-verified navigation, like every other reader
            # of this card. Doing its own goto and waiting a flat 6s was not
            # enough: the SPA paints its shell ~30s before the cards, so the row
            # lookup below ran against an empty page and reported a configured
            # org as "no SSO configuration — run sso_saml first" — naming a
            # cause it had not tested, on a POD whose sso_saml had just verified
            # the row was listed.
            if not _sa_config_page(t, sa_org, ent):
                return False, ("Secure Access configuration page never rendered its "
                               "cards — cannot tell whether SSO is configured")

            # Expand the SSO row via its chevron; the label itself is inert.
            # Re-read rather than deciding on one look: the cards can be painted
            # while the SSO card's own rows are still filling in.
            _chevron_js = """() => {
                const e = Array.from(document.querySelectorAll('*'))
                    .filter(x => x.getClientRects().length && x.children.length === 0 &&
                                 /^DuoSSO$/.test((x.innerText||'').trim())).pop();
                if (!e) return null;
                // Aim at the chevron: walk out to the accordion header and take
                // its own svg. A fixed pixel offset from the label misses,
                // because the label's width varies with the configuration name.
                let n = e;
                for (let k = 0; k < 6 && n; k++) {
                    n = n.parentElement;
                    if (!n) break;
                    const svg = n.querySelector('svg');
                    if (svg && svg.getClientRects().length) {
                        const s = svg.getBoundingClientRect();
                        return {x: s.x + s.width / 2, y: s.y + s.height / 2};
                    }
                }
                const r = e.getBoundingClientRect();
                return {x: r.x - 25, y: r.y + r.height / 2};
            }"""
            row = None
            for _ in range(6):
                row = t.evaluate(_chevron_js)
                if row:
                    break
                t.wait_for_timeout(5_000)
            if not row:
                return False, ("SSO row 'DuoSSO' not listed on a fully rendered "
                               "configuration page — check whether sso_saml ran")
            t.mouse.click(row["x"], row["y"])
            t.wait_for_timeout(6_000)

            hit = t.evaluate(_LEAF_HIT, "^test configuration$")
            if not hit:
                return False, "'Test Configuration' not offered after expanding the SSO row"
            with ctx.expect_page(timeout=30_000) as info:
                t.mouse.click(hit["x"], hit["y"])
            sso = info.value
            sso.wait_for_load_state("load", timeout=30_000)
            # Poll: the email_first page can take well over the old flat 6s to
            # render its input (POD-18, 2026-12-16), and one look reported a
            # healthy flow as "unexpected first page".
            for _ in range(15):
                sso.wait_for_timeout(2_000)
                if sso.locator("input[type=email]").count():
                    break
            if sso.locator("input[type=email]").count() == 0:
                return False, f"unexpected first page in the SSO flow: {sso.url[:90]}"
            sso.locator("input[type=email]").first.fill(username)
            sso.wait_for_timeout(1_000)
            sso.evaluate("""() => {const b=Array.from(document.querySelectorAll('button'))
                .find(x=>/^next$/i.test((x.innerText||'').trim())); if(b)b.click();}""")
            sso.wait_for_timeout(12_000)

            if sso.locator("input[type=password]").count() == 0:
                txt = (sso.evaluate("() => document.body.innerText") or "")
                return False, ("never reached the password prompt — "
                               + " ".join(txt.split())[:200])
            sso.locator("input[type=password]").first.fill(password)
            sso.wait_for_timeout(1_000)
            sso.evaluate("""() => {const b=Array.from(document.querySelectorAll('button'))
                .find(x=>/log ?in|sign ?in|submit|continue/i.test((x.innerText||'').trim()));
                if(b)b.click();}""")
            sso.wait_for_timeout(20_000)

            txt = " ".join((sso.evaluate("() => document.body.innerText") or "").split())
            if "completed successfully" in txt.lower():
                return True, f"SSO test succeeded as {username}"
            return False, f"SSO test did not succeed: {txt[:220]}"
        except Exception as e:
            return False, f"{type(e).__name__}: {e}"
        finally:
            br.close()


# ── Secure Access teardown ────────────────────────────────────────────────────
#
# Neither the SSO configuration nor the IdP directory exposes a delete on its
# card, or in the expanded row (which offers only Edit and Test Configuration).
# The delete lives inside **Edit**, and its confirmation button renders OUTSIDE
# the dialog container — the same shape as the permitted-domain delete.

def _sa_expand_row(t, label: str) -> bool:
    """Expand one of the collapsed accordion rows by its chevron.

    Clicking the label does nothing, and a fixed pixel offset from it misses,
    because the label width varies with the configuration name.
    """
    hit = t.evaluate("""(lbl) => {
        const e = Array.from(document.querySelectorAll('*'))
            .filter(x => x.getClientRects().length && x.children.length === 0 &&
                         (x.innerText||'').trim() === lbl).pop();
        if (!e) return null;
        let n = e;
        for (let k = 0; k < 6 && n; k++) {
            n = n.parentElement;
            if (!n) break;
            const svg = n.querySelector('svg');
            if (svg && svg.getClientRects().length) {
                const s = svg.getBoundingClientRect();
                return {x: s.x + s.width / 2, y: s.y + s.height / 2};
            }
        }
        return null;
    }""", label)
    if not hit:
        return False
    t.mouse.click(hit["x"], hit["y"])
    t.wait_for_timeout(7_000)
    return True


def _sa_confirm(t) -> bool:
    """Complete a delete confirmation.

    Two shapes appear. The permitted-domain dialog just wants a "Confirm".
    The identity deletes ("This will remove access for the users...") gate
    their own Delete behind an acknowledgement checkbox — "I understand all
    of the implications and would like to proceed" — which must be ticked
    first, or the button does nothing and the row survives.

    Either way the controls render OUTSIDE [role=dialog], so a scan scoped to
    the dialog finds no buttons at all.
    """
    # Tick ONLY an acknowledgement, matched on its label. Taking "the first
    # unchecked checkbox" is wrong: the directory-sync page carries
    # sync_notes / sync_phones / send_enrollment, and this would silently
    # toggle a real setting instead.
    ack = t.evaluate("""() => {
        const i = Array.from(document.querySelectorAll('input[type=checkbox]'))
            .filter(x => x.getClientRects().length && !x.checked)
            .find(x => {
                let n = x, t = '';
                for (let k = 0; k < 4 && n; k++) {
                    n = n.parentElement;
                    if (!n) break;
                    t = (n.innerText||'');
                    if (t) break;
                }
                return /i understand|implications|would like to proceed/i.test(t);
            });
        if (!i) return null;
        const r = i.getBoundingClientRect();
        return {x:r.x+r.width/2, y:r.y+r.height/2};
    }""")
    if ack:
        t.mouse.click(ack["x"], ack["y"])
        t.wait_for_timeout(2_000)

    # The dialog's own button is the LAST match; the first is the Edit view's.
    hit = t.evaluate("""() => {
        const b = Array.from(document.querySelectorAll('button,[role=button]'))
            .filter(x => x.getClientRects().length &&
                         /^(confirm|delete)$/i.test((x.innerText||'').trim())).pop();
        if (!b) return null;
        b.scrollIntoView({block:'center'});
        const r = b.getBoundingClientRect();
        return {x:r.x+r.width/2, y:r.y+r.height/2};
    }""")
    if not hit:
        return False
    t.mouse.click(hit["x"], hit["y"])
    t.wait_for_timeout(14_000)
    return True


def _sa_config_page(t, sa_org: str, ent: str) -> bool:
    """Open Configuration management and wait for its CARDS, not just a heading.

    Returns True only once the page has actually rendered its content. The
    SPA paints its shell ~30s before the cards, so a caller that asks "is
    DuoSSO listed?" too early gets "no" and concludes there is nothing to
    delete — reporting a clean teardown while both objects survive. Callers
    must treat False as "unknown", never as "absent".
    """
    t.goto(f"https://security.cisco.com/secure-access/org/{sa_org}"
           f"/connect/users-and-groups?enterpriseId={ent}",
           wait_until="load", timeout=45_000)
    # Check for the page's own marker and the Directories card's CONTROL, not
    # the phrase "Integrate directories" anywhere in the body: since
    # 2026-11-30 the Users page's help text contains it, so the old check
    # passed without the page ever opening.
    if _sa_open_config_management(t):
        return True

    # POD-4/POD-5, 2026-09-21: both timed out here (~250s) with 9 PODs
    # running the Duo card concurrently — genuine SCC slowness under load,
    # not a missing/misconfigured page. Re-polling the same stale render for
    # another ~240s rarely helps; a fresh navigation sometimes catches a page
    # that the first load never got past its skeleton on. One retry only.
    t.reload(wait_until="load", timeout=45_000)
    return _sa_open_config_management(t)


def sa_delete_sso_config(t, sa_org: str, ent: str, name: str = "DuoSSO",
                         log=None) -> tuple[bool, str]:
    """Remove the SSO configuration so its directory can be reused.

    Secure Access allows one SSO configuration per directory, so a leftover
    blocks every re-run of the SAML step.
    """
    _log = log or (lambda s: print(f"     [sa-teardown] {s}"))
    if not _sa_config_page(t, sa_org, ent):
        return False, ("Secure Access configuration page never rendered its "
                       "cards — cannot tell whether an SSO configuration exists")
    if name not in (_scc_text(t) or ""):
        return True, f"no {name} SSO configuration present"
    if not _sa_expand_row(t, name):
        return False, f"could not expand the {name} row"

    ed = t.locator('button:has-text("Edit"), a:has-text("Edit")').last
    if ed.count() == 0:
        return False, "no Edit control on the expanded SSO row"
    ed.scroll_into_view_if_needed(timeout=15_000)
    t.wait_for_timeout(1_000)
    ed.click(timeout=15_000)
    t.wait_for_timeout(11_000)

    dl = t.locator('button:has-text("Delete")').last
    if dl.count() == 0:
        return False, "no Delete control in the SSO Edit view"
    dl.click(timeout=15_000)
    t.wait_for_timeout(6_000)
    _sa_confirm(t)

    # Confirm the removal against a page that actually rendered — otherwise
    # "not listed" just means "not loaded yet" and the delete looks successful.
    if not _sa_config_page(t, sa_org, ent):
        return False, (f"deleted {name} but could not confirm — "
                       + absent_message(f"{name} (to confirm removal)", t))
    if name in (_scc_text(t) or ""):
        return False, f"{name} is still listed after the delete"
    _log(f"deleted the {name} SSO configuration")
    return True, f"deleted the {name} SSO configuration"


def sa_delete_idp_directory(t, sa_org: str, ent: str, log=None) -> tuple[bool, str]:
    """Remove the Duo-NNNNN IdP directory left behind by each run.

    Every rollback/rerun cycle otherwise leaves another one in Secure Access.
    """
    import re as _re
    _log = log or (lambda s: print(f"     [sa-teardown] {s}"))
    if not _sa_config_page(t, sa_org, ent):
        return False, ("Secure Access configuration page never rendered its "
                       "cards — cannot tell whether an IdP directory exists")
    m = _re.search(r"Duo-\d+", _scc_text(t) or "")
    if not m:
        return True, "no Duo IdP directory present"
    dirname = m.group(0)
    if not _sa_expand_row(t, dirname):
        return False, f"could not expand the {dirname} row"

    ed = t.locator('button:has-text("Edit"), a:has-text("Edit")').last
    if ed.count() == 0:
        return False, f"no Edit control on the expanded {dirname} row"
    ed.scroll_into_view_if_needed(timeout=15_000)
    t.wait_for_timeout(1_000)
    ed.click(timeout=15_000)
    t.wait_for_timeout(11_000)

    dl = t.locator('button:has-text("Delete")').last
    if dl.count() == 0:
        return False, f"no Delete control in the {dirname} Edit view"
    dl.click(timeout=15_000)
    t.wait_for_timeout(6_000)
    _sa_confirm(t)

    if not _sa_config_page(t, sa_org, ent):
        return False, (f"deleted {dirname} but could not confirm — "
                       + absent_message(f"{dirname} (to confirm removal)", t))
    if dirname in (_scc_text(t) or ""):
        return False, f"{dirname} is still listed after the delete"
    _log(f"deleted the {dirname} IdP directory")
    return True, f"deleted the {dirname} IdP directory"


def sa_teardown_identity(pod_id: str, db_path: str, log=None) -> tuple[bool, str]:
    """Remove the SSO configuration and the IdP directory, in that order.

    The directory cannot go while a configuration still authenticates against
    it.
    """
    import re as _re
    import sqlite3 as _sq

    from playwright.sync_api import sync_playwright as _spw

    _log = log or (lambda s: print(f"  [sa-teardown] {s}"))

    with contextlib.closing(_sq.connect(db_path)) as conn, conn:
        conn.row_factory = _sq.Row
        pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if not pod:
            return False, f"POD {pod_id} not found"
        m = _re.search(r"pseudoco-(\d+)", pod["scc_org"] or "")
        if not m:
            return False, f"cannot derive org number from scc_org={pod['scc_org']!r}"
        oc = dict(conn.execute("SELECT * FROM org_credentials WHERE org_number=?",
                               (m.group(1),)).fetchone() or {})

    # See sa_generate_scim_token_ui for why the live session's URL is
    # preferred over the stored one (2026-09-27 fix).
    idac = read_idac_url_from_session(pod_id, log=_log) or (oc.get("idac_url") or "").strip()
    sa_org = (oc.get("sa_org_id") or "").strip()
    if not (idac and sa_org):
        return False, "idac_url / sa_org_id missing from org_credentials"

    results, failed = [], []
    with _spw() as pw:
        br = pw.chromium.launch(headless=True, args=["--no-sandbox"])
        try:
            ctx = br.new_context(ignore_https_errors=True,
                                 viewport={"width": 1600, "height": 1200})
            t, ent = _scc_open_session(ctx, idac, log=_log)
            for fn in (sa_delete_sso_config, sa_delete_idp_directory):
                try:
                    ok, msg = fn(t, sa_org, ent, log=_log)
                except Exception as e:
                    ok, msg = False, f"{fn.__name__}: {type(e).__name__}: {e}"
                results.append(msg)
                if not ok:
                    failed.append(msg)
        finally:
            br.close()
    if failed:
        return False, " | ".join(results)
    return True, " | ".join(results)

# ──────────────────────────────────────────────────────────────────────────────
# Duo Card — manual pipeline (replaces duo_setup/duo_ext_dir/duo_saml_setup
# pipeline steps).  Stored in duo_steps table.  Smart re-use: if the org
# already has duo_saml_app_ikey + sa_scim_token set the card runs a lightweight
# SESSION REFRESH instead of the full first-time setup.
# ──────────────────────────────────────────────────────────────────────────────

DUO_CARD_STEPS = [
    "bootstrap",
    "org_setup",
    "authproxy_push",
    "ad_sync",
    "saml_scim_config",
    "authproxy_enroll",

    "scim_push",
    "sso_saml",
    "sso_authsource",
    "mfa_policy",
    "sso_test",
    "verify",
]

DUO_CARD_LABELS = {
    "bootstrap":       "Duo Org Bootstrap",
    "org_setup":       "Duo Org Setup",
    "authproxy_push":  "Auth Proxy Config Push",
    "ad_sync":         "AD Directory Sync",
    "saml_scim_config":"SA SAML + SCIM Config",
    "authproxy_enroll":"Auth Proxy Enroll",

     "scim_push":       "SA SCIM Verify Users",
     "verify":          "Verify Auth Proxy",
}


def sa_generate_scim_token_playwright(pod_id: str, db_path: str, log=None) -> tuple[str, str]:
    """
    Open a headed Chromium browser, login to SCC → Secure Access, then:
      1. Connect → User, Groups, and Endpoint Devices
      2. Configuration management (top-right)
      3. Integrate directories → Identity provider (IdP)
      4. Directory name = 'Duo', Identity Provider = 'Duo' → Next
      5. Generate Token → extract Token and Provisioning URL → Done

    Saves sa_scim_token to org_credentials in DB.
    Returns (scim_token, provisioning_url) or ("", "") on failure.
    """
    import sqlite3 as _sq
    import time as _time
    import re as _re

    _log = log or (lambda s: print(f"     [sa-scim-pw] {s}"))

    # ── Load creds ───────────────────────────────────────────────────────────────
    try:
        with contextlib.closing(_sq.connect(db_path)) as _c, _c:
            _c.row_factory = _sq.Row
            pod_row = dict(_c.execute(
                "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
            ).fetchone() or {})
            scc_org = pod_row.get("scc_org", "")
            # Derive org number from scc_org field
            m = _re.search(r"cisco-pseudoco-(\d+)", scc_org)
            org_num = int(m.group(1)) if m else None
            if org_num:
                oc = dict(_c.execute(
                    "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
                ).fetchone() or {})
            else:
                oc = {}
    except Exception as e:
        _log(f"DB load failed: {e}")
        return "", ""

    scc_email  = oc.get("scc_email", "").strip()
    scc_pass   = oc.get("scc_password", "").strip()
    scc_url    = f"https://{scc_org}" if scc_org else ""

    if not scc_url:
        _log("scc_org not set in DB — cannot navigate to SA portal")
        return "", ""
    if not scc_email:
        _log("scc_email not set in DB")
        return "", ""

    _log(f"opening SCC: {scc_url}")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        _log("playwright not installed")
        return "", ""

    scim_token = ""
    provisioning_url = SA_SCIM_URL  # static fallback

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=False, slow_mo=400)
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()

            # ── SCC login ────────────────────────────────────────────────────────
            page.goto(scc_url, wait_until="domcontentloaded", timeout=30000)
            page.wait_for_timeout(2000)

            # Handle Cisco SSO login if redirected
            if scc_org not in page.url and "scc_org" not in page.url:
                if "login" in page.url.lower() or "id.cisco" in page.url or "accounts.google" in page.url:
                    _log("SCC login page — filling credentials ...")
                    for sel in ["input[name='email']", "input[type='email']",
                                "input[id*='email' i]", "input[id*='username' i]"]:
                        try:
                            loc = page.locator(sel)
                            if loc.count() > 0:
                                loc.first.fill(scc_email)
                                loc.first.press("Enter")
                                _log(f"email filled ({sel})")
                                break
                        except Exception:
                            continue
                    page.wait_for_timeout(2000)

                    for sel in ["input[type='password']", "input[name='password']"]:
                        try:
                            loc = page.locator(sel)
                            if loc.count() > 0:
                                loc.first.fill(scc_pass)
                                loc.first.press("Enter")
                                _log(f"password filled ({sel})")
                                break
                        except Exception:
                            continue

                    _log("waiting for SCC dashboard (60s) — complete any MFA if prompted ...")
                    deadline = _time.time() + 60
                    while _time.time() < deadline:
                        page.wait_for_timeout(3000)
                        if scc_org in page.url or "cdo.cisco" in page.url:
                            _log("SCC login successful")
                            break
                    else:
                        _log("WARN: SCC login may not have completed — proceeding anyway")

            page.wait_for_timeout(2000)

            # ── Click on Secure Access tile ───────────────────────────────────────
            _log("looking for Secure Access tile ...")
            for sel in ["a:has-text('Secure Access')", "button:has-text('Secure Access')",
                        ":text('Secure Access')", "[aria-label*='Secure Access' i]"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log(f"clicked Secure Access via {sel}")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(3000)

            # ── Navigate to Connect → User, Groups, and Endpoint Devices ─────────
            _log("navigating to Connect → User, Groups, and Endpoint Devices ...")
            for sel in ["a:has-text('Connect')", "button:has-text('Connect')",
                        "nav a:has-text('Connect')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log(f"clicked Connect via {sel}")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(1500)

            for sel in ["a:has-text('User, Groups')", "a:has-text('Users, Groups')",
                        "a:has-text('User, Groups, and Endpoint')",
                        ":text('User, Groups')", ":text('Users and Groups')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log(f"clicked User Groups via {sel}")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(2000)

            # ── Configuration management ─────────────────────────────────────────
            _log("clicking Configuration management ...")
            for sel in ["button:has-text('Configuration management')",
                        "a:has-text('Configuration management')",
                        ":text('Configuration management')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Configuration management clicked")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(1500)

            # ── Integrate directories ─────────────────────────────────────────────
            _log("clicking Integrate directories ...")
            for sel in ["button:has-text('Integrate directories')",
                        "a:has-text('Integrate directories')",
                        ":text('Integrate directories')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Integrate directories clicked")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(1500)

            # ── Select Identity provider (IdP) ───────────────────────────────────
            _log("selecting Identity provider (IdP) ...")
            for sel in ["input[value='idp']", "label:has-text('Identity provider') input",
                        "*:has-text('Identity provider') input[type='radio']",
                        "input[type='radio']:near(:text('Identity provider'))"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("IdP radio selected")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(800)

            # ── Fill Directory name = "Duo" ───────────────────────────────────────
            # Guard: only fill if we're actually on the IdP setup form, not login
            if "login" in page.url.lower() or "accounts.google" in page.url:
                _log("WARN: still on login page — skipping IdP name fill")
            else:
                _log("filling IdP directory name = 'Duo' ...")
                for sel in [
                    "input[placeholder*='name' i]",
                    "input[label*='name' i]",
                    "input[id*='name' i]",
                    "input[aria-label*='name' i]",
                    "label:has-text('Name') + input",
                    "label:has-text('Directory name') + input",
                ]:
                    try:
                        loc = page.locator(sel)
                        if loc.count() > 0:
                            loc.first.fill("Duo")
                            _log(f"directory name filled via {sel}")
                            break
                    except Exception:
                        continue

            # ── Select Identity Provider = "Duo" from dropdown ───────────────────
            _log("selecting Identity Provider = 'Duo' ...")
            for sel in ["select:near(:text('Identity Provider'))", "select[name*='provider' i]",
                        "select[id*='provider' i]"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.select_option(label="Duo")
                        _log("Identity Provider set to Duo")
                        break
                except Exception:
                    continue

            # Click Next
            for sel in ["button:has-text('Next')", "button:has-text('Continue')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Next clicked")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(1500)

            # ── Generate Token ────────────────────────────────────────────────────
            _log("clicking Generate Token ...")
            for sel in ["button:has-text('Generate Token')", "button:has-text('Generate')",
                        ":text('Generate Token')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Generate Token clicked")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(2000)

            # ── Extract Token and Provisioning URL ────────────────────────────────
            _log("extracting Token and Provisioning URL ...")

            # Try reading pre/code/input fields near "Token" and "URL" labels
            for hint, targets in [
                ("Token",            ["scim_token", "token"]),
                ("Provisioning URL", ["scim_url", "url"]),
            ]:
                for field_sel in [
                    f"*:has-text('{hint}') input",
                    f"*:has-text('{hint}') code",
                    f"*:has-text('{hint}') pre",
                    f"*:has-text('{hint}') textarea",
                    f"[aria-label*='{hint}' i]",
                ]:
                    try:
                        loc = page.locator(field_sel).first
                        if loc.count() > 0:
                            val = (loc.get_attribute("value") or loc.inner_text()).strip()
                            if val and len(val) > 10:
                                if "Token" in hint:
                                    scim_token = val
                                    _log(f"Token extracted (len={len(val)})")
                                else:
                                    provisioning_url = val
                                    _log(f"Provisioning URL extracted: {val[:60]}")
                                break
                    except Exception:
                        continue

            # Click "Copy token" and "Copy URL" buttons to confirm extraction
            for btn_text in ["Copy token", "Copy URL", "Copy"]:
                try:
                    loc = page.locator(f"button:has-text('{btn_text}')")
                    if loc.count() > 0:
                        loc.first.click()
                        page.wait_for_timeout(300)
                        _log(f"clicked '{btn_text}'")
                except Exception:
                    pass

            # ── Click Done ────────────────────────────────────────────────────────
            _log("clicking Done ...")
            for sel in ["button:has-text('Done')", "button:has-text('Finish')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Done clicked")
                        break
                except Exception:
                    continue

            browser.close()

    except Exception as e:
        _log(f"Playwright error: {e}")
        return "", ""

    if not scim_token:
        _log("WARN: could not extract SCIM token from SA portal")
        return "", provisioning_url

    # ── Save token to DB ─────────────────────────────────────────────────────────
    try:
        with contextlib.closing(_sq.connect(db_path)) as _c, _c:
            _c.execute(
                "UPDATE org_credentials SET sa_scim_token=?, updated_at=datetime('now') "
                "WHERE org_number=?",
                (scim_token, oc.get("org_number"))
            )
        _log(f"sa_scim_token saved to DB (len={len(scim_token)})")
    except Exception as e:
        _log(f"WARN: could not save token to DB: {e}")

    return scim_token, provisioning_url


def duo_create_cisco_sa_app_playwright(pod_id: str, db_path: str, log=None,
                                        scim_token: str = "", scim_url: str = "") -> tuple[bool, str]:
    """
    Open a headed Chromium browser to create the 'Cisco Secure Access' app in the
    Duo Admin portal, following the lab guide exactly:
      1. Applications → Protect an Application → search 'Cisco Secure Access' → Add
      2. Provisioning tab → paste SA SCIM URL + sa_scim_token → Connect to application
      3. Attribute mapping → add displayName, emails, name.familyName, name.givenName;
         set userName attribute → Email Address → Save mapping
      4. Groups → add IoT, MAIN, PROD
      5. Save and enable

    If a 'Cisco Secure Access' app already exists in Duo (Admin API check), skips
    creation and reuses the existing ikey.

    Saves duo_saml_app_ikey to org_credentials in DB.
    Returns (ok, message).
    """
    import sqlite3 as _sq
    import re as _re
    import os as _os
    import time as _time

    _log = log or (lambda s: print(f"     [duo-sa-app] {s}"))

    # ── Load creds ──────────────────────────────────────────────────────────────
    try:
        with contextlib.closing(_sq.connect(db_path)) as _c, _c:
            _c.row_factory = _sq.Row
            oc = dict(_c.execute(
                "SELECT * FROM org_credentials WHERE org_number=("
                "SELECT CAST(REPLACE(scc_org,'cisco-pseudoco-','') AS INTEGER) "
                "FROM pods WHERE pod_id=?)", (pod_id,)
            ).fetchone() or {})
            if not oc:
                oc = dict(_c.execute(
                    "SELECT oc.* FROM org_credentials oc "
                    "JOIN pods p ON p.pod_id=? "
                    "WHERE oc.org_number = CAST(SUBSTR(p.scc_org,16,3) AS INTEGER)",
                    (pod_id,)
                ).fetchone() or {})
    except Exception as e:
        return False, f"DB load failed: {e}"

    duo_ikey  = oc.get("duo_ikey", "").strip()
    duo_skey  = oc.get("duo_skey", "").strip()
    duo_host  = oc.get("duo_host", "").strip()
    # Use passed-in token/url if provided (freshly generated from SA portal),
    # otherwise fall back to stored value
    scim_tok  = scim_token or oc.get("sa_scim_token", "").strip()
    scim_base = scim_url or SA_SCIM_URL
    login_email = oc.get("scc_email", "").strip()
    login_pass  = oc.get("scc_password", "").strip()

    if not duo_host:
        return False, "duo_host not set in DB"
    if not scim_tok:
        return False, "sa_scim_token not set in DB — generate it first from SA portal"

    # derive admin portal URL from api host
    admin_host = duo_host.replace("api-", "admin-")
    admin_url  = f"https://{admin_host}"

    # derive SCC CDO URL for login entry point
    try:
        with contextlib.closing(_sq.connect(db_path)) as _c2, _c2:
            _c2.row_factory = _sq.Row
            _pod_row = _c2.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
            scc_org = (_pod_row["scc_org"] or "") if _pod_row else ""
    except Exception:
        scc_org = ""
    scc_url = f"https://{scc_org}" if scc_org else ""

    # ── Check if app already exists via Admin API ────────────────────────────────
    if duo_ikey and duo_skey:
        try:
            integrations = _paginate(duo_ikey, duo_skey, duo_host, "/admin/v1/integrations")
            for integ in integrations:
                if integ.get("type") in ("cisco_secure_access", "sso_generic", "sso_saml"):
                    existing_ikey = integ["integration_key"]
                    _log(f"existing SAML app found via API (type={integ['type']}, ikey={existing_ikey})")
                    _save_saml_app_ikey(db_path, oc, existing_ikey)
                    return True, f"existing app reused (ikey={existing_ikey})"
        except Exception as e:
            _log(f"Admin API integration check failed: {e} — proceeding with browser")

    # ── Open headed browser ──────────────────────────────────────────────────────
    _log("launching headed browser for Duo Admin portal ...")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False, "playwright not installed — run: uv add playwright && playwright install chromium"

    app_ikey = ""
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=False, slow_mo=400)
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()

            # ── Entry point: SCC CDO portal → Duo tile → SSO into Duo Admin ─────
            # Duo Admin can only be reached via SSO from within the SCC org portal.
            # Going directly to admin-xxx.duosecurity.com requires Okta Touch ID MFA.
            if scc_url:
                _log(f"opening SCC portal: {scc_url}")
                page.goto(scc_url, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(2000)

                # Login to SCC if redirected to login page
                if "login" in page.url.lower() or "id.cisco" in page.url or "accounts.google" in page.url:
                    _log("SCC login page — filling credentials ...")
                    for sel in ["input[name='email']", "input[type='email']", "input[id*='email' i]"]:
                        try:
                            loc = page.locator(sel)
                            if loc.count() > 0:
                                loc.first.fill(login_email)
                                loc.first.press("Enter")
                                _log(f"email filled ({sel})")
                                break
                        except Exception:
                            continue
                    page.wait_for_timeout(2000)
                    for sel in ["input[type='password']", "input[name='password']"]:
                        try:
                            loc = page.locator(sel)
                            if loc.count() > 0:
                                loc.first.fill(login_pass)
                                loc.first.press("Enter")
                                _log(f"password filled ({sel})")
                                break
                        except Exception:
                            continue
                    _log("waiting for SCC dashboard (60s) ...")
                    deadline = _time.time() + 60
                    while _time.time() < deadline:
                        page.wait_for_timeout(3000)
                        if scc_org in page.url or "cdo.cisco" in page.url:
                            _log("SCC login successful")
                            break

                # Navigate to Duo Admin via the SCC org portal tile/link
                _log("looking for Duo Admin tile/link in SCC portal ...")
                page.wait_for_timeout(2000)
                clicked = False
                for sel in [
                    "a:has-text('Duo Admin')",
                    "button:has-text('Duo Admin')",
                    "[aria-label*='Duo' i]",
                    "a[href*='duosecurity.com']",
                    ":text('Duo')",
                ]:
                    try:
                        loc = page.locator(sel)
                        if loc.count() > 0:
                            _log(f"found Duo link via {sel} — clicking ...")
                            loc.first.click()
                            clicked = True
                            break
                    except Exception:
                        continue

                if clicked:
                    # Wait up to 10s to see if a new tab opened in this context
                    page.wait_for_timeout(3000)
                    pages = ctx.pages
                    # Pick whichever page is now on duosecurity.com
                    for p in pages:
                        try:
                            if admin_host in p.url:
                                page = p
                                _log(f"new tab on Duo Admin: {page.url}")
                                break
                        except Exception:
                            continue

                # If still not on Duo Admin, poll up to 60s for any navigation
                if admin_host not in page.url:
                    _log(f"⚠ Not on Duo Admin yet ({page.url}) — waiting 60s for navigation ...")
                    deadline = _time.time() + 60
                    while _time.time() < deadline:
                        page.wait_for_timeout(3000)
                        # Also re-check all open pages
                        for p in ctx.pages:
                            try:
                                if admin_host in p.url:
                                    page = p
                                    break
                            except Exception:
                                continue
                        if admin_host in page.url:
                            _log(f"arrived at Duo Admin: {page.url}")
                            break
                    else:
                        _log("WARN: still not on Duo Admin after 60s — proceeding anyway")
            else:
                _log("WARN: scc_url not set — opening Duo Admin directly (may require Touch ID MFA)")
                page.goto(admin_url, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(2000)
                if "/login" in page.url or "signin" in page.url.lower():
                    _log("⚠ MFA required — please complete Touch ID in the browser window (3 min) ...")
                    deadline = _time.time() + 180
                    while _time.time() < deadline:
                        page.wait_for_timeout(3000)
                        if admin_host in page.url and "/login" not in page.url:
                            _log("login successful")
                            break
                    else:
                        return False, "Login timed out — Touch ID not completed within 3 minutes"

            # ── Navigate to Applications → Protect an Application ───────────────
            _log("navigating to Applications ...")
            page.wait_for_timeout(1000)
            page.goto(f"{admin_url}/applications/protect", wait_until="domcontentloaded",
                      timeout=20000)
            page.wait_for_timeout(2000)

            # Search for Cisco Secure Access
            _log("searching for 'Cisco Secure Access' ...")
            for sel in ["input[placeholder*='search' i]", "input[type='search']",
                        "input[aria-label*='search' i]", "input.search"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.fill("Cisco Secure Access")
                        _log(f"search filled via {sel}")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(1500)

            # Click "Protect" button for Cisco Secure Access
            for btn_sel in [
                "button:has-text('Protect'):near(:text('Cisco Secure Access'))",
                ":text('Cisco Secure Access') ~ button:has-text('Protect')",
                "button:has-text('Protect')",
            ]:
                try:
                    loc = page.locator(btn_sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log(f"clicked Protect via {btn_sel}")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(3000)

            # Extract ikey from URL
            m = _re.search(r"/applications/([A-Z0-9]+)", page.url)
            if m:
                app_ikey = m.group(1)
                _log(f"app created — ikey={app_ikey}")
            else:
                _log(f"WARN: could not extract ikey from URL: {page.url}")
                # Try to find it in page content
                try:
                    ikey_text = page.locator("text=/^D[A-Z0-9]{19}$/").first.inner_text()
                    app_ikey = ikey_text.strip()
                    _log(f"ikey from page text: {app_ikey}")
                except Exception:
                    pass

            # ── Provisioning tab ─────────────────────────────────────────────────
            _log("opening Provisioning tab ...")
            for sel in ["button:has-text('Provisioning')", "a:has-text('Provisioning')",
                        "[role='tab']:has-text('Provisioning')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Provisioning tab opened")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(1500)

            # Fill Base URL
            _log("filling SA SCIM Base URL ...")
            for sel in ["input[name*='base_url' i]", "input[placeholder*='Base URL' i]",
                        "input[label*='Base URL' i]", "input[id*='base' i]"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.fill(SA_SCIM_URL)
                        _log(f"Base URL filled via {sel}")
                        break
                except Exception:
                    continue

            # Fill Token
            _log("filling SA SCIM Token ...")
            for sel in ["input[name*='token' i]", "input[placeholder*='token' i]",
                        "input[type='password']:near(:text('Token'))",
                        "input[id*='token' i]"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.fill(scim_tok)
                        _log(f"Token filled via {sel}")
                        break
                except Exception:
                    continue

            # Click Connect
            _log("clicking Connect to application ...")
            for sel in ["button:has-text('Connect')", "button:has-text('Connect to application')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Connect clicked")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(2000)

            # ── Attribute mapping ────────────────────────────────────────────────
            _log("configuring attribute mappings ...")
            for sel in ["button:has-text('Edit mappings')", "a:has-text('Edit mappings')",
                        ":text('Edit mappings')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Edit mappings clicked")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(1500)

            # Select optional attributes
            for attr in ["displayName", "emails", "name.familyName", "name.givenName"]:
                for sel in [f"input[value='{attr}']", f"label:has-text('{attr}') input",
                            f"*:has-text('{attr}') input[type='checkbox']"]:
                    try:
                        loc = page.locator(sel)
                        if loc.count() > 0 and not loc.first.is_checked():
                            loc.first.check()
                            _log(f"checked {attr}")
                            break
                    except Exception:
                        continue

            # Set userName → Email Address
            _log("setting userName attribute to Email Address ...")
            for sel in ["select:near(:text('userName'))", "select[name*='userName' i]"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.select_option(label="Email Address")
                        _log("userName set to Email Address")
                        break
                except Exception:
                    continue

            # Save mapping
            for sel in ["button:has-text('Save mapping')", "button:has-text('Save')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Save mapping clicked")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(1500)

            # ── Groups ───────────────────────────────────────────────────────────
            _log("adding groups IoT, MAIN, PROD ...")
            for group in ["IoT", "MAIN", "PROD"]:
                for search_sel in ["input[placeholder*='group' i]", "input[placeholder*='Group' i]",
                                   "input[aria-label*='group' i]"]:
                    try:
                        loc = page.locator(search_sel)
                        if loc.count() > 0:
                            loc.first.fill(group)
                            page.wait_for_timeout(800)
                            # Click the dropdown option
                            for opt_sel in [f"li:has-text('{group}')", f"[role='option']:has-text('{group}')",
                                            f"button:has-text('{group}')"]:
                                try:
                                    opt = page.locator(opt_sel)
                                    if opt.count() > 0:
                                        opt.first.click()
                                        _log(f"added group {group}")
                                        break
                                except Exception:
                                    continue
                            break
                    except Exception:
                        continue
                page.wait_for_timeout(500)

            # ── Save and Enable ──────────────────────────────────────────────────
            _log("clicking Save and enable ...")
            for sel in ["button:has-text('Save and enable')", "button:has-text('Save')"]:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        loc.first.click()
                        _log("Save and enable clicked")
                        break
                except Exception:
                    continue
            page.wait_for_timeout(2000)

            # Re-confirm ikey from URL after save
            m2 = _re.search(r"/applications/([A-Z0-9]+)", page.url)
            if m2:
                app_ikey = m2.group(1)

            # Save cookies for future use
            try:
                import json as _json
                all_cookies = ctx.cookies()
                existing_state = {}
                try:
                    with open(_SCC_SESSION_FILE) as f:
                        existing_state = _json.load(f)
                except Exception:
                    pass
                if isinstance(existing_state, dict):
                    existing_state["cookies"] = all_cookies
                else:
                    existing_state = {"cookies": all_cookies}
                with open(_SCC_SESSION_FILE, "w") as f:
                    _json.dump(existing_state, f)
                _log(f"saved {len(all_cookies)} cookies to session file")
            except Exception as ce:
                _log(f"WARN: could not save cookies: {ce}")

            browser.close()

    except Exception as e:
        return False, f"Playwright error: {e}"

    if not app_ikey:
        return False, "Could not determine app ikey — check browser and retry"

    # ── Save ikey to DB ──────────────────────────────────────────────────────────
    _save_saml_app_ikey(db_path, oc, app_ikey)
    _log(f"duo_saml_app_ikey={app_ikey} saved to DB")
    return True, f"Cisco Secure Access app configured (ikey={app_ikey})"


def _save_saml_app_ikey(db_path: str, oc: dict, app_ikey: str) -> None:
    """Persist duo_saml_app_ikey to org_credentials for this org."""
    import sqlite3 as _sq
    org_num = oc.get("org_number") or oc.get("id")
    if not org_num:
        return
    try:
        with contextlib.closing(_sq.connect(db_path)) as c, c:
            c.execute(
                "UPDATE org_credentials SET duo_saml_app_ikey=?, updated_at=datetime('now') "
                "WHERE org_number=?",
                (app_ikey, org_num)
            )
    except Exception:
        pass


def duo_ensure_table(db_path: str) -> None:
    """Create duo_steps table and ensure org_credentials has all required columns."""
    import sqlite3 as _sq
    with contextlib.closing(_sq.connect(db_path)) as c, c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS duo_steps (
                pod_id        TEXT,
                step_name     TEXT,
                status        TEXT DEFAULT 'pending',
                result        TEXT DEFAULT '',
                started_at    TEXT,
                completed_at  TEXT,
                PRIMARY KEY (pod_id, step_name)
            )
        """)
        # Ensure authproxy_enroll_blob column exists (migration for existing DBs)
        cols = [r[1] for r in c.execute("PRAGMA table_info(org_credentials)").fetchall()]
        if "authproxy_enroll_blob" not in cols:
            c.execute("ALTER TABLE org_credentials ADD COLUMN authproxy_enroll_blob TEXT DEFAULT ''")
        if "authproxy_blob_saved_at" not in cols:
            c.execute("ALTER TABLE org_credentials ADD COLUMN authproxy_blob_saved_at TIMESTAMP DEFAULT NULL")

        # Duo admin bootstrap state (see duo_passkey_bootstrap).
        # duo_passkey_cred    - JSON WebAuthn credential from the virtual authenticator
        # duo_passkey_hwm     - signCount high-water mark; see the note in
        #                       _pw_load_passkey() about WebAuthn clone detection
        for _c, _type in (
            ("idac_url",            "TEXT DEFAULT ''"),
            ("duo_admin_email",     "TEXT DEFAULT ''"),
            ("duo_admin_password",  "TEXT DEFAULT ''"),
            ("duo_passkey_cred",    "TEXT DEFAULT ''"),
            ("duo_passkey_hwm",     "INTEGER DEFAULT 0"),
            ("duo_admin_host",      "TEXT DEFAULT ''"),
            ("duo_admin_totp_secret", "TEXT DEFAULT ''"),
            ("authproxy_sso_cfg",    "TEXT DEFAULT ''"),
        ):
            if _c not in cols:
                try:
                    c.execute(f"ALTER TABLE org_credentials ADD COLUMN {_c} {_type}")
                except Exception:
                    pass


def _duo_step_set(pod_id: str, step: str, status: str, result: str, db_path: str,
                  started_at: str = None, completed_at: str = None) -> None:
    """Upsert a single row in duo_steps."""
    import sqlite3 as _sq, datetime as _dt
    now = _dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    with contextlib.closing(_sq.connect(db_path)) as c, c:
        c.execute("""
            INSERT INTO duo_steps (pod_id, step_name, status, result, started_at, completed_at)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(pod_id, step_name) DO UPDATE SET
                status=excluded.status, result=excluded.result,
                started_at=COALESCE(excluded.started_at, started_at),
                completed_at=excluded.completed_at
        """, (pod_id, step, status, result,
              started_at or now if status == "running" else None,
              completed_at or now if status in ("completed", "failed", "skipped") else None))


def duo_run_card(
    pod_id: str,
    db_path: str,
    from_step: int = 0,
    log=None,
) -> tuple[bool, str]:
    """
    Run the Duo card pipeline for a POD.

    Auto-detects mode:
    - SESSION REFRESH: org already integrated (duo_saml_app_ikey + sa_scim_token set
      AND authproxy_cfg has [sso]).  Only re-pushes authproxy config, re-enrolls,
      syncs AD users, pushes SCIM users, and verifies.  saml_scim_config is skipped.
    - FULL SETUP: fresh org.  Runs all 8 steps including org reset, SAML/SCIM config.

    from_step: 0-based index into DUO_CARD_STEPS to resume from.
    """
    import sqlite3 as _sq, datetime as _dt, os as _os, re as _re_dc
    _log = log or (lambda s: print(f"  [duo-card] {s}"))

    # Clear any WinRM proxy container left behind by an earlier run. Safe here
    # and only here: no session for this POD can legitimately be open before the
    # card starts. Most call sites do not close their session in a finally, so
    # a failed step strands a container for up to the 15 minutes its `sleep 900`
    # runs -- across 30 PODs that is a lot of stray containers, and a "started"
    # with no matching "removed" in the log reads like a hang.
    # Never on a POD whose org DUO-SCC has bound to it: duo_refresh_session_scope
    # would bootstrap a session Duo and push a new authproxy.cfg over the
    # persistent org's (PseudoCo-510 / POD-18, 2026-12-15).
    _owned = _duo_scc_owner(pod_id, db_path)
    if _owned:
        _log(f"✗ refused: {_owned}")
        return False, f"refused: {_owned}"

    winrm_sweep_stale(pod_id, _log)
    duo_ensure_table(db_path)

    # ── Load org credentials ──────────────────────────────────────────────────
    try:
        with contextlib.closing(_sq.connect(db_path)) as conn, conn:
            conn.row_factory = _sq.Row
            pod_row = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
            if not pod_row:
                return False, f"POD {pod_id} not found in DB"
            scc_org = pod_row["scc_org"] or ""
            m = _re_dc.search(r"pseudoco-(\d+)", scc_org)
            if not m:
                return False, f"Cannot determine org number from scc_org={scc_org!r}"
            org_num = m.group(1)
            oc = dict(conn.execute(
                "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
            ).fetchone() or {})
    except Exception as e:
        return False, f"DB error: {e}"

    # ── Has dCloud handed this pod a new Duo org since we last ran? ───────────
    # Must happen BEFORE the credentials below are read into locals, and before
    # any step's presence check runs — otherwise the card configures the previous
    # session's Duo tenant and reports success. See duo_refresh_session_scope.
    try:
        _scope = duo_refresh_session_scope(pod_id, db_path, org_num, log=_log)
        if _scope == "unreadable":
            # Shown on the card as a red bootstrap, not a silent no-op.
            _duo_step_set(pod_id, "bootstrap", "failed", _SESSION_UNREADABLE_MSG, db_path)
            _log(f"✗ {_SESSION_UNREADABLE_MSG}")
            return False, _SESSION_UNREADABLE_MSG
        if _scope == "rotated":
            with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                conn.row_factory = _sq.Row
                oc = dict(conn.execute(
                    "SELECT * FROM org_credentials WHERE org_number=?", (org_num,)
                ).fetchone() or {})
    except Exception as e:
        # Never block the card on this check: it is a safety net, and the steps
        # below have their own validity probes.
        _log(f"session-scope check did not complete ({type(e).__name__}: {e}) — "
             f"continuing with stored credentials")

    duo_ikey      = oc.get("duo_ikey", "").strip()
    duo_skey      = oc.get("duo_skey", "").strip()
    duo_host      = oc.get("duo_host", "").strip()
    app_ikey      = oc.get("duo_saml_app_ikey", "").strip()
    scim_tok      = oc.get("sa_scim_token", "").strip()
    ap_cfg        = oc.get("authproxy_cfg", "").strip()
    enroll_blob   = oc.get("authproxy_enroll_blob", "").strip()
    blob_saved_at = oc.get("authproxy_blob_saved_at", "") or ""

    # A fresh dCloud session has no Duo credentials at all — the org does not
    # exist until the iDAC card is activated. Bootstrap creates it, so this can
    # no longer be a hard gate before the first step runs; only the steps that
    # actually need the Admin API are blocked (see _need_api below).
    # Admin API creds and admin-login/passkey creds are two different things
    # duo_passkey_bootstrap can produce, and presence of one says nothing
    # about the other. POD-3, 2026-09-21: org 5001 had valid duo_ikey/skey/
    # host reused from an earlier run but no duo_admin_email/_host/passkey,
    # and checking only the API triple here sent step_bootstrap to the
    # "already bootstrapped" probe-only branch below, which never restores
    # the admin/passkey side — every later browser-driven step then failed
    # on "duo_admin_host missing" / "no stored passkey".
    needs_bootstrap = not (duo_ikey and duo_skey and duo_host) or not (
        oc.get("duo_admin_email") and oc.get("duo_admin_host")
        and oc.get("duo_passkey_cred"))
    if needs_bootstrap:
        _log("Duo Admin API and/or admin/passkey credentials incomplete — "
             "bootstrap step will fill in what is missing")

    # ── Detect mode ───────────────────────────────────────────────────────────
    # SCC and Secure Access orgs are stable across sessions — the same SCC org
    # number is reused by whichever pod a new session maps onto it. The DUO org
    # is NOT: dCloud builds a new one every session. That asymmetry is why
    # duo_refresh_session_scope() runs above; without it the Duo columns in this
    # row describe an org from a previous session while the row's key stays
    # valid, and every presence check below reads as "already configured".
    # Every run is effectively a session re-integration: push authproxy,
    # sync AD users, verify app.  No "full setup vs refresh" distinction needed.
    is_refresh = True
    mode_label = "SESSION RE-INTEGRATION"
    _log(f"Mode: {mode_label} (app_ikey={'set' if app_ikey else 'empty'}, "
         f"scim_token={'set' if scim_tok else 'empty'}, "
         f"[sso]={'yes' if '[sso]' in ap_cfg else 'no'})")

    # ── Step helpers ──────────────────────────────────────────────────────────
    def _run(step_name: str, fn):
        """Run fn(), record in duo_steps, return (ok, result)."""
        _duo_step_set(pod_id, step_name, "running", "", db_path)
        _log(f"▶ {step_name} ...")
        try:
            ret = fn()
            ok, result = (ret, "") if isinstance(ret, bool) else ret
        except Exception as e:
            ok, result = False, f"exception: {e}"
        status = "completed" if ok else "failed"
        _duo_step_set(pod_id, step_name, status, result, db_path)
        _log(f"  {'✓' if ok else '✗'} {step_name}: {result[:120]}")
        return ok, result

    def _skip(step_name: str, reason: str):
        _duo_step_set(pod_id, step_name, "skipped", reason, db_path)
        _log(f"  ↷ {step_name}: {reason}")

    # ── Step functions ────────────────────────────────────────────────────────

    def step_bootstrap():
        """Create the Duo org's admin + Admin API credentials if they don't exist.

        Idempotent — returns immediately when credentials are already present, so
        re-running the card on an established org costs nothing.
        """
        nonlocal duo_ikey, duo_skey, duo_host
        parts = []
        if needs_bootstrap:
            ok, msg = duo_passkey_bootstrap(pod_id, db_path, log=_log)
            if not ok:
                return False, msg
            parts.append(msg)
            # Re-read what bootstrap just persisted so later steps see it.
            try:
                with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                    conn.row_factory = _sq.Row
                    row = conn.execute(
                        "SELECT duo_ikey, duo_skey, duo_host FROM org_credentials "
                        "WHERE org_number=?", (org_num,)
                    ).fetchone()
                if row:
                    duo_ikey = (row["duo_ikey"] or "").strip()
                    duo_skey = (row["duo_skey"] or "").strip()
                    duo_host = (row["duo_host"] or "").strip()
            except Exception as e:
                return False, f"bootstrapped but could not re-read credentials: {e}"
        else:
            # Presence is not validity. A rollback that deletes the Admin API
            # application in Duo leaves these columns populated but orphaned,
            # and every later step then dies on 401 — which is exactly how the
            # card failed at org_setup after a manual teardown. Probe the
            # credentials and re-mint the application if they are dead.
            try:
                _duo_request(duo_ikey, duo_skey, duo_host, "GET",
                             "/admin/v1/info/summary")
                parts.append("already bootstrapped")
            except Exception as e:
                if "401" not in str(e) and "403" not in str(e):
                    raise
                _log(f"stored Admin API credentials rejected ({str(e)[:60]}) — "
                     f"re-creating the Admin API application")
                rpw = rbr = None
                try:
                    rpw, rbr, rctx, rpage = duo_passkey_login(pod_id, db_path, log=_log)
                    creds = _pw_create_admin_api_app(
                        rpage, rpage.url.split("/")[2], log=_log)
                finally:
                    try:
                        if rbr:
                            rbr.close()
                        if rpw:
                            rpw.stop()
                    except Exception as ce:
                        _log(f"browser cleanup: {type(ce).__name__}")
                duo_ikey = creds["ikey"]
                duo_skey = creds["skey"]
                duo_host = creds.get("host") or duo_host
                with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                    conn.execute(
                        "UPDATE org_credentials SET duo_ikey=?, duo_skey=?, duo_host=?, "
                        "updated_at=datetime('now') WHERE org_number=?",
                        (duo_ikey, duo_skey, duo_host, org_num))
                # Prove the new credentials before letting the card continue.
                _duo_request(duo_ikey, duo_skey, duo_host, "GET",
                             "/admin/v1/info/summary")
                parts.append("Admin API application re-created")

        # Students work from Jumphost1 and never see this dashboard, so the
        # proctor-facing passcode panel is no use to them. Make sure the org has
        # a TOTP token and republish the standalone login page on the jump host
        # on every run — a pod reset or reimage wipes the Public Desktop.
        try:
            with contextlib.closing(_sq.connect(db_path)) as conn, conn:
                conn.row_factory = _sq.Row
                srow = conn.execute(
                    "SELECT duo_admin_totp_secret FROM org_credentials WHERE org_number=?",
                    (org_num,)).fetchone()
            has_totp = bool((srow["duo_admin_totp_secret"] or "").strip()) if srow else False
            # A stored secret is not evidence Duo still has the matching
            # token — a reused org can carry one left by an earlier session
            # (verify caught this on POD-1/org 502 after bootstrap read
            # "already provisioned" and skipped, 2026-09-27). Confirm against
            # Duo itself rather than trusting the column, same check verify
            # already does.
            if has_totp:
                try:
                    _toks = _duo_request(duo_ikey, duo_skey, duo_host, "GET",
                                         "/admin/v1/tokens").get("response", [])
                    _want = f"POD{org_num}-PROCTOR"
                    has_totp = any(str(t.get("serial", "")).startswith(_want)
                                   for t in _toks)
                except Exception as _tke:
                    _log(f"could not confirm stored TOTP token against Duo "
                         f"({type(_tke).__name__}) — assuming it is still valid")
            if not has_totp:
                tok_ok, tok_msg = duo_provision_admin_totp(pod_id, db_path, log=_log)
                parts.append(f"totp: {tok_msg}" if tok_ok else f"totp FAILED: {tok_msg}")
            else:
                parts.append("totp: token already provisioned")

            pg_ok, pg_msg = duo_publish_totp_page(pod_id, db_path, log=_log)
            parts.append(f"jumphost page: {'ok' if pg_ok else 'FAILED — ' + pg_msg}")
        except Exception as e:
            # Non-fatal: the Duo org itself is usable without the student page.
            parts.append(f"student login page skipped ({type(e).__name__}: {e})")

        return True, " | ".join(parts)

    def step_org_setup():
        if not (duo_ikey and duo_skey and duo_host):
            return False, "no Admin API credentials — bootstrap step must run first"
        if is_refresh:
            ok, msg = duo_verify_credentials(duo_ikey, duo_skey, duo_host)
            return ok, f"verify only: {msg}"
        # Full: reset org + create users/groups via onboard_router.phase_duo_setup
        _os.environ["POD_ID"]  = pod_id
        _os.environ["DB_PATH"] = db_path
        try:
            import onboard_router as _or
            return _or.phase_duo_setup()
        finally:
            pass

    def step_authproxy_push():
        return duo_push_authproxy_config(pod_id, db_path, log=_log)

    def step_ad_sync():
        """Import AD users/groups into Duo.

        Uses the admin UI's "Sync Now" action. The Admin API's per-user route
        (/admin/v1/users/directorysync/{dkey}/syncuser) 404s on this deployment
        for every key we can supply, so it is only a fallback for deployments
        where it does exist.
        """
        # authproxy_push runs earlier in the card and rewrites [cloud] from the
        # *radius* Auth Proxy integration, which de-registers the directory-sync
        # connector and drops [sso]. Re-assert the correct config here before
        # syncing, otherwise "Sync Now" is unavailable and every user 404s.
        ed_ok, ed_msg = duo_setup_external_directory(pod_id, db_path, log=_log)
        _log(f"directory config: {'ok' if ed_ok else 'PROBLEM'} — {ed_msg[:110]}")

        ok, msg = duo_sync_now(pod_id, db_path, log=_log)
        if ok:
            return True, msg
        _log(f"Sync Now path failed ({msg[:90]}) — trying the per-user API")
        ok2, msg2 = duo_trigger_ad_sync(duo_ikey, duo_skey, duo_host, log=_log)
        # duo_trigger_ad_sync soft-passes ("directory sync skipped …") on any
        # error. Here both paths failed and no user was synced, so say so: on
        # POD-10 (2026-11-09) a green ad_sync hid the cause and the failure only
        # surfaced two steps later as "Secure Access still reports 0 users".
        if ok2 and msg2.startswith("directory sync skipped"):
            ok2 = False
        dir_note = "" if ed_ok else f" [directory config: {ed_msg[:90]}]"
        return ok2, (msg2 if ok2 else f"{msg}; API fallback also failed: {msg2[:110]}{dir_note}")

    def step_saml_scim_config():
        """
        Ensure Secure Access SCIM provisioning exists, then verify it.

        Every pod session gets a brand new SCC/SA org, so the SCIM token can
        never be pre-seeded — it has to be generated per org. There is no API
        for it (Secure Access exposes no provisioning scope), so this drives
        the SCC UI and scrapes the once-only token out of the DOM.
        """
        nonlocal scim_tok
        # The docstring above assumes every session gets a brand new org, so a
        # stored token is always fresh. That is NOT true: orgs are reused across
        # dCloud sessions (org 518 is), and sa_scim_token is keyed by ORG, so a
        # token from a dead session survives in org_credentials. Gating purely on
        # "not scim_tok" then reuses it, scim_push gets 401, and sso_test fails
        # with "no provisioned users" — three steps failing on one stale string.
        if scim_tok:
            _v_ok, _v_why = _scim_token_valid(scim_tok, _log)
            if not _v_ok:
                _log(f"stored sa_scim_token {_v_why} — discarding and regenerating")
                scim_tok = ""
            else:
                # Accepted is not alive: a deleted directory's token can still
                # return 200 (POD-7, 2026-10-11). Only a page that rendered
                # without a Duo-NNNNN directory counts as gone; unknown keeps it.
                _d_known, _d_name = sa_live_duo_directory(pod_id, db_path, log=_log)
                if _d_known and not _d_name:
                    _log("stored sa_scim_token is accepted but its directory is gone "
                         "— discarding and regenerating")
                    scim_tok = ""
                elif _d_known:
                    _log(f"stored sa_scim_token: directory {_d_name} present")
        if not scim_tok:
            _log("no SCIM token for this org — generating one via Secure Access")
            g_ok, g_msg = sa_generate_scim_token_ui(pod_id, db_path, log=_log)
            if not g_ok:
                return False, f"could not generate SCIM token: {g_msg}"
            try:
                with contextlib.closing(_sq.connect(db_path)) as _c, _c:
                    _c.row_factory = _sq.Row
                    _r = _c.execute("SELECT sa_scim_token FROM org_credentials "
                                    "WHERE org_number=?", (org_num,)).fetchone()
                scim_tok = (_r["sa_scim_token"] or "").strip() if _r else ""
            except Exception as e:
                return False, f"generated token but could not re-read it: {e}"
        if not scim_tok:
            return False, "sa_scim_token still not set after generation"

        # The token only lets Secure Access be written to; nothing pushes users
        # until Duo's "Cisco Secure Access" application exists with that Base
        # URL + Token on its Provisioning tab and the AD groups in scope. This
        # call was missing entirely, so the step generated a perfectly good
        # token and then failed its own check on 0 users, every run.
        app_ok, app_msg = duo_setup_secure_access_app(pod_id, db_path, log=_log)
        if not app_ok:
            return False, f"Cisco Secure Access application: {app_msg}"
        _log(f"Cisco Secure Access application: {app_msg}")
        # Provisioning is asynchronous — give Duo's connector a moment before
        # judging the result, rather than reporting a false empty.
        page_wait = 0
        try:
            import requests as _rq
            for page_wait in range(1, 13):
                time.sleep(10)
                _r2 = _rq.get("https://api.sse.cisco.com/identity/v2/scim/Users",
                              headers={"Authorization": f"Bearer {scim_tok}"},
                              timeout=15)
                if _r2.status_code == 200 and _r2.json().get("totalResults", 0):
                    _log(f"provisioning landed after ~{page_wait * 10}s")
                    break
        except Exception as e:
            _log(f"while waiting for provisioning: {type(e).__name__}")

        try:
            import requests as _req
            resp = _req.get(
                "https://api.sse.cisco.com/identity/v2/scim/Users",
                headers={"Authorization": f"Bearer {scim_tok}"},
                timeout=15,
            )
            if resp.status_code == 401:
                return False, "SA SCIM: 401 Unauthorized — sa_scim_token may be expired"
            if resp.status_code != 200:
                return False, f"SA SCIM: HTTP {resp.status_code} — {resp.text[:200]}"
            total = resp.json().get("totalResults", 0)
            if total == 0:
                # A valid token only proves Secure Access answers; it says
                # nothing about whether provisioning is wired up. Deferring to
                # "step 6 will push" hid a missing Duo application.
                _log("SA SCIM: token valid but 0 users — provisioning not configured")
                return False, (
                    "SA SCIM token valid but 0 users provisioned — the Duo "
                    "'Cisco Secure Access' application (Provisioning tab: Base URL "
                    "+ Token) is missing, so nothing pushes users to SA."
                )
            _log(f"SA SCIM: {total} users present ✓")
            return True, f"SA SCIM OK — {total} users synced"
        except Exception as e:
            return False, f"SA SCIM check failed: {e}"

    def step_authproxy_enroll():
        """Connect the Authentication Proxy on AD1 to Duo Single Sign-On.

        Delegates to duo_enroll_sso_authproxy(), which captures the [sso]
        stanza from the proxy page, mints a fresh single-use enrollment code,
        applies both, and confirms against the proxy log. The old inline
        version applied a code but never wrote the stanza, so the enrollment
        EXE reported "All secrets stored successfully" into a section that did
        not exist and the CloudSSO module could not start.

        The AD external authentication source is created by sso_authsource,
        which runs later and enrols as part of its own work. When the source
        does not exist yet there is genuinely nothing to enrol against here,
        so this defers rather than failing — and says so, rather than
        reporting success.
        """
        ok, msg = duo_enroll_sso_authproxy(pod_id, db_path, log=_log)
        if not ok and "no Active Directory authentication source" in msg:
            return True, ("deferred — no AD authentication source yet; "
                          "sso_authsource creates it and enrols the proxy")
        return ok, msg

    def step_scim_push():
        """
        Verify that SA SCIM has users synced.

        SA's SCIM endpoint does not allow direct user creation from external
        scripts — only Duo's own provisioning connector (running in Duo's
        cloud) is permitted to write.  After step 3 (AD sync) adds users to
        Duo, Duo's SCIM connector automatically pushes them to SA.  This step
        confirms that sync has completed.
        """
        if not scim_tok:
            return True, "skipped — no SA SCIM token stored"
        try:
            import requests as _req
            resp = _req.get(
                "https://api.sse.cisco.com/identity/v2/scim/Users",
                headers={"Authorization": f"Bearer {scim_tok}"},
                timeout=15,
            )
            if resp.status_code == 401:
                return False, "SA SCIM: 401 — token expired; regenerate sa_scim_token in org credentials"
            if resp.status_code != 200:
                return False, f"SA SCIM verify: HTTP {resp.status_code} — {resp.text[:120]}"
            total = resp.json().get("totalResults", 0)
            if total == 0:
                # This used to soft-pass on "Duo's connector will push once AD
                # sync propagates". There is nothing to wait for: the push comes
                # from the "Cisco Secure Access" application in Duo, and if that
                # application does not exist the count stays 0 forever while the
                # card reports success over an empty Secure Access org.
                return False, (
                    "SA SCIM reachable but 0 users — nothing is provisioning them. "
                    "Duo needs the 'Cisco Secure Access' application with the SCIM "
                    "Base URL + Token configured (lab guide section 3); check "
                    "duo_saml_app_ikey in org_credentials."
                )
            return True, f"SA SCIM: {total} users confirmed in SA ✓"
        except Exception as e:
            return False, f"SA SCIM verify failed: {e}"

    def step_scim_push_and_prune():
        """step_scim_push, then drop users a previous Duo org provisioned.

        Secure Access's org survives a dCloud reset but the Duo org does not,
        so the old org's users stay in Secure Access beside the new ones
        (POD-8: kit@rtp14 next to kit@sjc14; POD-6: 16 users for 8). The
        leftovers are not harmless — sso_test picked the stale kit and failed
        "Invalid credentials". Pruning is best-effort and never fails the step.
        """
        ok, msg = step_scim_push()
        if not ok or not scim_tok:
            return ok, msg
        try:
            duo_users = _paginate(duo_ikey, duo_skey, duo_host, "/admin/v1/users")
            r = requests.get(SA_SCIM_URL + "/Users",
                             headers={"Authorization": f"Bearer {scim_tok}"},
                             params={"count": 500}, timeout=20)
            r.raise_for_status()
            sa_users = r.json().get("Resources", [])
        except (requests.RequestException, RuntimeError, ValueError) as e:
            _log(f"stale-user prune skipped ({type(e).__name__}: {e})")
            return ok, msg
        stale = _stale_sa_scim_users(sa_users, duo_users)
        removed = []
        for u in stale:
            try:
                d = requests.delete(f"{SA_SCIM_URL}/Users/{u['id']}",
                                    headers={"Authorization": f"Bearer {scim_tok}"},
                                    timeout=20)
            except requests.RequestException as e:
                _log(f"could not remove stale SA user {u.get('userName')}: {e}")
                continue
            if d.status_code in (200, 204, 404):
                removed.append(u.get("userName", ""))
            else:
                _log(f"could not remove stale SA user {u.get('userName')}: "
                     f"HTTP {d.status_code}")
        if removed:
            _log(f"removed {len(removed)} SA user(s) left by a previous Duo org: "
                 f"{', '.join(removed)}")
            msg += f" | removed {len(removed)} stale user(s) from a previous Duo org"
        return ok, msg

    def step_sso_saml():
        """Lab guide section 4 — the SAML trust between Duo and Secure Access.

        Depends on the Cisco Secure Access application existing (scim_push),
        because the SP metadata is uploaded onto that application's page.
        """
        return duo_setup_saml_sso(pod_id, db_path, log=_log)

    def step_sso_authsource():
        """Guide section 2: make Duo SSO able to authenticate the lab users.

        Enables the AD source and fills its server configuration, permits the
        users' email domains, points the default routing rule at Active
        Directory, and connects the Authentication Proxy to Duo SSO. Without
        the proxy connection the login reaches Duo's password prompt and is
        refused with "Invalid credentials".
        """
        ok, msg = duo_configure_sso_auth_source(pod_id, db_path, log=_log)
        if not ok:
            return False, msg
        ok2, msg2 = duo_enroll_sso_authproxy(pod_id, db_path, log=_log)
        return (ok2, f"{msg} | {msg2}") if ok2 else (False, f"{msg} | {msg2}")

    def step_mfa_policy():
        """Guide: turn off the MFA requirement so the lab can be tested."""
        return duo_disable_lab_mfa(pod_id, db_path, log=_log)

    def step_sso_test():
        """Guide: Secure Access -> expand DuoSSO -> Test Configuration."""
        return duo_test_sso_login(pod_id, db_path, log=_log)

    def step_verify():
        """Assert the Auth Proxy is healthy, using Duo's own connectivity tool.

        This used to infer health from the last 30 log lines and, when it found
        neither a success nor a failure marker, returned OK with "DRPC log
        status unclear". That is the common case, not the rare one: a healthy
        long-running proxy logs nothing but directory-sync polls, so the step
        passed on absence of evidence.

        authproxy_connectivity_tool.exe tests each configured section and
        prints a SUMMARY naming only the sections WITH problems, so a verdict
        is always available.

        Scope: this card depends on [cloud] (directory sync) and [sso]. Other
        sections are reported in full rather than hidden, but do not fail the
        step — [ad_client] serves RADIUS, which this card never exercises.
        """
        CONN_TOOL = (r"C:\Program Files\Duo Security Authentication Proxy"
                     r"\bin\authproxy_connectivity_tool.exe")
        OWNED = ("cloud", "sso")
        try:
            sess = _winrm_connect_for_pod(pod_id)

            svc = sess.run_ps("(Get-Service DuoAuthProxy).Status") \
                      .std_out.decode(errors="replace").strip()
            if "running" not in svc.lower():
                return False, f"DuoAuthProxy service: {svc} (not running)"

            # A section that is ABSENT reports no problems, so "no problems"
            # alone is not health: this passed with "connectivity OK for
            # cloud, sso" while authproxy.cfg held [cloud] only and SSO was
            # completely dead. Require the sections to exist first.
            cfg = sess.run_ps(f"Get-Content '{AUTHPROXY_CFG_PATH}' -Raw") \
                      .std_out.decode(errors="replace")
            present = re.findall(r"^\[([^\]]+)\]", cfg, re.M)
            missing = [x for x in OWNED if x not in present]
            if missing:
                return False, (f"authproxy.cfg is missing section(s) "
                               f"{', '.join('[' + x + ']' for x in missing)} — "
                               f"has {', '.join('[' + x + ']' for x in present) or 'nothing'}")

            def _run_conn_tool():
                out = sess.run_ps(f"& '{CONN_TOOL}' 2>&1 | Out-String") \
                          .std_out.decode(errors="replace")
                if "SUMMARY" not in out:
                    return None, ("the Duo connectivity tool produced no summary — "
                                  f"{' '.join(out.split())[:160] or 'no output'}")
                # Only sections with problems are listed under SUMMARY.
                summary = out.split("SUMMARY", 1)[1].split(
                    "The results have also been logged")[0]
                probs, current = {}, None
                for line in summary.splitlines():
                    m = re.search(r"Section \[([^\]]+)\]", line)
                    if m:
                        current = m.group(1).strip().lower()
                        probs.setdefault(current, [])
                    elif current and "[error]" in line:
                        probs[current].append(" ".join(line.split())[:120])
                return {k: v for k, v in probs.items() if v}, None

            problems, err = _run_conn_tool()
            if problems is None:
                return False, err

            broken_here = [k for k in problems if k in OWNED]
            if broken_here and any("time drift" in problems[k][0].lower()
                                   for k in broken_here):
                # Fresh jump hosts (a new session means a new jump host, per
                # the org-rotation notes elsewhere in this file) boot with a
                # clock w32time has not synced yet — its own schedule can take
                # far longer than a lab session. Duo's own tool is what
                # reported the drift, so force one immediate resync and let
                # that same tool be the authority on whether it is fixed,
                # rather than failing on a clock issue that a resync clears
                # in seconds.
                _log("Auth Proxy connectivity FAILED (time drift) — forcing "
                     "an NTP resync and re-checking once")
                _resync_ok = False
                try:
                    _resync = sess.run_ps("w32tm /resync /force 2>&1 | Out-String") \
                                  .std_out.decode(errors="replace")
                    _log(f"w32tm /resync: {' '.join(_resync.split())[:200]}")
                    _resync_ok = ("no time data" not in _resync.lower()
                                  and "did not resync" not in _resync.lower())
                except Exception as _we:
                    _log(f"w32tm /resync failed: {type(_we).__name__}: {_we}")

                if not _resync_ok:
                    # POD-10/POD-11, 2026-09-21: "The computer did not resync
                    # because no time data was available" — this jump host has
                    # no NTP peer it can reach at all, so a resync has nothing
                    # to sync FROM and cannot fix drift by itself. Set the
                    # clock directly from this controller's own UTC time
                    # instead, which needs no reachable peer on the jump
                    # host's network.
                    import datetime as _dt
                    _utc_iso = _dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
                    _log(f"no NTP peer reachable — setting the clock directly "
                         f"from this controller's UTC time ({_utc_iso})")
                    try:
                        _setdate = sess.run_ps(
                            "$c = [DateTime]::Parse('" + _utc_iso + "', $null, "
                            "[System.Globalization.DateTimeStyles]::RoundtripKind); "
                            "Set-Date -Date $c 2>&1 | Out-String"
                        ).std_out.decode(errors="replace")
                        _log(f"Set-Date: {' '.join(_setdate.split())[:200]}")
                    except Exception as _sde:
                        _log(f"Set-Date failed: {type(_sde).__name__}: {_sde}")

                problems2, err2 = _run_conn_tool()
                if problems2 is not None:
                    problems = problems2
                    broken_here = [k for k in problems if k in OWNED]

            if broken_here:
                detail = "; ".join(f"[{k}] {problems[k][0]}" for k in broken_here)
                return False, f"Auth Proxy connectivity FAILED — {detail}"

            other = [k for k in problems if k not in OWNED]
            msg = f"DuoAuthProxy Running; connectivity OK for {', '.join(OWNED)}"
            if other:
                # Surfaced, never swallowed — the card just does not depend on it.
                msg += ("; NOTE unrelated section(s) report problems: "
                        + "; ".join(f"[{k}] {problems[k][0]}" for k in other))

            # The student's way in: a TOTP secret, and the login page on the
            # jump host desktop that renders codes from it.
            #
            # Both are provisioned in step_bootstrap, whose result is a long
            # pipe-joined string — so on 2026-09-02 "totp FAILED: 400 ... |
            # jumphost page: FAILED — no TOTP secret" sat inside a message that
            # still reported the step as PASSED, and the card went green with no
            # second factor and nothing on the desktop. The operator found it by
            # logging into the jump host, which is not a monitoring strategy.
            #
            # Assert it here, where a failure fails the card. Checked in the same
            # WinRM session that just proved the proxy healthy, so it costs one
            # extra command.
            # Two lists, deliberately. `gaps` is "I looked and it is missing";
            # `unknown` is "I could not look". Collapsing them is what made POD-4
            # report a broken student login path on 2026-09-14 when its bootstrap
            # had logged "totp: TOTP token POD514-PROCTOR bound ... | jumphost
            # page: ok" — the page was published, WinRM just timed out three times
            # under load and the step blamed the lab for its own blind spot.
            gaps, unknown = [], []
            try:
                with contextlib.closing(_sq.connect(db_path)) as _cv, _cv:
                    _cv.row_factory = _sq.Row
                    # ikey/skey/host come from the DB, not from the enclosing
                    # scope: step_bootstrap re-creates the Admin API application
                    # and rebinds duo_ikey/duo_skey LOCALLY (no nonlocal), so the
                    # closure can still hold the pre-rotation pair. Bootstrap
                    # does write the new pair here, so the row is authoritative.
                    _tr = _cv.execute("SELECT duo_admin_totp_secret, duo_ikey, "
                                      "duo_skey, duo_host FROM "
                                      "org_credentials WHERE org_number=?",
                                      (org_num,)).fetchone()
                if not (_tr and (_tr["duo_admin_totp_secret"] or "").strip()):
                    gaps.append("no duo_admin_totp_secret — the admin has no "
                                "phone-free second factor (hardware token)")
                else:
                    # Our column saying "there is a token" is not evidence that
                    # Duo has one. POD-7 on 2026-09-14 had duo_admin_totp_secret
                    # populated from an earlier session on reused org 517, so
                    # bootstrap logged "totp: token already provisioned" and
                    # skipped, verify passed green, and the admin in fact had
                    # phones=0 tokens=0 and only a Playwright virtual passkey —
                    # nobody could log in. Ask Duo.
                    #
                    # The Admin API does not expose admin-to-token bindings
                    # (GET /admin/v1/admins returns no tokens field), so this
                    # confirms the token EXISTS in the org, not that it is bound.
                    # Say exactly that rather than implying more.
                    try:
                        _toks = _duo_request((_tr["duo_ikey"] or "").strip(),
                                             (_tr["duo_skey"] or "").strip(),
                                             (_tr["duo_host"] or "").strip(),
                                             "GET", "/admin/v1/tokens"
                                             ).get("response", [])
                        _want = f"POD{org_num}-PROCTOR"
                        if not any(str(t.get("serial", "")).startswith(_want)
                                   for t in _toks):
                            gaps.append(
                                f"duo_admin_totp_secret is stored but Duo has no "
                                f"token with a {_want!r} serial ({len(_toks)} token(s) "
                                f"in the org) — the stored secret is stale, most "
                                f"likely left by an earlier session on this reused "
                                f"org; run duo_provision_admin_totp")
                    except Exception as _tke:
                        unknown.append(f"could not list Duo tokens to confirm the "
                                       f"stored secret ({type(_tke).__name__})")
            except _sq.Error as _ce:
                unknown.append(f"could not read duo_admin_totp_secret ({_ce})")

            # Must use a JUMP HOST session, not `sess`.
            #
            # `sess` is _winrm_connect_for_pod, which targets AD1 (AD_DC_IP) —
            # correct for the Auth Proxy checks above, because the proxy runs
            # there. The student login page is published to the JUMP HOST by
            # duo_publish_totp_page via _winrm_connect_jump. Checking AD1 for it
            # looked for the files on the wrong machine and reported
            # "Duo-Login.html,Duo Login.lnk = false,false" immediately after a
            # publish that had just written them successfully.
            _jump = None
            try:
                _jump = _winrm_connect_jump(pod_id, log=_log)
                _pg = _jump.run_ps(
                    r"$a=Test-Path 'C:\Users\Public\Duo-Login.html'; "
                    r"$b=Test-Path 'C:\Users\Public\Desktop\Duo Login.lnk'; "
                    r"Write-Output ('' + $a + ',' + $b)"
                ).std_out.decode(errors="replace").strip().lower()
                if "true,true" not in _pg.replace(" ", ""):
                    gaps.append(f"student login page/shortcut missing on the jump "
                                f"host (Duo-Login.html,Duo Login.lnk = {_pg or '?'})")
            except Exception as _pe:
                unknown.append(f"could not check the student login page on the jump "
                               f"host ({type(_pe).__name__}: {str(_pe)[:70]})")
            finally:
                try:
                    if _jump:
                        _jump.close()
                except Exception:
                    pass

            if gaps:
                # Something is genuinely missing. Only recommend re-provisioning
                # the TOTP token when the token is the thing that is missing —
                # the old advice said so unconditionally, and following it on a
                # POD whose token was fine would mint a new one and invalidate
                # the code the proctor already has.
                _fix = ("Call duo_publish_totp_page to republish the page."
                        if all("totp_secret" not in g for g in gaps) else
                        "Call duo_provision_admin_totp + duo_publish_totp_page, "
                        "or re-run the Duo card's bootstrap step.")
                _also = (f" (also could not verify: {'; '.join(unknown)})"
                         if unknown else "")
                return False, ("Auth Proxy healthy but the student login path is "
                               "incomplete — " + "; ".join(gaps) + _also
                               + ". " + _fix)
            if unknown:
                # Nothing was found missing; parts of the check could not run.
                # Pass, but say plainly what was never confirmed, so this reads as
                # an unverified pass rather than either a failure or a clean one.
                return True, (msg + "; NOT VERIFIED: " + "; ".join(unknown)
                              + " — nothing was found missing, but this pass is "
                                "incomplete; re-run verify to confirm")
            # Precisely what was confirmed, and nothing more. This used to read
            # "TOTP token + jump host login page present", which POD-7 showed to
            # be an overclaim: its admin had phones=0 tokens=0 and only a
            # Playwright virtual passkey, so no human could sign in, while this
            # step reported the token present because our own column was set.
            #
            # Duo's Admin API exposes no admin-to-token binding (GET
            # /admin/v1/admins returns no tokens field), so the strongest true
            # statement is that a matching token EXISTS in the org. Whether it
            # is attached to the admin — and therefore whether anyone can
            # actually log in — is not checkable from here. Say so.
            msg += ("; TOTP token exists in the org and the jump host login page "
                    "is present (Duo's API cannot confirm the token is attached "
                    "to the admin — sign in once to be sure)")
            return True, msg
        except Exception as e:
            return False, f"WinRM verify error: {type(e).__name__}: {e}"

    step_fns = {
        "bootstrap":        step_bootstrap,
        "org_setup":        step_org_setup,
        "authproxy_push":   step_authproxy_push,
        "ad_sync":          step_ad_sync,
        "saml_scim_config": step_saml_scim_config,
        "authproxy_enroll": step_authproxy_enroll,
        "scim_push":        step_scim_push_and_prune,
        "sso_saml":         step_sso_saml,
        "sso_authsource":   step_sso_authsource,
        "mfa_policy":       step_mfa_policy,
        "sso_test":         step_sso_test,
        "verify":           step_verify,
    }

    results = []
    final_ok = True
    for i, step in enumerate(DUO_CARD_STEPS):
        if i < from_step:
            continue
        ok, result = _run(step, step_fns[step])
        results.append(f"{step}={'OK' if ok else 'FAIL'}")
        if not ok:
            final_ok = False
            # Non-fatal steps: report the failure but keep going.
            # ad_sync is here because the later steps (SSO enrollment, verify)
            # are independent of user sync — but it must still show red rather
            # than the old soft-fail ok=True, which hid an empty Duo org.
            if step in ("scim_push", "verify", "saml_scim_config",
                        "ad_sync", "sso_saml", "sso_authsource",
                        "mfa_policy", "sso_test", "authproxy_enroll"):
                continue
            # Fatal steps: stop on first hard failure
            _log(f"  Hard failure at {step} — stopping")
            break

    summary = " | ".join(results)
    _log(f"Duo card done: {'OK' if final_ok else 'FAILED'} — {summary}")
    return final_ok, summary
