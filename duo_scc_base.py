"""DUO-SCC base setup: once per PseudoCo org, before the DUO-SCC card can bind it to a POD.

The automator signs in through Cloud Control -> Security -> SCC -> Launch Duo Admin Panel (automator_sso, no
password, no MFA), creates the Duo Admin API application and writes ~/.one_lab_automator/duo/<org>.json (600)
with the same field names as 510's:

  org, admin_api {ikey, skey, host}, admin_host, app_url, created, enterprise_id

Everything else in an org file (sa_*, duo_saml_app_ikey, authproxy_sso_cfg, bound_pod/bound_at) is written by
the card's first bind, not here. Writing bound_* here would make release_prev try to release a POD that was
never bound.

Guards: refuses an org that already has a file, an org not in envs.json, an SCC page that is not this org, an
ambiguous enterprise id, a Duo host another org file already uses, and a Duo that already holds an Admin API
application (its secret would not be on file; adopt or delete it by hand). Keys are written the moment they are
harvested (O_EXCL, 600), then checked against the Admin API. Logs go through duo_scc.mask(); keys are never
printed.

  uv run --with playwright python3 duo_scc_base.py 540 [541 ...]

Undo per org: Duo Admin Panel -> Applications -> the Admin API application -> Delete; remove duo/<org>.json.
Mac only: never deploy this to node2.
"""
from __future__ import annotations

import collections
import datetime as _dt
import json
import os
import re
import sys

import duo_scc as ds

BASE_FIELDS = ("org", "admin_api", "admin_host", "app_url", "created", "enterprise_id")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ENT = re.compile(r"enterprise(?:Id=|s?/)(" + _UUID + ")", re.I)


def build_record(org: str, keys: dict, admin_host: str, app_url: str, enterprise_id: str) -> dict:
    if not (keys.get("ikey") and keys.get("skey") and keys.get("host")):
        raise ValueError("incomplete Admin API keys")
    return {"org": str(org), "admin_api": {k: keys[k] for k in ("ikey", "skey", "host")},
            "admin_host": admin_host, "app_url": app_url,
            "created": _dt.date.today().isoformat(), "enterprise_id": enterprise_id}


def write_new(org: str, rec: dict) -> str:
    """Create duo/<org>.json, mode 600; never overwrites."""
    p = ds.org_file(org)
    p.parent.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f, indent=1)
    return str(p)


def other_hosts(org: str) -> dict:
    """{admin_host or api host: org} of every other org file."""
    out = {}
    for p in ds.ORG_DIR.glob("*.json") if ds.ORG_DIR.exists() else []:
        if p.stem == str(org):
            continue
        try:
            oc = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        for h in (oc.get("admin_host"), (oc.get("admin_api") or {}).get("host")):
            if h:
                out[h] = p.stem
    return out


def precheck(org: str) -> None:
    import automator_sso
    p = ds.org_file(org)  # validates the org number
    if p.exists():
        raise FileExistsError(f"{p} already exists: base setup was done for PseudoCo-{org}")
    envs, _ = automator_sso.load()
    if str(org) not in envs:
        raise LookupError(f"PseudoCo-{org} is not in envs.json (automator not onboarded there)")


def base_setup(org: str, log=None, headless: bool = True) -> tuple[bool, str]:
    import duo_automation as da
    _log = log or (lambda s: print(f"  [duo-base {org}] {s}", flush=True))
    lg = lambda s: _log(ds.mask(s))
    org = str(org)
    try:
        precheck(org)
    except (FileExistsError, LookupError, ValueError) as e:
        return False, f"refused: {e}"
    except Exception as e:  # automator_sso.NotSetUp
        return False, f"automator not set up: {e}"

    seen: collections.Counter = collections.Counter()

    def on_req(r):
        for m in _ENT.finditer(r.url):
            seen[m.group(1).lower()] += 1

    pw, br, ctx, admin = ds.open_duo_admin(org, {}, lg, headless=headless, on_request=on_req)
    try:
        names = set()
        for pg in ctx.pages:
            if pg.url.startswith("https://security.cisco.com/"):
                names |= set(re.findall(r"PseudoCo[- ]?(\d+)", pg.evaluate("document.body.innerText")))
        if names != {org}:
            return False, f"refused: SCC page shows PseudoCo orgs {sorted(names) or 'none'}, expected only {org}"
        if len(seen) != 1:
            return False, f"refused: SCC used {len(seen)} enterprise ids, expected exactly 1"
        eid = next(iter(seen))
        admin_host = admin.url.split("/")[2]
        clash = other_hosts(org).get(admin_host)
        if clash:
            return False, f"refused: Duo {admin_host} is already PseudoCo-{clash}'s"
        lg(f"SCC PseudoCo-{org}, Duo {admin_host}")

        admin.goto(f"https://{admin_host}/applications", wait_until="load", timeout=60_000)
        admin.wait_for_timeout(6000)
        existing = admin.evaluate("""() => [...document.querySelectorAll('td,a,span')]
            .filter(e => (e.innerText || '').trim() === 'Admin API').length""")
        if existing:
            return False, (f"refused: this Duo already lists an Admin API application ({existing}); its secret is "
                           f"not on file. Delete it in Duo or adopt it by hand, then re-run")

        keys = da._pw_create_admin_api_app(admin, admin_host, log=lg)
        app_url = admin.url if "/applications/" in admin.url else ""
        path = write_new(org, build_record(org, keys, admin_host, app_url, eid))
        lg(f"wrote {path} (600)")
        ok, msg = da.duo_verify_credentials(keys["ikey"], keys["skey"], keys["host"])
        keys = None
        if not ok:
            return False, (f"keys written but the Admin API does not answer yet ({ds.mask(msg)[:120]}); "
                           f"check the application's permissions in Duo")
        return True, f"PseudoCo-{org}: Admin API ok ({ds.mask(msg).split('—')[-1].strip()}); {path}"
    finally:
        try:
            br.close()
            pw.stop()
        except Exception:  # cleanup only
            pass


def main(argv: list) -> int:
    headless = "--headed" not in argv
    orgs = [a for a in argv if not a.startswith("--")]
    if not orgs:
        print(__doc__)
        return 2
    bad = 0
    for org in orgs:
        try:
            ok, msg = base_setup(org, headless=headless)
        except Exception as e:
            ok, msg = False, f"{type(e).__name__}: {ds.mask(str(e))[:200]}"
        print(("OK   " if ok else "FAIL ") + msg, flush=True)
        bad += not ok
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
