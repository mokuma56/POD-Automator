"""Automator sign-in to a PseudoCo Cloud Control environment (DUO-SCC, and later every card; see
one_lab_proctor/PLAN_AUTOMATOR_ALL_CARDS.md).

Mints a signed IdP-initiated SAML Response for the automator user and returns a self-posting form that a
Playwright page loads with set_content. Nothing here is secret: the trust is the key. Everything that identifies
the automator lives in ~/.one_lab_automator/ (700), which reaches a proctor's Mac only through the encrypted
bundle (automator_bundle.py):

  idp.key, idp.crt    automator IdP signing key + cert (600)
  envs.json           {"540": "<Cloud Control environment id>", ...}
  automator.json      {"email", "idp_entity", "webex_org", "relay", "first", "last"}
  duo/<org>.json      DUO-SCC org keys (Duo Admin API, SCIM token, ...)
  logins.log          one line per minted sign-in (time, org, result; never the assertion)

Never deploy this or that folder to node2 or any public host: the public seat site must never be able to
mint the automator.

  uv run python3 automator_sso.py test 540 541     # sign in headless and read the environment name only
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets
import stat
import subprocess
import sys
import time
from pathlib import Path

HOME = Path.home() / ".one_lab_automator"
KEY, CERT, ENVS, CONF, LOG = (HOME / "idp.key", HOME / "idp.crt", HOME / "envs.json", HOME / "automator.json",
                              HOME / "logins.log")
CONF_KEYS = ("email", "idp_entity", "webex_org", "relay")

NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
ATTR_UNSPEC = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
AC_UNSPEC = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
ASSERTION_LIFE_S = 120
CLOCK_SKEW_S = 60


class NotSetUp(RuntimeError):
    """This Mac has no (or an unsafe) automator key folder: import the automator bundle first."""


# ── exc-c14n-shaped XML (copied unchanged from the seat site's signer, which tests verify with signxml) ──────

def _t(s: str) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xD;")


def _a(s: str) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
            .replace("\t", "&#x9;").replace("\n", "&#xA;").replace("\r", "&#xD;"))


def _el(tag: str, attrs=None, inner: str = "", ns=None) -> str:
    parts = [tag]
    parts += [f'xmlns:{p}="{_a(u)}"' for p, u in sorted(ns or [])]
    parts += [f'{k}="{_a(v)}"' for k, v in sorted(attrs or []) if v is not None]
    return f"<{' '.join(parts)}>{inner}</{tag}>"


def _ts(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _new_id() -> str:
    return "_" + secrets.token_hex(20)


def pem_body(pem: str) -> str:
    return "".join(l.strip() for l in pem.splitlines() if l.strip() and not l.startswith("-----"))


def _rsa_sha256(key_path: str, data: bytes) -> str:
    out = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_path], input=data,
                         capture_output=True, timeout=10, check=True).stdout
    return base64.b64encode(out).decode()


def _signature(ref_id: str, canonical_without_sig: str, key_path: str, cert_b64: str) -> str:
    digest = base64.b64encode(hashlib.sha256(canonical_without_sig.encode()).digest()).decode()
    inner = (_el("ds:CanonicalizationMethod", [("Algorithm", C14N)])
             + _el("ds:SignatureMethod", [("Algorithm", RSA_SHA256)])
             + _el("ds:Reference", [("URI", "#" + ref_id)],
                   _el("ds:Transforms", inner=_el("ds:Transform", [("Algorithm", ENVELOPED)])
                       + _el("ds:Transform", [("Algorithm", C14N)]))
                   + _el("ds:DigestMethod", [("Algorithm", SHA256)])
                   + _el("ds:DigestValue", inner=digest)))
    signed_info_c14n = _el("ds:SignedInfo", inner=inner, ns=[("ds", NS_DS)])
    sig = _rsa_sha256(key_path, signed_info_c14n.encode())
    return _el("ds:Signature", ns=[("ds", NS_DS)], inner=_el("ds:SignedInfo", inner=inner)
               + _el("ds:SignatureValue", inner=sig)
               + _el("ds:KeyInfo", inner=_el("ds:X509Data", inner=_el("ds:X509Certificate", inner=cert_b64))))


def _after_issuer(xml: str, sig: str) -> str:
    i = xml.index("</saml:Issuer>") + len("</saml:Issuer>")
    return xml[:i] + sig + xml[i:]


def build_response(*, email: str, first: str, last: str, idp_entity: str, sp_entity: str, acs: str,
                   key_path: str, cert_b64: str, now: float | None = None) -> str:
    n = time.time() if now is None else now
    aid, rid = _new_id(), _new_id()
    nb, na = _ts(n - CLOCK_SKEW_S), _ts(n + ASSERTION_LIFE_S)
    attrs = [("firstName", first), ("lastName", last), ("email", email)]
    inner = (
        _el("saml:Issuer", inner=_t(idp_entity))
        + _el("saml:Subject", inner=_el("saml:NameID", [("Format", NAMEID_EMAIL)], _t(email))
              + _el("saml:SubjectConfirmation", [("Method", BEARER)],
                    _el("saml:SubjectConfirmationData", [("NotOnOrAfter", na), ("Recipient", acs)])))
        + _el("saml:Conditions", [("NotBefore", nb), ("NotOnOrAfter", na)],
              _el("saml:AudienceRestriction", inner=_el("saml:Audience", inner=_t(sp_entity))))
        + _el("saml:AuthnStatement", [("AuthnInstant", _ts(n)), ("SessionIndex", aid)],
              _el("saml:AuthnContext", inner=_el("saml:AuthnContextClassRef", inner=AC_UNSPEC)))
        + _el("saml:AttributeStatement", inner="".join(
            _el("saml:Attribute", [("Name", k), ("NameFormat", ATTR_UNSPEC)], _el("saml:AttributeValue", inner=_t(v)))
            for k, v in attrs)))
    assertion = _el("saml:Assertion", [("ID", aid), ("IssueInstant", _ts(n)), ("Version", "2.0")],
                    inner, ns=[("saml", NS_SAML)])
    assertion = _after_issuer(assertion, _signature(aid, assertion, key_path, cert_b64))
    response = _el("samlp:Response", [("Destination", acs), ("ID", rid), ("IssueInstant", _ts(n)), ("Version", "2.0")],
                   _el("saml:Issuer", inner=_t(idp_entity), ns=[("saml", NS_SAML)])
                   + _el("samlp:Status", inner=_el("samlp:StatusCode", [("Value", SUCCESS)]))
                   + assertion, ns=[("samlp", NS_SAMLP)])
    return _after_issuer(response, _signature(rid, response, key_path, cert_b64))


# ── this Mac's automator folder ──────────────────────────────────────────────────────────────────────────────

def _private(p: Path) -> None:
    mode = stat.S_IMODE(p.stat().st_mode)
    if mode & 0o077:
        raise NotSetUp(f"{p} is mode {oct(mode)}; must not be group/world accessible")


def load() -> tuple[dict, dict]:
    """(envs, conf), after checking the folder exists and is private. Raises NotSetUp."""
    missing = [p.name for p in (KEY, CERT, ENVS, CONF) if not p.exists()]
    if not HOME.exists() or missing:
        raise NotSetUp("this Mac has no automator keys" + (f" (missing: {', '.join(missing)})" if HOME.exists() else "")
                       + ": import the automator bundle (home page → Automator Keys, under Org Credentials)")
    _private(HOME)
    _private(KEY)
    envs, conf = json.loads(ENVS.read_text()), json.loads(CONF.read_text())
    bad = [k for k in CONF_KEYS if not conf.get(k)]
    if bad:
        raise NotSetUp(f"{CONF} lacks {', '.join(bad)}")
    return envs, conf


def status() -> dict:
    """What the dashboard may show: never a key, token or id."""
    try:
        envs, _ = load()
    except NotSetUp as e:
        return {"ready": False, "why": str(e), "orgs": [], "org_files": []}
    duo = sorted(p.stem for p in (HOME / "duo").glob("*.json")) if (HOME / "duo").exists() else []
    return {"ready": True, "why": "", "orgs": sorted(envs), "org_files": duo}


def _log(org: str, result: str) -> None:
    with open(LOG, "a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} org={org} {result}\n")
    LOG.chmod(0o600)


def form_html(org: str, why: str = "duo-scc") -> str:
    """Self-posting sign-in form for ONE org. Load it with page.set_content; never write it to a file or a log."""
    envs, conf = load()
    env = envs.get(str(org))
    if not env:
        raise NotSetUp(f"no Cloud Control environment id for PseudoCo-{org} in {ENVS}: re-import a newer bundle")
    sp = f"https://idbroker-b-us.webex.com/{conf['webex_org']}/{env}"
    acs = f"https://idbroker-b-us.webex.com/idb/Consumer/metaAlias/{conf['webex_org']}/{env}/sp"
    xml = build_response(email=conf["email"], first=conf.get("first", "POD"), last=conf.get("last", "Automator"),
                         idp_entity=conf["idp_entity"], sp_entity=sp, acs=acs, key_path=str(KEY),
                         cert_b64=pem_body(CERT.read_text()))
    _log(str(org), f"form minted ({why})")
    resp = base64.b64encode(xml.encode()).decode()
    return (f'<!doctype html><form method="post" action="{html.escape(acs)}">'
            f'<input type="hidden" name="SAMLResponse" value="{resp}">'
            f'<input type="hidden" name="RelayState" value="{html.escape(conf["relay"])}"></form>'
            f'<script>document.forms[0].submit()</script>')


def test_login(org: str) -> bool:
    """Sign in headless and read the environment name only. Changes nothing."""
    from playwright.sync_api import sync_playwright
    form = form_html(org, "test")
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True)
        page = b.new_context(viewport={"width": 1400, "height": 900}).new_page()
        page.set_content(form)
        name, url = "", ""
        for _ in range(20):
            page.wait_for_timeout(2000)
            url = page.url
            if url.startswith("https://cloud.cisco.com/home"):
                try:
                    name = page.locator("header button").first.inner_text().split("\n")[0].strip()
                except Exception:  # header still rendering
                    name = ""
                if name and name != "No Environment":
                    break
        b.close()
    ok = url.startswith("https://cloud.cisco.com/home") and name == f"PseudoCo-{org}"
    _log(str(org), f"{'PASS' if ok else 'FAIL'} test landed={url[:60]} env={name or '?'}")
    print(f"{org}: {'PASS' if ok else 'FAIL'} ({name or url[:60]})")
    return ok


if __name__ == "__main__":
    if sys.argv[1:2] != ["test"] or len(sys.argv) < 3:
        sys.exit("usage: automator_sso.py test <org> [<org> ...]")
    sys.exit(0 if all([test_login(o) for o in sys.argv[2:]]) else 1)
