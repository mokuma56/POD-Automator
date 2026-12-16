import base64
import io
import json
import stat
import subprocess

import pytest

import automator_bundle as ab
import automator_sso as asso

PW = "correct horse battery"


def _home(tmp_path):
    h = tmp_path / "auto"
    (h / "duo").mkdir(parents=True)
    h.chmod(0o700)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                    "-keyout", str(h / "idp.key"), "-out", str(h / "idp.crt")], check=True, capture_output=True)
    (h / "idp.key").chmod(0o600)
    (h / "envs.json").write_text(json.dumps({"510": "env-510", "540": "env-540"}))
    (h / "automator.json").write_text(json.dumps({"email": "a@x.test", "idp_entity": "https://x.test/md",
                                                  "webex_org": "w", "relay": "https://r.test/"}))
    (h / "duo" / "510.json").write_text(json.dumps({"admin_api": {"skey": "s"}}))
    return h


def _mode(p):
    return stat.S_IMODE(p.stat().st_mode)


def test_round_trip_into_an_empty_mac(tmp_path):
    src = _home(tmp_path)
    blob = ab.seal(ab.collect(src), PW)
    assert b"BEGIN" not in blob and b"env-510" not in blob  # encrypted, not just encoded
    dst = tmp_path / "proctor"
    res = ab.import_bundle(blob, PW, dst)
    assert res["orgs"] == ["510", "540"] and res["org_files"] == ["510"] and not res["backed_up"]
    for name in ab.REQUIRED + ("duo/510.json",):
        assert (dst / name).read_bytes() == (src / name).read_bytes()
        assert _mode(dst / name) == 0o600
    assert _mode(dst) == 0o700 and _mode(dst / "duo") == 0o700


def test_reimport_keeps_previous_copy_and_extra_org_files(tmp_path):
    src = _home(tmp_path)
    dst = tmp_path / "proctor"
    ab.import_bundle(ab.seal(ab.collect(src), PW), PW, dst)
    (dst / "duo" / "541.json").write_text("{}")
    (src / "envs.json").write_text(json.dumps({"510": "env-510"}))
    res = ab.import_bundle(ab.seal(ab.collect(src), PW), PW, dst)
    assert res["backed_up"] == ["envs.json"] and "idp.key" in res["unchanged"]
    assert list(dst.glob("envs.json.pre-import-*"))
    assert (dst / "duo" / "541.json").exists()


def test_wrong_passphrase_short_passphrase_and_junk(tmp_path):
    blob = ab.seal(ab.collect(_home(tmp_path)), PW)
    with pytest.raises(ab.BundleError, match="wrong passphrase"):
        ab.unseal(blob, PW + "x")
    with pytest.raises(ab.BundleError, match="at least"):
        ab.seal({}, "short")
    with pytest.raises(ab.BundleError, match="not an automator bundle"):
        ab.unseal(b"hello", PW)


def test_unexpected_file_names_are_refused(tmp_path):
    files = ab.collect(_home(tmp_path))
    files["../../.ssh/authorized_keys"] = b"x"
    with pytest.raises(ab.BundleError, match="unexpected file name"):
        ab.unseal(ab.seal(files, PW), PW)


def test_sso_status_and_form_from_the_folder(tmp_path, monkeypatch):
    h = _home(tmp_path)
    for n in ("HOME", "KEY", "CERT", "ENVS", "CONF", "LOG"):
        monkeypatch.setattr(asso, n, h / {"HOME": "", "KEY": "idp.key", "CERT": "idp.crt", "ENVS": "envs.json",
                                          "CONF": "automator.json", "LOG": "logins.log"}[n])
    st = asso.status()
    assert st == {"ready": True, "why": "", "orgs": ["510", "540"], "org_files": ["510"]}
    form = asso.form_html("510", "test")
    assert "env-510/sp" in form and "SAMLResponse" in form
    xml = base64.b64decode(form.split('name="SAMLResponse" value="')[1].split('"')[0]).decode()
    assert "a@x.test" in xml and xml.count("<ds:SignatureValue>") == 2
    assert _mode(h / "logins.log") == 0o600
    with pytest.raises(asso.NotSetUp, match="no Cloud Control environment id"):
        asso.form_html("999")
    (h / "idp.key").chmod(0o644)
    assert not asso.status()["ready"]


def test_import_route_is_local_only(tmp_path, monkeypatch):
    import dashboard
    seen = {}
    monkeypatch.setattr(ab, "import_bundle", lambda blob, pw: seen.update(pw=pw) or
                        {"orgs": ["510"], "org_files": [], "written": [], "unchanged": [], "backed_up": [],
                         "created": "t"})
    c = dashboard.app.test_client()
    data = lambda: {"bundle": (io.BytesIO(b"{}"), "a.olab"), "passphrase": PW}
    r = c.post("/api/automator/import", data=data(), environ_base={"REMOTE_ADDR": "10.1.2.3"})
    assert r.status_code == 403 and not seen
    r = c.post("/api/automator/import", data=data(), environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert r.status_code == 200 and seen["pw"] == PW


def test_status_route_and_home_panel(monkeypatch):
    import dashboard
    monkeypatch.setattr(asso, "status", lambda: {"ready": True, "why": "", "orgs": ["510"], "org_files": ["510"]})
    r = dashboard.app.test_client().get("/api/automator/status")
    assert r.status_code == 200 and set(r.get_json()) == {"ready", "why", "orgs", "org_files"}
    html = dashboard.DASHBOARD_HTML
    assert html.index('id="org-creds-section"') < html.index('id="automator-keys-section"') < html.index('id="summary"')
    assert 'id="duoscc-bundle-file"' not in html  # the import box lives only in the home panel now
