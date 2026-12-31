"""Org Credentials card and the Org file (CSV) proctors import: 8 fields, blanks never overwrite."""
import csv
import io
import re
import sqlite3

import pytest

import dashboard as d

UUID = "11111111-2222-3333-4444-555555555555"
FULL = {"sa_org_id": "8000001", "sa_api_key": "k1", "sa_api_secret": "s1", "scc_org_uuid": UUID,
        "pxgrid_cloud_email": "a@x.test", "pxgrid_cloud_password": "p1", "pxgrid_cloud_account": "PseudoCo-900",
        "meraki_org_id": "686235993220599999"}
RUN_COLS = ("duo_ikey", "duo_skey", "duo_host", "sa_scim_token", "idac_url", "scc_api_key", "cdfmc_host")


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "t.db"

    def conn():
        c = sqlite3.connect(path)
        c.row_factory = sqlite3.Row
        return c

    with conn() as c:
        cols = [f"{k} TEXT DEFAULT ''" for k in (*d.ORG_CARD_FIELDS, *RUN_COLS)]
        c.execute(f"CREATE TABLE org_credentials (org_number TEXT PRIMARY KEY, updated_at TEXT, {', '.join(cols)})")
        c.execute("INSERT INTO org_credentials (org_number, duo_skey, sa_api_key) VALUES ('901', 'duo-secret', 'old')")
    monkeypatch.setattr(d, "_db", conn)
    return conn


@pytest.fixture
def web(db):
    return d.app.test_client()


def _row(db, org):
    c = db()
    r = c.execute("SELECT * FROM org_credentials WHERE org_number=?", (org,)).fetchone()
    c.close()
    return dict(r) if r else None


def _import(web, text):
    return web.post("/api/org-credentials/import", data={"file": (io.BytesIO(text.encode()), "o.csv")})


def test_export_then_import_carries_every_card_field_and_no_duo_secret(web, db):
    assert web.post("/api/org-credentials/900", json=FULL).status_code == 200
    out = web.get("/api/org-credentials/export.csv").get_data(as_text=True)
    assert "duo-secret" not in out
    assert next(csv.reader(io.StringIO(out))) == ["org_number", *d.ORG_CARD_FIELDS]
    c = db()
    c.execute("DELETE FROM org_credentials WHERE org_number='900'")
    c.commit()
    c.close()
    r = _import(web, out)
    assert r.status_code == 200 and r.get_json()["imported"] == 2 and r.get_json()["not_in_file"] == []
    assert {k: _row(db, "900")[k] for k in FULL} == FULL
    assert _row(db, "901")["duo_skey"] == "duo-secret"


def test_blank_cells_and_blank_inputs_keep_saved_values(web, db):
    assert _import(web, "org_number,sa_api_key,sa_org_id\n901,,8000002\n").status_code == 200
    assert web.post("/api/org-credentials/901", json={"sa_api_key": " ", "meraki_org_id": "77"}).status_code == 200
    r = _row(db, "901")
    assert (r["sa_api_key"], r["sa_org_id"], r["meraki_org_id"]) == ("old", "8000002", "77")


def test_older_org_file_is_accepted_and_its_duo_columns_ignored(web, db):
    r = _import(web, "org_number,duo_ikey,duo_skey,sa_org_id,sa_api_key,sa_api_secret\n901,I,OTHER,8000003,new,s\n")
    assert r.status_code == 200 and "pxGrid password" in r.get_json()["not_in_file"]
    row = _row(db, "901")
    assert row["duo_skey"] == "duo-secret" and row["duo_ikey"] == "" and row["sa_api_key"] == "new"


@pytest.mark.parametrize("bad", ["900,6.86236E+17", "x9,123"])
def test_one_bad_row_imports_nothing(web, db, bad):
    r = _import(web, f"org_number,meraki_org_id\n902,123\n{bad}\n")
    assert r.status_code == 400 and "Nothing was imported" in r.get_json()["error"]
    assert "6.86" not in r.get_json()["error"]
    assert _row(db, "902") is None


def test_not_an_org_file_and_bad_save_are_refused(web, db):
    assert _import(web, "a,b\n1,2\n").status_code == 400
    assert web.post("/api/org-credentials/903", json={"scc_org_uuid": "nope"}).status_code == 400
    assert _row(db, "903") is None


def test_save_ignores_fields_the_card_does_not_own(web, db):
    web.post("/api/org-credentials/901", json={"duo_skey": "x", "idac_url": "y"})
    assert _row(db, "901")["duo_skey"] == "duo-secret" and _row(db, "901")["idac_url"] == ""


def test_list_names_what_is_missing_without_secrets_and_get_returns_card_fields_only(web):
    web.post("/api/org-credentials/900", json=FULL)
    by = {o["org_number"]: o for o in web.get("/api/org-credentials").get_json()}
    assert by["900"]["missing"] == [] and "Meraki org ID" in by["901"]["missing"]
    assert "Secure Access key" not in by["901"]["missing"]
    assert all(set(o) == {"org_number", "updated_at", "scc_org_uuid", "missing"} for o in by.values())
    assert set(web.get("/api/org-credentials/901").get_json()) == {"org_number", *d.ORG_CARD_FIELDS}


def test_card_inputs_match_the_server_fields():
    js = re.search(r"const ORG_FIELDS = \[(.*?)\]", d.DASHBOARD_HTML, re.S).group(1)
    assert sorted(re.findall(r"'(\w+)'", js)) == sorted(d.ORG_CARD_FIELDS)
    assert sorted(re.findall(r"\+ col\('[^']+', '(\w+)'", d.DASHBOARD_HTML)) == sorted(d.ORG_CARD_FIELDS)
    for gone in ("blobAgeWarning", "oc-authproxy_cfg", "oc-scc_password"):
        assert gone not in d.DASHBOARD_HTML


def test_older_database_gains_the_card_columns():
    src = open(d.__file__).read()
    added = src[src.index("# Migration: add columns if upgrading"):src.index("# Global key-value config (CCO")]
    created = src[src.index("CREATE TABLE IF NOT EXISTS org_credentials"):src.index("# Migration: add columns")]
    assert all(k in added or k in created for k in d.ORG_CARD_FIELDS)


def test_panel_matches_automator_keys():
    h = d.DASHBOARD_HTML
    pill = "border-radius:10px"
    js = h[h.index("async function initOrgCredsList"):h.index("function toggleOrgCreds")]
    assert "'PseudoCo-' + num" in js and "&#10003; " in js and "'ready: ' + n + ' orgs'" in js
    assert "orgs: ' + (okOrgs.join(', ')" in js  # org numbers in the badge, as Automator Keys
    css = h[h.index("  .org-card {"):h.index("  .org-card:hover")]
    assert pill in css and "#00e68a" in css and "#0d5a3a" in css
    for i in ("org-creds-hint", "org-creds-status"):
        assert f'id="{i}"' in h
