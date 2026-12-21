"""Automator mode: may this POD's consoles be reached as the automator instead of through iDAC?

One gate for every card (one_lab_proctor/PLAN_AUTOMATOR_ALL_CARDS.md). A POD is in automator mode when its
pods.scc_org names a PseudoCo org that this Mac's automator can sign into, i.e. the org is listed in
~/.one_lab_automator/envs.json and the automator key is present. Everything else (orgs not onboarded to the
One Cisco IdP, POD-45, a Mac without the automator bundle) keeps the iDAC path exactly as before.

What the gate does NOT require: the org's DUO-SCC keys file (duo/<org>.json). SCC, ISE and reset work only need
the sign-in; the Duo file gates the Duo steps alone (`Mode.has_duo`). PseudoCo-5001 had no Duo file on
2026-12-21 and must still get the automator for SCC.

Host only. The automator key never reaches a container, and container code must not open pod_state.db (hostdb
tripwire), so inside a container `for_pod` answers None without touching the DB: the caller stays on iDAC.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

import automator_sso

DUO_DIR = automator_sso.HOME / "duo"
# Owner's onboarding cache (enterprise id per org, onboard_org.py). Not in the bundle: a fallback only.
ONBOARD_ORGS = Path.home() / "sw_projects" / "one_lab_proctor" / "onboard" / "orgs.json"
# PODs that must never be switched, whatever their org says (POD-45: USC, its own always-on orgs).
NEVER = {"POD-45"}
_ORG = re.compile(r"pseudoco-(\d{3,4})\b", re.I)


@dataclass(frozen=True)
class Mode:
    pod_id: str
    org: str
    env: str               # Cloud Control environment id
    enterprise_id: str     # SCC enterprise id, "" if no source has it
    has_duo: bool          # duo/<org>.json present: DUO-SCC steps may run

    def oc(self) -> dict:
        """The dict duo_scc.enter_scc reads (enterprise_id only)."""
        return {"enterprise_id": self.enterprise_id}


def in_container() -> bool:
    return os.path.exists("/.dockerenv")      # same test as hostdb.py


def org_for_pod(pod_id: str, db_path: str) -> str:
    """The PseudoCo org number behind a POD (pods.scc_org). Raises LookupError when there is none."""
    with contextlib.closing(sqlite3.connect(db_path)) as c:
        row = c.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    if not row:
        raise LookupError(f"POD {pod_id} not found")
    m = _ORG.search(row[0] or "")
    if not m:
        raise LookupError(f"cannot derive the PseudoCo org from scc_org={row[0]!r}")
    return m.group(1)


def envs() -> dict:
    """org -> Cloud Control environment id, or {} when this Mac cannot sign in as the automator."""
    if not (automator_sso.KEY.exists() and automator_sso.ENVS.exists()):
        return {}
    try:
        d = json.loads(automator_sso.ENVS.read_text())
    except (OSError, ValueError):
        return {}
    return {str(k): str(v) for k, v in d.items()} if isinstance(d, dict) else {}


def enterprise_id(org: str) -> str:
    """SCC enterprise id: the org's Duo file, else the owner's onboarding cache, else ""."""
    for path, pick in ((DUO_DIR / f"{org}.json", lambda d: d.get("enterprise_id")),
                       (ONBOARD_ORGS, lambda d: d.get(org))):
        try:
            v = pick(json.loads(path.read_text()))
        except (OSError, ValueError, AttributeError):
            continue
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def for_pod(pod_id: str, db_path: str, log=None) -> Mode | None:
    """Mode for this POD, or None = use iDAC as today. Never raises."""
    _log = log or (lambda m: None)
    if pod_id in NEVER or in_container():
        return None
    try:
        org = org_for_pod(pod_id, db_path)
    except (LookupError, sqlite3.Error):
        return None
    env = envs().get(org, "")
    if not env:
        return None
    mode = Mode(pod_id, org, env, enterprise_id(org), (DUO_DIR / f"{org}.json").exists())
    _log(f"[automator] {pod_id} -> PseudoCo-{org}: automator mode"
         + ("" if mode.enterprise_id else " (no SCC enterprise id on file)")
         + ("" if mode.has_duo else " (no DUO-SCC keys: Duo steps stay off)"))
    return mode
