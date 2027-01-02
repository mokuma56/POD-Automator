"""Named database operations — the ONLY SQL a container may cause to run.

Why this module exists
    data/pod_state.db is WAL-mode SQLite shared between the host dashboard and
    the per-POD containers through a Docker Desktop bind mount. WAL needs the
    -shm index to be coherently shared memory for every process touching the
    file, and a Mac host process and a process inside Docker's Linux VM do not
    get that. Under concurrent writes the dashboard's view of the WAL index
    went stale and every new connection in that process failed with
    "disk I/O error" (the "wedge"), while a fresh CLI integrity_check said ok.

    The fix is host-writes-only: only the dashboard process opens the file.
    Containers send a named operation over HTTP (hostdb.call) and the
    dashboard runs it here, on its own connection (POST /api/hostdb/<op>).

Rules for ops
    * One op per access pattern, parameterised — no SQL crosses the wire, so the
      endpoint cannot be used to run arbitrary statements.
    * The SQL is lifted verbatim from the call site it replaced, so behaviour is
      unchanged; where a call site had a comment explaining the SQL, the
      comment moved here with it.
    * Every op takes the connection first and returns something JSON-able.
    * Ops do not commit; run() does, once, so each op is one transaction.
"""
import datetime
import re
import sqlite3

# ── registry ──────────────────────────────────────────────────────────────────

OPS = {}


def op(fn):
    OPS[fn.__name__] = fn
    return fn


class UnknownOp(KeyError):
    pass


def run(name: str, conn: sqlite3.Connection, **params):
    """Run op *name* on *conn* as one transaction and return its result."""
    fn = OPS.get(name)
    if fn is None:
        raise UnknownOp(name)
    try:
        result = fn(conn, **params)
        conn.commit()
        return result
    except BaseException:
        conn.rollback()
        raise


def _utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cols(conn, table: str) -> set:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


# ── pods ──────────────────────────────────────────────────────────────────────

# Columns a container may write on its own POD row. Deliberately narrow: the
# credential columns (scc_api_*, duo_*, sa_*, vpn_*) are the dashboard's alone.
POD_WRITABLE = frozenset({
    "router_serial", "sdwan_online", "status", "notes", "scc_org",
    "pod_number", "pod_site",
})
POD_READABLE = POD_WRITABLE | {"vpn_host", "pod_id"}


@op
def pod_update(conn, pod_id: str, fields: dict) -> int:
    """UPDATE pods SET <fields>, updated_at=now WHERE pod_id=?  -> rows changed.

    Columns this DB does not have are dropped rather than failing the write:
    phase_detect_pod_number used to fall back to writing pod_number alone on
    an older DB without pod_site, and the number is still worth recording.
    """
    bad = set(fields) - POD_WRITABLE
    if bad:
        raise ValueError(f"pod_update: column(s) not writable from a container: {sorted(bad)}")
    have = _cols(conn, "pods")
    use = {k: v for k, v in fields.items() if k in have}
    if not use:
        return 0
    sets = ", ".join(f"{k}=?" for k in use)
    cur = conn.execute(
        f"UPDATE pods SET {sets}, updated_at=datetime('now') WHERE pod_id=?",
        list(use.values()) + [pod_id])
    return cur.rowcount


@op
def pod_get(conn, pod_id: str, fields: list) -> dict | None:
    """Selected columns of one POD row, or None if the POD does not exist."""
    bad = set(fields) - POD_READABLE
    if bad:
        raise ValueError(f"pod_get: column(s) not readable from a container: {sorted(bad)}")
    have = _cols(conn, "pods")
    use = [f for f in fields if f in have]
    if not use:
        return {}
    row = conn.execute(f"SELECT {', '.join(use)} FROM pods WHERE pod_id=?",
                       (pod_id,)).fetchone()
    return dict(zip(use, row)) if row else None


# ── core pipeline (onboard.py) ────────────────────────────────────────────────

@op
def log_append(conn, pod_id: str, line: str) -> None:
    conn.execute("INSERT INTO pipeline_logs (pod_id, log_line) VALUES (?, ?)",
                 (pod_id, line))


@op
def pipeline_step_set(conn, pod_id: str, step_name: str, status: str,
                      result: str = "") -> None:
    """onboard.py's report_step: keep started_at, stamp completed_at on a
    terminal status, touch the POD row so the dashboard sees activity."""
    conn.execute("""
        INSERT OR REPLACE INTO pipeline_steps
            (pod_id, step_name, status, started_at, completed_at, result)
        VALUES (?, ?, ?,
            COALESCE((SELECT started_at FROM pipeline_steps WHERE pod_id=? AND step_name=?), datetime('now')),
            CASE WHEN ? IN ('completed','failed','skipped') THEN datetime('now') ELSE NULL END,
            ?)
    """, (pod_id, step_name, status, pod_id, step_name, status, result))
    conn.execute("UPDATE pods SET updated_at=datetime('now') WHERE pod_id=?", (pod_id,))


@op
def pipeline_state(conn, pod_id: str) -> dict:
    """What onboard.py's skip logic needs: completed steps + the sdwan flag."""
    rows = conn.execute("SELECT step_name, status FROM pipeline_steps WHERE pod_id=?",
                        (pod_id,)).fetchall()
    pod = conn.execute("SELECT sdwan_online FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    return {
        "completed": sorted(r[0] for r in rows if r[1] == "completed"),
        "sdwan_online": bool(pod) and (pod[0] or "") == "yes",
    }


# ── ISE card (ise_integrations.py) ────────────────────────────────────────────

@op
def ise_ensure_table(conn) -> None:
    """Create ise_steps; add pxGrid Cloud columns to org_credentials if missing."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ise_steps (
            pod_id        TEXT,
            step_name     TEXT,
            status        TEXT DEFAULT 'pending',
            result        TEXT DEFAULT '',
            started_at    TEXT,
            completed_at  TEXT,
            PRIMARY KEY (pod_id, step_name)
        )
    """)
    cols = _cols(conn, "org_credentials")
    for col in ["pxgrid_cloud_email", "pxgrid_cloud_password", "pxgrid_cloud_account"]:
        if col not in cols:
            conn.execute(f"ALTER TABLE org_credentials ADD COLUMN {col} TEXT DEFAULT ''")


@op
def ise_step_set(conn, pod_id: str, step: str, status: str, result: str = "") -> None:
    now = _utcnow()
    conn.execute("""
        INSERT INTO ise_steps (pod_id, step_name, status, result, started_at, completed_at)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(pod_id, step_name) DO UPDATE SET
            status=excluded.status, result=excluded.result,
            started_at=COALESCE(excluded.started_at, started_at),
            completed_at=excluded.completed_at
    """, (
        pod_id, step, status, result,
        now if status == "running" else None,
        now if status in ("completed", "failed", "skipped") else None,
    ))


@op
def ise_step_get(conn, pod_id: str, step: str) -> dict | None:
    row = conn.execute(
        "SELECT status, result, started_at FROM ise_steps WHERE pod_id=? AND step_name=?",
        (pod_id, step)).fetchone()
    return {"status": row[0], "result": row[1], "started_at": row[2]} if row else None


@op
def ise_steps_clear(conn, pod_id: str) -> int:
    return conn.execute("DELETE FROM ise_steps WHERE pod_id=?", (pod_id,)).rowcount


@op
def org_creds_for_pod(conn, pod_id: str) -> dict | None:
    """org_credentials for the POD's SCC org, plus scc_org; None if unresolvable.

    Carries secrets, like the existing /api/pod-scc-keys route does. The ISE
    card cannot run without them, so this only moves where they are read.
    """
    pod = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    if not pod:
        return None
    scc_org = pod[0] or ""
    m = re.search(r"pseudoco-(\d+)", scc_org)
    if not m:
        return None
    cur = conn.execute("SELECT * FROM org_credentials WHERE org_number=?", (m.group(1),))
    row = cur.fetchone()
    result = dict(zip([d[0] for d in cur.description], row)) if row else {}
    result["scc_org"] = scc_org  # always inject so steps can navigate directly
    return result


@op
def known_scc_org_uuids(conn) -> list:
    return sorted({(r[0] or "").strip().lower() for r in conn.execute(
        "SELECT scc_org_uuid FROM org_credentials "
        "WHERE scc_org_uuid IS NOT NULL AND scc_org_uuid != ''")})


# ── EVPN fabric card (evpn_fabric.py) ─────────────────────────────────────────

@op
def fabric_ensure_table(conn) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS fabric_steps (
            pod_id       TEXT NOT NULL,
            step_name    TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'pending',
            started_at   TEXT,
            completed_at TEXT,
            result       TEXT,
            PRIMARY KEY (pod_id, step_name)
        )
    """)


@op
def fabric_step_set(conn, pod_id: str, step_name: str, status: str,
                    result: str = "") -> None:
    conn.execute("""
        INSERT OR REPLACE INTO fabric_steps
            (pod_id, step_name, status, started_at, completed_at, result)
        VALUES (?, ?, ?,
            COALESCE((SELECT started_at FROM fabric_steps WHERE pod_id=? AND step_name=?), datetime('now')),
            CASE WHEN ? IN ('completed','failed','skipped') THEN datetime('now') ELSE NULL END,
            ?)
    """, (pod_id, step_name, status, pod_id, step_name, status, result))


@op
def fabric_completed(conn, pod_id: str) -> list:
    return sorted(r[0] for r in conn.execute(
        "SELECT step_name FROM fabric_steps WHERE pod_id=? AND status='completed'",
        (pod_id,)))


# ── SDA fabric card (sda_fabric.py) ───────────────────────────────────────────

@op
def sda_ensure_table(conn) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS sda_steps (
            pod_id       TEXT NOT NULL,
            mode         TEXT NOT NULL DEFAULT 'deploy',
            step_name    TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'pending',
            started_at   TEXT,
            completed_at TEXT,
            result       TEXT,
            PRIMARY KEY (pod_id, mode, step_name)
        )
    """)


@op
def sda_step_set(conn, pod_id: str, mode: str, step_name: str, status: str,
                 result=None) -> None:
    """Sets started_at on first RUNNING, completed_at on completed/failed."""
    now = _utcnow()
    row = conn.execute(
        "SELECT started_at FROM sda_steps WHERE pod_id=? AND mode=? AND step_name=?",
        (pod_id, mode, step_name)).fetchone()
    started = (row[0] if row else None) or (now if status == "running" else None)
    completed = now if status in ("completed", "failed") else None
    conn.execute("""
        INSERT INTO sda_steps (pod_id, mode, step_name, status, started_at, completed_at, result)
        VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(pod_id, mode, step_name) DO UPDATE SET
            status=excluded.status,
            started_at=COALESCE(excluded.started_at, started_at),
            completed_at=excluded.completed_at,
            result=excluded.result
    """, (pod_id, mode, step_name, status, started, completed, result))


@op
def sda_reset_running(conn, pod_id: str, mode: str) -> int:
    """Stale 'running' rows from a crashed run go back to pending."""
    return conn.execute(
        "UPDATE sda_steps SET status='pending', completed_at=NULL "
        "WHERE pod_id=? AND mode=? AND status='running'", (pod_id, mode)).rowcount


@op
def sda_completed(conn, pod_id: str, mode: str) -> list:
    return sorted(r[0] for r in conn.execute(
        "SELECT step_name FROM sda_steps WHERE pod_id=? AND mode=? AND status='completed'",
        (pod_id, mode)))


# ── Cloud Fabric card (cloud_fabric.py) ───────────────────────────────────────

@op
def cloudfabric_ensure_table(conn) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS cloudfabric_steps (
            pod_id       TEXT NOT NULL,
            mode         TEXT NOT NULL DEFAULT 'deploy',
            step_name    TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'pending',
            started_at   TEXT,
            completed_at TEXT,
            result       TEXT,
            PRIMARY KEY (pod_id, mode, step_name)
        )
    """)
    # Cloud IDs read off each switch by `show meraki connect`. Kept apart from
    # the step rows so Clear/Rollback do not lose them: once a switch has been
    # factory-reset into cloud config its out-of-band SSH is gone, and the
    # Cloud ID is the only handle left to claim it again.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS cloudfabric_devices (
            pod_id     TEXT NOT NULL,
            role       TEXT NOT NULL,
            serial     TEXT NOT NULL,
            updated_at TEXT,
            PRIMARY KEY (pod_id, role)
        )
    """)


@op
def cloudfabric_step_set(conn, pod_id: str, mode: str, step_name: str, status: str,
                         result=None) -> None:
    """Sets started_at on first RUNNING, completed_at on completed/failed."""
    now = _utcnow()
    row = conn.execute(
        "SELECT started_at FROM cloudfabric_steps WHERE pod_id=? AND mode=? AND step_name=?",
        (pod_id, mode, step_name)).fetchone()
    started = (row[0] if row else None) or (now if status == "running" else None)
    completed = now if status in ("completed", "failed") else None
    conn.execute("""
        INSERT INTO cloudfabric_steps (pod_id, mode, step_name, status, started_at, completed_at, result)
        VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(pod_id, mode, step_name) DO UPDATE SET
            status=excluded.status,
            started_at=COALESCE(excluded.started_at, started_at),
            completed_at=excluded.completed_at,
            result=excluded.result
    """, (pod_id, mode, step_name, status, started, completed, result))


@op
def cloudfabric_reset_running(conn, pod_id: str, mode: str) -> int:
    """Stale 'running' rows from a crashed run go back to pending."""
    return conn.execute(
        "UPDATE cloudfabric_steps SET status='pending', completed_at=NULL "
        "WHERE pod_id=? AND mode=? AND status='running'", (pod_id, mode)).rowcount


@op
def cloudfabric_completed(conn, pod_id: str, mode: str) -> list:
    return sorted(r[0] for r in conn.execute(
        "SELECT step_name FROM cloudfabric_steps WHERE pod_id=? AND mode=? AND status='completed'",
        (pod_id, mode)))


@op
def cloudfabric_clear_mode(conn, pod_id: str, mode: str) -> int:
    """A finished rollback clears the deploy rows, so the next Deploy starts over."""
    return conn.execute(
        "DELETE FROM cloudfabric_steps WHERE pod_id=? AND mode=?", (pod_id, mode)).rowcount


@op
def cloudfabric_device_set(conn, pod_id: str, role: str, serial: str) -> None:
    conn.execute("""
        INSERT INTO cloudfabric_devices (pod_id, role, serial, updated_at) VALUES (?,?,?,?)
        ON CONFLICT(pod_id, role) DO UPDATE SET serial=excluded.serial, updated_at=excluded.updated_at
    """, (pod_id, role, serial, _utcnow()))


@op
def cloudfabric_devices(conn, pod_id: str) -> dict:
    return {r[0]: r[1] for r in conn.execute(
        "SELECT role, serial FROM cloudfabric_devices WHERE pod_id=?", (pod_id,))}


# ── Fault Lab (fault_lab.py) ──────────────────────────────────────────────────
# One row per active injection, holding the original config to revert from.
# Deliberately NOT a session table: Delete POD / Full Reset must revert these
# first, and a row whose revert failed stays so the fault is never forgotten.

FAULTLAB_FIELDS = ("id", "pod_id", "scenario", "target", "network_name", "snapshot",
                   "status", "injected_at", "expires_at", "last_error")


def _faultlab_table(conn) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS fault_injections (
            id           TEXT PRIMARY KEY,
            pod_id       TEXT NOT NULL,
            scenario     TEXT NOT NULL,
            target       TEXT NOT NULL,
            network_name TEXT,
            snapshot     TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'injecting',
            injected_at  TEXT,
            expires_at   TEXT,
            last_error   TEXT DEFAULT ''
        )
    """)


def _faultlab_row(row) -> dict:
    return dict(zip(FAULTLAB_FIELDS, row))


@op
def faultlab_add(conn, id: str, pod_id: str, scenario: str, target: str, network_name: str,
                 snapshot: str, injected_at: str, expires_at: str) -> None:
    _faultlab_table(conn)
    conn.execute("""
        INSERT INTO fault_injections (id, pod_id, scenario, target, network_name, snapshot,
                                      status, injected_at, expires_at)
        VALUES (?,?,?,?,?,?,'injecting',?,?)
    """, (id, pod_id, scenario, target, network_name, snapshot, injected_at, expires_at))


@op
def faultlab_set_status(conn, record_id: str, status: str, last_error: str = "") -> int:
    _faultlab_table(conn)
    return conn.execute("UPDATE fault_injections SET status=?, last_error=? WHERE id=?",
                        (status, last_error, record_id)).rowcount


@op
def faultlab_get(conn, record_id: str) -> dict | None:
    _faultlab_table(conn)
    row = conn.execute(f"SELECT {', '.join(FAULTLAB_FIELDS)} FROM fault_injections WHERE id=?",
                       (record_id,)).fetchone()
    return _faultlab_row(row) if row else None


@op
def faultlab_find(conn, scenario: str, target: str) -> dict | None:
    """Any record, in any state, for this scenario on this target: a revert_failed
    row means the fault is still live, so it blocks a new injection too."""
    _faultlab_table(conn)
    row = conn.execute(f"SELECT {', '.join(FAULTLAB_FIELDS)} FROM fault_injections "
                       "WHERE scenario=? AND target=?", (scenario, target)).fetchone()
    return _faultlab_row(row) if row else None


@op
def faultlab_list(conn, pod_id: str | None = None) -> list:
    _faultlab_table(conn)
    sql = f"SELECT {', '.join(FAULTLAB_FIELDS)} FROM fault_injections"
    args = ()
    if pod_id:
        sql, args = sql + " WHERE pod_id=?", (pod_id,)
    return [_faultlab_row(r) for r in conn.execute(sql + " ORDER BY injected_at", args)]


@op
def faultlab_delete(conn, record_id: str) -> int:
    _faultlab_table(conn)
    return conn.execute("DELETE FROM fault_injections WHERE id=?", (record_id,)).rowcount


@op
def cloudfabric_org_creds(conn, pod_id: str) -> dict | None:
    """org_credentials for a POD's Cloud Fabric work.

    Normally the SCC org (org_creds_for_pod). A POD whose core pipeline has not
    run yet has no scc_org; for those, an org number recorded for the Cloud
    Fabric tab (cloudfabric_devices role "_org") links it without writing
    pods.scc_org, which the SCC/cdFMC steps treat as discovered fact.
    """
    creds = org_creds_for_pod(conn, pod_id)
    if creds:
        return creds
    row = conn.execute("SELECT serial FROM cloudfabric_devices WHERE pod_id=? AND role='_org'",
                       (pod_id,)).fetchone()
    if not row:
        return None
    cur = conn.execute("SELECT * FROM org_credentials WHERE org_number=?", (row[0],))
    hit = cur.fetchone()
    return dict(zip([d[0] for d in cur.description], hit)) if hit else None


# ── Switch repair (onboard.py, switch_console.py, switch_repair.py) ───────────
# switch_repairs        current repair per POD + switch; wiped with the session
# switch_repair_gate    "this run's pipeline has finished"; wiped with the session
# switch_repair_history append-only; outlives the POD, like failure_events
# switch_serials        dCloud device ID -> serial. Global, NOT per session: the
#                       console gateway has put one POD's session on another
#                       POD's switch, and this is what catches it.
#
# states: requested -> active -> ok | failed | cancelled
#         offered = failed check on a POD that was already READY; button only

SWITCH_REPAIR_FIELDS = ("pod_id", "role", "state", "stage", "stage_at", "reason", "kind", "detail",
                        "serial", "manual", "attempts", "requested_at", "finished_at")
_REPAIR_OPEN = ("requested", "active")
_REPAIR_NAMES = {"leaf1": "Leaf 1", "leaf2": "Leaf 2", "border_spine": "Border Spine"}


def _switch_repair_tables(conn) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS switch_repairs (
            pod_id TEXT NOT NULL, role TEXT NOT NULL,
            state TEXT NOT NULL, stage TEXT DEFAULT '', stage_at TEXT,
            reason TEXT DEFAULT '', kind TEXT DEFAULT '', detail TEXT DEFAULT '',
            serial TEXT DEFAULT '', manual INTEGER DEFAULT 0, attempts INTEGER DEFAULT 0,
            requested_at TEXT, finished_at TEXT,
            PRIMARY KEY (pod_id, role))
    """)
    conn.execute("CREATE TABLE IF NOT EXISTS switch_repair_gate ("
                 "pod_id TEXT PRIMARY KEY, pipeline_done INTEGER DEFAULT 0, updated_at TEXT)")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS switch_repair_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT, pod_id TEXT, role TEXT, serial TEXT,
            reason TEXT, result TEXT, detail TEXT, requested_at TEXT, finished_at TEXT)
    """)
    conn.execute("CREATE TABLE IF NOT EXISTS switch_serials (device_id TEXT PRIMARY KEY, "
                 "serial TEXT NOT NULL, pod_id TEXT, role TEXT, source TEXT, updated_at TEXT)")


def _repair_rows(conn, pod_id=None) -> list:
    sql = f"SELECT {', '.join(SWITCH_REPAIR_FIELDS)} FROM switch_repairs"
    args = ()
    if pod_id:
        sql, args = sql + " WHERE pod_id=?", (pod_id,)
    return [dict(zip(SWITCH_REPAIR_FIELDS, r))
            for r in conn.execute(sql + " ORDER BY requested_at, pod_id, role", args)]


def _repair_settle(conn, pod_id: str) -> str:
    """Decide the POD's READY state from the DB alone, in one transaction.

    Called by BOTH sides -- the pipeline when it ends and the repair when it
    closes -- so whichever comes second marks the POD ready. Leaving it to one
    side would let each wait for the other. Returns ready | repairing | failed | running.
    """
    done = {r[0] for r in conn.execute(
        "SELECT step_name FROM pipeline_steps WHERE pod_id=? AND status='completed'", (pod_id,))}
    for r in _repair_rows(conn, pod_id):        # a later re-check passed: nothing left to repair
        if r["state"] in ("failed", "offered", "cancelled") and f"verify_{r['role']}" in done:
            conn.execute("DELETE FROM switch_repairs WHERE pod_id=? AND role=?", (pod_id, r["role"]))
    rows = _repair_rows(conn, pod_id)
    pod = conn.execute("SELECT status FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    gate = conn.execute("SELECT pipeline_done FROM switch_repair_gate WHERE pod_id=?", (pod_id,)).fetchone()

    def _names(states):
        return ", ".join(_REPAIR_NAMES.get(r["role"], r["role"]) for r in rows if r["state"] in states)

    if any(r["state"] in _REPAIR_OPEN for r in rows):
        verdict, fields = "repairing", {"notes": f"Repairing {_names(_REPAIR_OPEN)}"}
    elif any(r["state"] in ("failed", "cancelled") for r in rows):
        verdict, fields = "failed", {"notes": f"Switch needs attention: {_names(('failed', 'cancelled'))}"}
    elif (gate and gate[0]) or (pod and (pod[0] or "") == "ready"):
        verdict, fields = "ready", {"status": "ready", "notes": "POD READY"}
    else:                       # pipeline still going, or it died: only clear our own note
        conn.execute("UPDATE pods SET notes='Switches OK' WHERE pod_id=? AND "
                     "(notes LIKE 'Repairing %' OR notes LIKE 'Switch needs attention%')", (pod_id,))
        return "running"
    pod_update(conn, pod_id, fields)
    return verdict


@op
def switch_repair_run_begin(conn, pod_id: str) -> dict:
    """A pipeline run starts: forget last run's finished repairs, reopen the gate.
    was_ready is read here, before this run changes anything: a POD that is
    already READY may be in a student's hands, so it is never reset unasked."""
    _switch_repair_tables(conn)
    pod = conn.execute("SELECT status FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    conn.execute("DELETE FROM switch_repairs WHERE pod_id=? AND state NOT IN ('requested','active')", (pod_id,))
    conn.execute("INSERT OR REPLACE INTO switch_repair_gate VALUES (?, 0, ?)", (pod_id, _utcnow()))
    return {"was_ready": bool(pod) and (pod[0] or "") == "ready"}


@op
def switch_repair_request(conn, pod_id: str, failures: dict, was_ready: bool = False,
                          manual: bool = False) -> list:
    """Ask for a repair. failures = {role: {"kind", "reason"}}. An open repair of
    the same switch is left alone. Returns the roles that were filed."""
    from switch_rules import PROTECTED_PODS
    if pod_id in PROTECTED_PODS:
        raise ValueError(f"{pod_id} is protected: its switches are never repaired automatically")
    _switch_repair_tables(conn)
    if not conn.execute("SELECT 1 FROM pods WHERE pod_id=?", (pod_id,)).fetchone():
        raise ValueError(f"{pod_id} does not exist")
    state = "offered" if was_ready and not manual else "requested"
    rows = _repair_rows(conn, pod_id)
    open_ = {r["role"] for r in rows if r["state"] in _REPAIR_OPEN}
    if not manual:          # one reset per switch and run: run_begin cleared the last run's rows
        open_ |= {r["role"] for r in rows if r["state"] == "failed" and r["attempts"]}
    filed = []
    for role, f in failures.items():
        if role not in _REPAIR_NAMES:
            raise ValueError(f"unknown switch {role!r}")
        if role in open_:
            continue
        now = _utcnow()
        conn.execute("""
            INSERT OR REPLACE INTO switch_repairs
                (pod_id, role, state, stage, stage_at, reason, kind, manual, attempts, requested_at)
            VALUES (?,?,?,?,?,?,?,?,0,?)
        """, (pod_id, role, state, "Waiting to start" if state == "requested" else "Not started",
              now, f.get("reason", "")[:400], f.get("kind", ""), int(manual), now))
        filed.append(role)
    if filed and state == "requested":
        _repair_settle(conn, pod_id)
    return filed


PRECHECK_MAX_AGE, PRECHECK_MIN_DOWN = 15 * 60, 5 * 60


@op
def switch_repair_from_precheck(conn, pod_id: str, was_ready: bool = False) -> list:
    """A run starts: file repairs for the leaves its pre-check found dead, so they are fixed
    while the router steps run. Everything else waits for the switch checks later in the run:
    a Border Spine (its reset takes routes away, and route_verification then reloads the HQ
    router), and a leaf first seen down under 5 minutes ago (it may still be booting)."""
    import json
    import time
    from switch_rules import LEAVES, PROTECTED_PODS, ROLES
    if was_ready or pod_id in PROTECTED_PODS:
        return []
    try:
        row = conn.execute("SELECT at, switches_down FROM preflight_results WHERE pod_id=?", (pod_id,)).fetchone()
    except sqlite3.OperationalError:          # no pre-check has ever run on this dashboard
        return []
    down, now = json.loads(row[1] or "{}") if row else {}, time.time()
    if not down or len(down) == len(ROLES) or now - (row[0] or 0) > PRECHECK_MAX_AGE:
        return []
    return switch_repair_request(conn, pod_id, {
        r: {"kind": "precheck", "reason": "Did not answer in the lab pre-check"}
        for r in LEAVES if r in down and now - down[r] >= PRECHECK_MIN_DOWN})


@op
def switch_repair_pipeline_done(conn, pod_id: str) -> str:
    """onboard.py reached the end. Marks the POD READY unless a repair is open or failed."""
    _switch_repair_tables(conn)
    conn.execute("INSERT OR REPLACE INTO switch_repair_gate VALUES (?, 1, ?)", (pod_id, _utcnow()))
    pod_update(conn, pod_id, {"sdwan_online": "yes"})
    return _repair_settle(conn, pod_id)


@op
def switch_repair_settle(conn, pod_id: str) -> str:
    _switch_repair_tables(conn)
    return _repair_settle(conn, pod_id)


@op
def switch_repair_list(conn, pod_id: str | None = None) -> list:
    _switch_repair_tables(conn)
    return _repair_rows(conn, pod_id)


@op
def switch_repair_stage(conn, pod_id: str, role: str, stage: str, serial: str = "",
                        attempt: bool = False) -> int:
    """Move an open repair to *stage*. 0 = it is no longer open (POD deleted,
    pipeline reset, cancelled) and the caller must stop. The running time of a
    stage is kept when only its text changes, e.g. the place in the queue."""
    _switch_repair_tables(conn)
    row = conn.execute("SELECT stage FROM switch_repairs WHERE pod_id=? AND role=? AND "
                       "state IN ('requested','active')", (pod_id, role)).fetchone()
    if not row:
        return 0
    same = (row[0] or "").split(" (")[0] == stage.split(" (")[0]
    conn.execute(f"""
        UPDATE switch_repairs SET state='active', stage=?, attempts=attempts+?,
            serial=CASE WHEN ?='' THEN serial ELSE ? END {'' if same else ', stage_at=?'}
        WHERE pod_id=? AND role=?
    """, [stage, int(attempt), serial, serial] + ([] if same else [_utcnow()]) + [pod_id, role])
    return 1


@op
def switch_repair_resume(conn, pod_id: str, role: str) -> int:
    """Dashboard restarted mid-repair: back to requested, attempts kept."""
    _switch_repair_tables(conn)
    return conn.execute("UPDATE switch_repairs SET state='requested', stage='Waiting to start', stage_at=? "
                        "WHERE pod_id=? AND role=? AND state='active'", (_utcnow(), pod_id, role)).rowcount


@op
def switch_repair_close(conn, pod_id: str, role: str, state: str, detail: str = "") -> int:
    """Finish an open repair (ok | failed | cancelled) and add it to the history."""
    if state not in ("ok", "failed", "cancelled"):
        raise ValueError(f"bad final state {state!r}")
    _switch_repair_tables(conn)
    row = next((r for r in _repair_rows(conn, pod_id)
                if r["role"] == role and r["state"] in _REPAIR_OPEN), None)
    if not row:
        return 0
    now = _utcnow()
    conn.execute("UPDATE switch_repairs SET state=?, stage=?, stage_at=?, detail=?, finished_at=? "
                 "WHERE pod_id=? AND role=?",
                 (state, {"ok": "Repaired", "failed": "Failed", "cancelled": "Cancelled"}[state],
                  now, detail[:600], now, pod_id, role))
    conn.execute("INSERT INTO switch_repair_history (pod_id, role, serial, reason, result, detail, "
                 "requested_at, finished_at) VALUES (?,?,?,?,?,?,?,?)",
                 (pod_id, role, row["serial"], row["reason"], state, detail[:600], row["requested_at"], now))
    return 1


@op
def switch_repair_history(conn, limit: int = 50) -> list:
    _switch_repair_tables(conn)
    cols = ("pod_id", "role", "serial", "reason", "result", "detail", "requested_at", "finished_at")
    return [dict(zip(cols, r)) for r in conn.execute(
        f"SELECT {', '.join(cols)} FROM switch_repair_history ORDER BY id DESC LIMIT ?", (int(limit),))]


@op
def switch_serial_set(conn, device_id: str, serial: str, pod_id: str = "", role: str = "",
                      source: str = "ssh") -> None:
    _switch_repair_tables(conn)
    conn.execute("INSERT OR REPLACE INTO switch_serials VALUES (?,?,?,?,?,?)",
                 (str(device_id), serial, pod_id, role, source, _utcnow()))


@op
def switch_serial_map(conn) -> dict:
    """{device_id: serial} for every switch ever identified."""
    _switch_repair_tables(conn)
    return {r[0]: r[1] for r in conn.execute("SELECT device_id, serial FROM switch_serials")}
