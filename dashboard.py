"""POD Dashboard — upload events CSV, start pipelines, monitor live progress."""

from lab_secrets import LAB_PASS, CATC_USER, CATC_PASS  # noqa: E402  (.env, gitignored)
import sqlite3, json, threading, csv, io, os, time, sys, subprocess, re
import contextlib
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template_string, jsonify, request, make_response

sys.path.insert(0, str(Path(__file__).parent))
from ui_wait import (absent_message, describe_page,  # page-state-aware waits
                     wait_for)
import onboard_router
try:
    import kb as _kb
    import kb_seed as _kb_seed
    _kb.ensure_kb_table(_kb.DB_PATH)
    _KB_AVAILABLE = True
    # Background pull of shared KB articles on startup (non-blocking)
    try:
        import kb_sync as _kb_sync
        threading.Thread(
            target=lambda: _kb_sync.pull(db_path=_kb.DB_PATH, verbose=False),
            daemon=True, name="kb-sync-startup"
        ).start()
    except Exception:
        pass
except Exception as _kb_err:
    _KB_AVAILABLE = False
    _kb_err_msg = str(_kb_err)

DATA_DIR = Path(__file__).parent
DB_PATH = DATA_DIR / "data" / "pod_state.db"

app = Flask(__name__)

# Proctor Board (/board + /api/board): pass-through to the shared ticket board on the One Lab
# proctor console (needs PROCTOR_BOARD_KEY in .env). No board data is kept here.
from proctor_board import board_bp, clear_board as _clear_proctor_board  # noqa: E402
app.register_blueprint(board_bp)

# ---- VPN status check ---- #
def check_pod_vpn(pod_id):
    """Check VPN status for a POD — inspect container directly."""
    import subprocess, json
    container_name = f"vpn-{pod_id}"
    try:
        r = subprocess.run(
            ["docker", "inspect", container_name, "--format", "{{json .State}}"],
            capture_output=True, text=True, timeout=8
        )
        if r.returncode == 0 and r.stdout.strip():
            data = json.loads(r.stdout.strip())
            status = data.get("Status", "")
            health = data.get("Health", {})
            h = health.get("Status", "") if isinstance(health, dict) else ""
            if status == "running":
                if h == "healthy":
                    return {"status": "connected", "detail": "Docker VPN healthy"}
                elif h in ("starting", ""):
                    return {"status": "connecting", "detail": "Docker VPN starting"}
                elif h == "unhealthy":
                    return {"status": "disconnected", "detail": "Docker VPN unhealthy"}
                return {"status": "connecting", "detail": "Docker VPN up"}
            else:
                return {"status": "disconnected", "detail": f"Docker: {status[:80]}"}
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return {"status": "disconnected", "detail": "No Docker VPN container"}


# ---- DB helpers ----
def _db():
    # WAL, not DELETE. On 2026-09-01 this database was corrupted mid-run
    # ("database disk image is malformed") with three writers on it at once — the
    # dashboard plus two ISE containers — over the Docker bind mount. In DELETE
    # mode every writer takes an exclusive lock on the database file itself and
    # rewrites the rollback journal beside it, which is exactly the pattern that
    # filesystem hurts; in WAL, readers never block the writer and the writer
    # appends to a separate log.
    #
    # Verified WAL actually works over this bind mount before switching: a
    # container opened the same file, reported journal_mode=wal, wrote, and the
    # host read the row back with quick_check ok. That check matters because WAL
    # needs shared-memory mapping, which is what makes it unreliable on some
    # network filesystems and is the likely reason DELETE was chosen here.
    #
    # journal_mode is a persistent property of the FILE, so this also fixes the
    # container-side connections in duo_automation / ise_integrations / onboard*
    # without touching their ~50 call sites.
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    # journal_mode is deliberately NOT set here. It is a property of the
    # FILE, and changing it requires an EXCLUSIVE lock, so forcing it on
    # every connection fails with "database is locked" whenever anything
    # else holds the file open — including Spotlight's mdworker. That
    # crash-looped the dashboard at import on 2026-09-02. Set the mode once,
    # out of band, and let connections inherit it.
    conn.execute("PRAGMA synchronous=FULL")
    # Wait rather than raising "database is locked" the instant a writer holds
    # it. WAL removes most contention, not all — the checkpointer still needs
    # the write lock.
    conn.execute("PRAGMA busy_timeout=15000")
    return conn

def _get_global_config(conn, key, default=""):
    row = conn.execute("SELECT value FROM global_config WHERE key=?", (key,)).fetchone()
    return row["value"] if row and row["value"] else default

def _set_global_config(conn, key, value):
    conn.execute(
        "INSERT INTO global_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )

def _ensure_wal_mode():
    # journal_mode is a property of the FILE (see _db()'s comment on why it
    # is not set per-connection), so the one-time PRAGMA from 2026-09-01 that
    # fixed "database disk image is malformed" under concurrent writers does
    # NOT survive a dump-and-reload recovery — sqlite3 <dump.sql always
    # creates the new file in the default 'delete' mode. That silent
    # regression is exactly what let the same corruption recur on
    # 2026-09-17 and again on 2026-09-21/22 (POD-12/pipeline_steps, fixed by
    # dump+reload that same night). Assert it back on every dashboard start
    # instead of relying on a manual PRAGMA nobody remembers to redo.
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        if mode.lower() != "wal":
            conn.execute("PRAGMA journal_mode=WAL;")
            mode2 = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            print(f"[db] journal_mode was {mode!r} — set to {mode2!r}", flush=True)
    finally:
        conn.close()


def _migrate():
    _ensure_wal_mode()
    conn = _db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS pods (
            pod_id TEXT PRIMARY KEY,
            status TEXT DEFAULT 'pending',
            sdwan_online TEXT DEFAULT '',
            device_data TEXT DEFAULT '{}',
            router_serial TEXT DEFAULT '',
            vpn_host TEXT DEFAULT '',
            vpn_user TEXT DEFAULT '',
            vpn_pass TEXT DEFAULT '',
            router_ip TEXT DEFAULT '',
            session_id TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            scc_org TEXT DEFAULT '',
            assigned_to TEXT DEFAULT '',
            pod_number TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Migration: add scc_org if upgrading from older schema
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN scc_org TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN assigned_to TEXT DEFAULT ''")
    except Exception:
        pass
    # Migration: add pod_number — AD-confirmed authoritative POD number
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN pod_number TEXT DEFAULT ''")
    except Exception:
        pass
    # Migration: add pod_site — the site prefix of the users' email subdomain
    # ("rtp", "sjc"). pod_number alone is NOT unique: on 2026-09-14 POD-1
    # resolved from kit@rtp13... and POD-8 from kit@sjc13..., so both showed as
    # "POD-13" and nothing on screen distinguished them.
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN pod_site TEXT DEFAULT ''")
    except Exception:
        pass
    # Migration: dCloud Event Id (first column of the EventsDetails export) + its window, for the One Lab seat site.
    # event_id may also hold the random OCEL-... ID the seat site gave a POD sent without one.
    for _col_sql in ("ALTER TABLE pods ADD COLUMN event_id TEXT DEFAULT ''",
                     "ALTER TABLE pods ADD COLUMN event_meta TEXT DEFAULT ''"):
        try:
            conn.execute(_col_sql)
        except Exception:
            pass
    # Migration: add SCC API credentials columns
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN scc_api_key TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN scc_api_secret TEXT DEFAULT ''")
    except Exception:
        pass
    # Migration: add Duo Admin API credentials columns
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN duo_ikey TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN duo_skey TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN duo_host TEXT DEFAULT ''")
    except Exception:
        pass
    # Migration: add Secure Access API credentials columns
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN sa_org_id TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN sa_api_key TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN sa_api_secret TEXT DEFAULT ''")
    except Exception:
        pass
    # Org-level credentials (keyed by org number; pods link at runtime via scc_org)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS org_credentials (
            org_number      TEXT PRIMARY KEY,
            duo_ikey        TEXT DEFAULT '',
            duo_skey        TEXT DEFAULT '',
            duo_host        TEXT DEFAULT '',
            scc_api_key     TEXT DEFAULT '',
            scc_api_secret  TEXT DEFAULT '',
            sa_org_id       TEXT DEFAULT '',
            sa_api_key      TEXT DEFAULT '',
            sa_api_secret   TEXT DEFAULT '',
            authproxy_ikey  TEXT DEFAULT '',
            authproxy_skey  TEXT DEFAULT '',
            updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Migration: add columns if upgrading from older schema
    for _col in ("authproxy_ikey", "authproxy_skey",
                 "duo_saml_app_ikey", "sa_saml_profile_id",
                 "scc_password", "scc_email", "authproxy_cfg",
                 "sa_scim_token", "authproxy_enroll_blob",
                 "authproxy_blob_saved_at",
                 # Optional per-POD Meraki API key for the ISE TrustSec<->Meraki
                 # connection (cloud_fabric.py); falls back to MERAKI_API_KEY.
                 "meraki_api_key"):
        try:
            conn.execute(f"ALTER TABLE org_credentials ADD COLUMN {_col} TEXT DEFAULT ''")
        except Exception:
            pass
    # Duo admin activation state. These back the phone-free TOTP flow in
    # duo_automation.py: fetch_idac_url_from_dcloud() -> _pw_activate_duo_admin()
    # -> _duo_enroll_totp_device() -> _pw_duo_admin_login_totp().
    #
    # These were previously DROPped here as "obsolete, Playwright-only". That was
    # wrong and self-reinforcing: the drop ran on every dashboard start, so the
    # activation flow could never persist state, so the columns always looked
    # unused. duo_automation.py:2346 writes duo_admin_email/duo_admin_password
    # inside a try/except that only logs a WARN, so the failure was silent.
    # Do not re-add a DROP here.
    # duo_totp_secret was removed 2026-08-30: it was a superseded twin of
    # duo_admin_totp_secret (the column the TOTP flow actually reads and writes)
    # and had exactly one reference in the repo — this line, which created it.
    # Never populated in any org.
    # Which optional cards were requested for a POD when it was launched:
    # '' | 'duo' | 'ise' | 'duo,ise' | 'duoscc' | 'duoscc,ise' (never duo+duoscc). Recorded per POD so the combined view and
    # the readiness check judge a POD against what was ASKED FOR. A boolean
    # cannot tell "Duo was not wanted" apart from "Duo did not finish", and that
    # distinction is what keeps the Ready column meaningful — most PODs run the
    # core pipeline only.
    try:
        conn.execute("ALTER TABLE pods ADD COLUMN run_addons TEXT DEFAULT ''")
    except Exception:
        pass

    for _col in ("scc_org_uuid", "idac_url", "duo_admin_email",
                 "duo_admin_password"):
        try:
            conn.execute(f"ALTER TABLE org_credentials ADD COLUMN {_col} TEXT DEFAULT ''")
        except Exception:
            pass
    # Global key-value config (CCO credentials etc.)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS global_config (
            key   TEXT PRIMARY KEY,
            value TEXT DEFAULT ''
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS pipeline_steps (
            pod_id TEXT, step_name TEXT, status TEXT, started_at TEXT,
            completed_at TEXT, result TEXT DEFAULT '',
            PRIMARY KEY (pod_id, step_name)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS pipeline_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pod_id TEXT,
            log_line TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS upgrade_config (
            device_type TEXT PRIMARY KEY,
            golden_version TEXT NOT NULL,
            image_filename TEXT DEFAULT '',
            image_path TEXT DEFAULT '',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Seed defaults if not present
    conn.execute("""
        INSERT OR IGNORE INTO upgrade_config (device_type, golden_version, image_filename, image_path)
        VALUES ('switch', '17.12.1', 'cat9k_iosxe.17.12.01.SPA.bin', '/home/cisco/cat9k_iosxe.17.12.01.SPA.bin')
    """)
    conn.execute("""
        INSERT OR IGNORE INTO upgrade_config (device_type, golden_version, image_filename, image_path)
        VALUES ('router', '17.18.2', '', '')
    """)
    # Last lab-reachability preflight per POD.
    #
    # Persisted rather than held in memory: the cache used to live in a dict, so
    # every dashboard restart wiped it and both PODs went back to a grey "?"
    # even though the lab was fine. `at` is kept so the badge can still say how
    # old the evidence is -- a check is only ever evidence about the moment it
    # ran, which is the whole reason this gate exists.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS preflight_results (
            pod_id TEXT PRIMARY KEY,
            ok INTEGER,
            at REAL,
            message TEXT DEFAULT '',
            phases TEXT DEFAULT '',
            degraded INTEGER DEFAULT 0
        )
    """)
    # "degraded" = the run was allowed, but advisory hosts were unreachable.
    # Without it the badge could only say passed or failed, so a POD with three
    # dead switches showed a plain green "passed" — true about whether the run
    # may start, misleading about whether the lab is healthy.
    try:
        conn.execute("ALTER TABLE preflight_results ADD COLUMN degraded INTEGER DEFAULT 0")
    except Exception:
        pass
    # dash_fail = why dCloud's dashboard automation (the iDAC "dashboard"
    # favorite on the jump host's Chrome bookmarks bar) is missing; '' = fine.
    # Kept apart from `message` so the badge can name THIS failure on its own.
    try:
        conn.execute("ALTER TABLE preflight_results ADD COLUMN dash_fail TEXT DEFAULT ''")
    except Exception:
        pass
    # SCC reset checklist table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scc_checklist (
            pod_id TEXT,
            item_key TEXT,
            status TEXT DEFAULT 'pending',
            detail TEXT DEFAULT '',
            confirmed_by TEXT DEFAULT '',
            confirmed_at TIMESTAMP,
            PRIMARY KEY (pod_id, item_key)
        )
    """)
    conn.commit()
    conn.close()

_migrate()

# ── Duo card table init ───────────────────────────────────────────────────────
def _ensure_duo_table():
    import duo_automation as _da_init
    _da_init.duo_ensure_table(str(DB_PATH))

_ensure_duo_table()

def _ensure_ise_table():
    import ise_integrations as _ise_init
    _ise_init.ise_ensure_table(str(DB_PATH))

_ensure_ise_table()

# ---- Log helpers ----
def log(pod_id, msg):
    conn = None
    try:
        conn = sqlite3.connect(str(DB_PATH), timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("INSERT INTO pipeline_logs (pod_id, log_line) VALUES (?, ?)", (pod_id, msg))
        conn.commit()
    except Exception:
        pass  # never crash the _run() thread over a log write
    finally:
        # A write that fails partway (e.g. the recurring disk I/O wedge) must
        # not leak this connection's file descriptor — log() is called from
        # every automation thread, often dozens of times a minute, and a
        # leaked fd per failed write is what ran the dashboard process out of
        # file descriptors on 2026-09-27.
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

def clear_logs(pod_id):
    conn = _db()
    conn.execute("DELETE FROM pipeline_logs WHERE pod_id = ?", (pod_id,))
    conn.commit()
    conn.close()

def set_step(pod_id, step_name, status, result=""):
    conn = _db()
    conn.execute("""
        INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, started_at, completed_at, result)
        VALUES (?, ?, ?, COALESCE((SELECT started_at FROM pipeline_steps WHERE pod_id=? AND step_name=?), datetime('now')),
                datetime('now'), ?)
    """, (pod_id, step_name, status, pod_id, step_name, result))
    conn.execute("UPDATE pods SET updated_at = datetime('now') WHERE pod_id = ?", (pod_id,))
    conn.commit()
    conn.close()


# ---- Flask routes ----
@app.route("/")
def index():
    # Never let the browser reuse this page without asking.
    #
    # All the UI — ~5,000 lines of JS — is inline in DASHBOARD_HTML, so a cached
    # page means cached CODE. With no cache headers at all, browsers fall back to
    # heuristic caching and may serve a stale copy without revalidating, which is
    # how a fixed dashboard keeps behaving like the broken one. On 2026-09-01 the
    # run-mode fix was live in the server and confirmed in the served HTML while
    # the browser still ran the old renderTable, and the addon steps went on
    # failing to load until a hard reload. That cost a diagnosis twice, because
    # every server-side check says the fix is present.
    #
    # The page is only served from localhost, so revalidating every load costs
    # nothing next to shipping stale code.
    resp = make_response(render_template_string(DASHBOARD_HTML))
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp

_res_cache = {"at": 0.0, "data": None}
_res_lock = threading.Lock()


def _sh(cmd, timeout=6):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              timeout=timeout).stdout.strip()
    except Exception:
        return ""


def _mac_memory():
    """Physical memory in MB: (total, used). macOS has no /proc, and psutil is
    not installed, so read hw.memsize and derive used from vm_stat pages.
    On Linux, /proc/meminfo (used = total - MemAvailable)."""
    _mi = _linux_meminfo()
    if _mi:
        return _mi[0], _mi[0] - _mi[1]
    total_b = 0
    try:
        total_b = int(_sh("/usr/sbin/sysctl -n hw.memsize") or 0)
    except ValueError:
        pass
    used_mb = 0
    vm = _sh("/usr/bin/vm_stat")
    if vm:
        page = 4096
        m = re.search(r"page size of (\d+) bytes", vm)
        if m:
            page = int(m.group(1))
        vals = {}
        for line in vm.splitlines():
            mm = re.match(r'"?([A-Za-z ]+?)"?:\s+(\d+)', line.strip())
            if mm:
                vals[mm.group(1).strip().lower()] = int(mm.group(2))
        # macOS "memory used" ~= active + wired + compressed
        used_pages = (vals.get("pages active", 0)
                      + vals.get("pages wired down", 0)
                      + vals.get("pages occupied by compressor", 0))
        used_mb = int(used_pages * page / 1024 / 1024)
    return int(total_b / 1024 / 1024), used_mb


def _parse_mem(tok):
    """'12.78MiB' / '1.23GiB' -> MB."""
    m = re.match(r"([\d.]+)\s*([A-Za-z]+)", (tok or "").strip())
    if not m:
        return 0.0
    n, unit = float(m.group(1)), m.group(2).lower()
    return n * {"b": 1 / 1048576, "kib": 1 / 1024, "kb": 1 / 1024,
                "mib": 1, "mb": 1, "gib": 1024, "gb": 1024}.get(unit, 0)


@app.route("/api/resources")
def api_resources():
    """Host + Docker + browser footprint, so the operator can see how much room
    is left before starting more PODs.

    Cached for 4s: `docker stats --no-stream` takes a second or two and the UI
    polls this on the same cadence as everything else.
    """
    with _res_lock:
        if _res_cache["data"] and (time.time() - _res_cache["at"]) < 4:
            return jsonify(_res_cache["data"])

    host_total, host_used = _mac_memory()

    # Docker containers
    containers, docker_mb, docker_cpu = [], 0.0, 0.0
    raw = _sh('docker stats --no-stream --format "{{.Name}}|{{.MemUsage}}|{{.CPUPerc}}"', timeout=10)
    for line in [l for l in raw.splitlines() if "|" in l]:
        name, mem, cpu = (line.split("|") + ["", ""])[:3]
        used = _parse_mem(mem.split("/")[0])
        try:
            cpuv = float((cpu or "0").replace("%", "").strip())
        except ValueError:
            cpuv = 0.0
        docker_mb += used
        docker_cpu += cpuv
        containers.append({"name": name.strip(), "mem_mb": round(used, 1), "cpu": cpuv})

    docker_limit_mb = 0
    try:
        docker_limit_mb = int(int(_sh("docker info --format '{{.MemTotal}}'") or 0) / 1024 / 1024)
    except ValueError:
        pass

    # Host-side Playwright browsers (the Duo card drives Chromium on the Mac;
    # container-side browsers are already counted in the Docker figures).
    # Match the ms-playwright cache path, NOT "chromium"/"Chrome": the broad
    # match counted 39 of the operator's own Chrome helper processes as
    # automation browsers.
    browsers, browser_mb = 0, 0.0
    ps = _sh("ps -Ao rss,command | grep ms-playwright | grep -v grep")
    for line in ps.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            # count only the top-level browser processes, not every helper
            if "--type=" in parts[1]:
                browser_mb += int(parts[0]) / 1024
                continue
            browsers += 1
            browser_mb += int(parts[0]) / 1024

    pods_running = len([c for c in containers if c["name"].startswith("pipeline-")])
    vpns = len([c for c in containers if c["name"].startswith("vpn-")])

    try:
        load1 = os.getloadavg()[0]
    except Exception:
        load1 = 0.0

    # Estimated SAFE ceilings, not hard limits — the point is to show headroom
    # before starting more PODs.
    #   memory   : 85% of physical / of the Docker Desktop allocation; past that
    #              macOS starts swapping and Docker starts OOM-killing.
    #   pipelines: Docker allocation / ~400MB, the measured footprint of a
    #              pipeline container (11.67GB sized ~28 containers).
    #   browsers : DUO_MAX_CONCURRENT, the semaphore the Duo card already
    #              enforces host-side.
    #   load     : one per CPU.
    cpus = os.cpu_count() or 1
    safe = {
        "host_mb": int(host_total * 0.85),
        "docker_mb": int(docker_limit_mb * 0.85),
        "pipelines": max(1, int(docker_limit_mb * 0.85 / 400)) if docker_limit_mb else 8,
        "browsers": DUO_MAX_CONCURRENT,
        "load": cpus,
    }

    data = {
        "safe": safe,
        "host": {"total_mb": host_total, "used_mb": host_used,
                 "cpus": cpus, "load1": round(load1, 2)},
        "docker": {"used_mb": round(docker_mb, 1), "limit_mb": docker_limit_mb,
                   "cpu": round(docker_cpu, 1), "containers": len(containers)},
        # Two separate figures, because they measure different things and
        # dividing one by the other is what made the gauge read 5/5 while two
        # Duo slots were free. "browsers" is every host Playwright browser
        # (Duo card + scc_reset_check + three ISE steps); "duo_slots" is the
        # only thing DUO_MAX_CONCURRENT actually caps.
        "browsers": {"count": browsers, "mem_mb": round(browser_mb, 1),
                     "duo_slots_held": _duo_slots_held,
                     "duo_slots_max": DUO_MAX_CONCURRENT},
        "pods": {"pipelines": pods_running, "vpns": vpns},
        "top": sorted(containers, key=lambda c: -c["mem_mb"])[:6],
    }
    with _res_lock:
        _res_cache.update({"at": time.time(), "data": data})
    return jsonify(data)


_SOFT_PREFIX = "[soft-fail]"

# Phrases a step writes into its OWN result when the thing it exists to do did
# not happen — while still reporting status 'completed'.
#
# The 2026-09-14 eight-POD run produced three of these at once. POD-6 read
# "4/5 completed" with a green ISE dot while its result text said:
#
#   ise_scc_deactivate_reactivate  completed  "... — ISE instance pending"
#   ise_sgt_verify                 completed  "WARN: No SGTs in Secure Access after 20 min"
#
# CLAUDE.md already refuses to count a stepped-over '[soft-fail]' skip as done
# for exactly this reason; a 'completed' row that contradicts itself is the
# same lie wearing a better status. It is more dangerous than an honest
# failure, because nothing draws the operator's eye to it.
#
# Deliberately NOT included: "already integrated". That is the normal, healthy
# output of an idempotent re-run, and flagging it would cry wolf on every
# repeat run — which is its own way of training people to ignore the dot.
_GREEN_BUT_WRONG = ("WARN", "instance pending", "NOT VERIFIED")


def _result_contradicts_success(result: str) -> bool:
    """True when a 'completed' step's own message reports a bad outcome."""
    return any(m in (result or "") for m in _GREEN_BUT_WRONG)


# ── Phase 1 failure triage: detect, classify, escalate (no remediation) ──────
def _failure_log_tail(conn, pod_id: str, n: int = 40) -> str:
    """The last few log lines for this POD — the context a fingerprint alone
    cannot carry. Kept with the event because pipeline_logs gets trimmed."""
    try:
        rows = conn.execute(
            "SELECT log_line FROM pipeline_logs WHERE pod_id=? ORDER BY id DESC LIMIT ?",
            (pod_id, n)).fetchall()
        return "\n".join((r[0] or "") for r in reversed(rows))[:8000]
    except Exception:
        return ""


def _sweep_failures():
    """Record failed / soft-failed steps into failure_events.

    A sweeper rather than a hook in each step: the step tables are the one place
    every phase already reports to, so this catches pipeline, Duo and ISE without
    touching any automation path. It must run promptly — a reset or re-run
    overwrites those rows, which is how a full day of real failures became
    unrecoverable on 2026-08-31.
    """
    import failure_triage as _ft
    while True:
        try:
            conn = _db()
            conn.row_factory = sqlite3.Row
            try:
                _ft.ensure_table(conn)
                stale = False
                try:
                    stale = bool(_image_staleness().get("stale"))
                except Exception:
                    pass
                for table, phase in (("pipeline_steps", "pipeline"),
                                     ("duo_steps", "duo"),
                                     ("ise_steps", "ise")):
                    try:
                        rows = conn.execute(
                            f"SELECT pod_id, step_name, status, result, completed_at "
                            f"FROM {table} WHERE status IN ('failed','skipped') "
                            f"AND COALESCE(result,'') != ''").fetchall()
                    except sqlite3.Error:
                        continue
                    for r in rows:
                        res = r["result"] or ""
                        soft = res.startswith("[soft-fail]")
                        # A deliberate SKIP is not a failure. Only a skipped row
                        # carrying [soft-fail] is a stepped-over failure.
                        if r["status"] == "skipped" and not soft:
                            continue
                        org = ""
                        try:
                            _o = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?",
                                              (r["pod_id"],)).fetchone()
                            org = (_o[0] or "") if _o else ""
                        except Exception:
                            pass
                        _ft.record(conn,
                                   pod_id=r["pod_id"], phase=phase,
                                   step_name=r["step_name"],
                                   status="degraded" if soft else "failed",
                                   result=res,
                                   log_tail=_failure_log_tail(conn, r["pod_id"]),
                                   image_stale=stale, org=org,
                                   step_done_at=r["completed_at"] or "")
            finally:
                conn.close()
        except Exception:
            pass
        time.sleep(15)


threading.Thread(target=_sweep_failures, daemon=True, name="failure-sweeper").start()


@app.route("/api/failures")
def api_failures():
    """What is actually failing, and does it recur across PODs?"""
    import failure_triage as _ft
    conn = _db()
    try:
        return jsonify({
            "incidence": _ft.incidence(conn, days=int(request.args.get("days", 7))),
            "recent": _ft.recent(conn, limit=int(request.args.get("limit", 30))),
        })
    finally:
        conn.close()


RUN_ADDONS = ("duo", "duoscc", "ise")   # execution order after the pipeline
_ADDON_TITLE = {"duo": "DUO", "duoscc": "DUO-SCC", "ise": "ISE"}


def _clean_addons(raw) -> list:
    """Known add-ons only, in execution order. duo and duoscc both point AD1's Auth Proxy
    at their own Duo, so asking for both is refused (ValueError), never silently resolved."""
    wanted = [a for a in RUN_ADDONS if a in (raw or [])]
    if "duo" in wanted and "duoscc" in wanted:
        raise ValueError("Duo and DUO-SCC cannot both run on one POD")
    return wanted


def _pod_scc_org(pod_id: str) -> str:
    """pods.scc_org ("" until the pipeline's cdfmc_check fills it, or on DB trouble)."""
    try:
        conn = _db()
        try:
            row = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return ""
    return ((row["scc_org"] if row else "") or "").strip()


def _one_lab_duo_conflict(pod_id: str, addons: list) -> str:
    """Non-empty when + Duo was asked for on a POD whose PseudoCo org is a One Lab org with DUO-SCC keys.

    There the Duo card would build a throwaway session Duo through iDAC and repoint AD1's Auth Proxy away from
    the org's persistent Duo; DUO-SCC does the same job as the automator. Refused, never silently swapped.
    An org without DUO-SCC keys (5001 until TAC fixes its Duo) keeps the Duo card."""
    if "duo" not in addons:
        return ""
    import automator_mode as _am
    m = _am.for_pod(pod_id, str(DB_PATH))
    if m and m.has_duo:
        return (f"{pod_id} is on PseudoCo-{m.org}, a One Lab org with a persistent Duo: choose "
                f"+ DUO-SCC (or + DUO-SCC + ISE) instead of + Duo")
    return ""


def _duoscc_summary(rows: dict, want: list) -> dict:
    """DUO-SCC steps → the duo_* fields the DUO dot and the DUO CONFIGURED tile read.
    rows = {step: (status, result)}. Same rule as the duo card: configured only when every step is done."""
    degraded = [k for k in want if rows.get(k, ("", ""))[0] == "completed"
                and _result_contradicts_success(rows[k][1])]
    done = [k for k in want if rows.get(k, ("", ""))[0] in ("completed", "skipped") and k not in degraded]
    return {"duo_done": len(done), "duo_total": len(want),
            "duo_configured": "yes" if len(done) == len(want) else "",
            "duo_failed": any(v[0] == "failed" for v in rows.values()) or bool(degraded),
            "duo_degraded": len(degraded)}


def _addon_progress(conn, pod_id: str, run_addons: str) -> dict:
    """Step counts for the optional cards this POD was launched with.

    A run launched as "+ Duo + ISE" is 38 steps, not 21 — the pipeline's own 21
    plus Duo's 12 and ISE's 5 — so both the table and the summary must count
    them or a half-finished run reads as 21/21 done. Steps are counted from the
    canonical order lists, not from whatever rows happen to exist, so a POD that
    has selected an addon but not reached it yet still shows the full total.
    """
    addons = [a for a in (run_addons or "").split(",") if a]
    total = done = 0
    running = ""
    for key, table, mod_name, attr in (
        ("duo", "duo_steps", "duo_automation", "DUO_CARD_STEPS"),
        ("duoscc", "duo_scc_steps", "duo_scc", "DUO_SCC_STEPS"),
        ("ise", "ise_steps", "ise_integrations", "ISE_STEPS"),
    ):
        if key not in addons:
            continue
        try:
            mod = __import__(mod_name)
            order = list(getattr(mod, attr))
        except Exception:
            order = []
        total += len(order)
        try:
            rows = {r["step_name"]: r["status"] for r in conn.execute(
                f"SELECT step_name, status FROM {table} WHERE pod_id=?", (pod_id,))}
        except sqlite3.Error:
            rows = {}
        for name in order:
            st = rows.get(name, "")
            if st in ("completed", "skipped"):
                done += 1
            elif st == "running" and not running:
                running = name
    return {"addon_total": total, "addon_done": done, "addon_running": running}


@app.route("/api/pods")
def api_pods():
    conn = _db()
    pods = conn.execute("SELECT * FROM pods ORDER BY pod_id").fetchall()
    _pf_all = _preflight_load_all()      # one query, not one per POD
    result = []
    for p in pods:
        p = dict(p)
        # Attach the last preflight result. Carried on this payload rather than
        # fetched per POD so the 5s table refresh does not turn into one request
        # per POD, and never computed here -- a GET must not run a probe.
        p["preflight"] = _pf_all.get(p["pod_id"])
        try:
            steps = conn.execute(
                "SELECT step_name, status, result FROM pipeline_steps WHERE pod_id = ?",
                (p["pod_id"],)
            ).fetchall()
            for s in steps:
                p[s["step_name"]] = s["status"]
                p[f"{s['step_name']}_result"] = (s["result"] or "")[:80]
        except Exception:
            pass
        try:
            p.update(_addon_progress(conn, p["pod_id"], p.get("run_addons") or ""))
        except Exception:
            p.update({"addon_total": 0, "addon_done": 0, "addon_running": ""})
        # Duo card completion, for the "DUO Configured" tile. A POD counts only
        # when EVERY step of the card is completed — a partially-green card is
        # not a configured POD, and the whole point of this dashboard is not to
        # report success that is not there.
        try:
            import duo_automation as _da_steps
            drows = conn.execute(
                "SELECT step_name, status, COALESCE(result,'') AS result "
                "FROM duo_steps WHERE pod_id=?",
                (p["pod_id"],)
            ).fetchall()
            dmap = {r["step_name"]: (r["status"], r["result"]) for r in drows}
            want = list(_da_steps.DUO_CARD_STEPS)
            ddegraded = [k for k in want
                         if dmap.get(k, ("", ""))[0] == "completed"
                         and _result_contradicts_success(dmap[k][1])]
            done = [k for k in want
                    if dmap.get(k, ("", ""))[0] in ("completed", "skipped")
                    and k not in ddegraded]
            p["duo_done"] = len(done)
            p["duo_total"] = len(want)
            p["duo_configured"] = "yes" if len(done) == len(want) else ""
            p["duo_failed"] = (any(v[0] == "failed" for v in dmap.values())
                               or bool(ddegraded))
            p["duo_degraded"] = len(ddegraded)
        except Exception:
            p["duo_done"], p["duo_total"] = 0, 0
            p["duo_configured"], p["duo_failed"] = "", False
            p["duo_degraded"] = 0

        # ISE card completion, for the "ISE Integrated" tile and the ISE column.
        # Same rule as Duo — every step must be accounted for — with one
        # addition: a step marked 'skipped' counts ONLY when it skipped itself
        # deliberately. ise_run_card records a stepped-over failure as 'skipped'
        # with a "[soft-fail]" result prefix, and counting those would put a
        # green dot on a POD whose ISE integration silently did not happen.
        try:
            import ise_integrations as _ise_steps
            irows = conn.execute(
                "SELECT step_name, status, COALESCE(result,'') AS result "
                "FROM ise_steps WHERE pod_id=?",
                (p["pod_id"],)
            ).fetchall()
            imap = {r["step_name"]: (r["status"], r["result"]) for r in irows}
            iwant = list(_ise_steps.ISE_STEPS)
            idone, idegraded = [], []
            for k in iwant:
                st, res = imap.get(k, ("", ""))
                if st == "completed":
                    # A 'completed' step whose own text reports a bad outcome
                    # is degraded, not done — see _GREEN_BUT_WRONG.
                    (idegraded if _result_contradicts_success(res)
                     else idone).append(k)
                elif st == "skipped":
                    (idegraded if res.startswith("[soft-fail]") else idone).append(k)
            p["ise_done"] = len(idone)
            p["ise_total"] = len(iwant)
            p["ise_configured"] = "yes" if len(idone) == len(iwant) else ""
            p["ise_hard_failed"] = any(v[0] == "failed" for v in imap.values())
            p["ise_failed"] = p["ise_hard_failed"] or bool(idegraded)
            p["ise_degraded"] = len(idegraded)
            # Why each degraded step is degraded, for the ISE dot's hover — a
            # duplicate-SGT WARN must read as "report this", not "stepped over".
            _ilabels = getattr(_ise_steps, "ISE_STEP_LABELS", {})
            p["ise_degraded_detail"] = " | ".join(
                f"{_ilabels.get(k, k)}: "
                f"{imap[k][1].replace('[soft-fail] ', '')[:220]}"
                for k in idegraded)
        except Exception:
            p["ise_done"], p["ise_total"] = 0, 0
            p["ise_configured"], p["ise_failed"] = "", False
            p["ise_degraded"] = 0
            p["ise_degraded_detail"] = ""
            p["ise_hard_failed"] = False

        # What was requested for this POD, so the UI can judge it against that
        # rather than against every card that exists.
        _addons = [a for a in (p.get("run_addons") or "").split(",") if a]
        p["run_addons"] = ",".join(_addons)
        p["wants_duo"] = "duo" in _addons
        p["wants_ise"] = "ise" in _addons
        p["wants_duoscc"] = "duoscc" in _addons
        p["duoscc_configured"] = ""
        p["duo_card_name"] = "Duo"
        try:
            import duo_scc as _ds_ok
            _dsr = {r["step_name"]: (r["status"], r["result"] or "") for r in conn.execute(
                "SELECT step_name, status, result FROM duo_scc_steps WHERE pod_id=?", (p["pod_id"],))}
        except (sqlite3.Error, ImportError):
            _dsr = {}
        if _dsr:
            _sum = _duoscc_summary(_dsr, list(_ds_ok.DUO_SCC_STEPS))
            p["duoscc_configured"] = _sum["duo_configured"]
            # The DUO column shows whichever Duo this POD uses. DUO-SCC wins when it was asked for, or when the
            # duo card never ran here (release_prev clears a released POD's rows, so these are current).
            try:
                _duo_ran = conn.execute("SELECT 1 FROM duo_steps WHERE pod_id=? LIMIT 1",
                                        (p["pod_id"],)).fetchone() is not None
            except sqlite3.Error:
                _duo_ran = True  # unknown: keep the duo card's own fields
            if p["wants_duoscc"] or not _duo_ran:
                p.update(_sum)
                p["duo_card_name"] = "DUO-SCC"
        p["addons_ok"] = (
            (not p["wants_duo"] or p.get("duo_configured") == "yes")
            and (not p["wants_duoscc"] or p.get("duoscc_configured") == "yes")
            and (not p["wants_ise"] or p.get("ise_configured") == "yes")
        )

        # Add per-POD VPN status
        vpn = check_pod_vpn(p["pod_id"])
        p["vpn_status"] = vpn["status"]
        p["vpn_detail"] = vpn["detail"]
        # Add SCC checklist all-confirmed flag
        ALL_SCC_KEYS = [
            # 6 automated
            "access_policy_rules", "network_tunnel_groups",
            "zta_profiles", "private_resources", "dns_servers",
            "epp_posture_profiles",
             # 6 manual
             "ravpn_profiles",
             "dlp_rules", "ravpn_ip_pool", "duo_saml", "ise_pxgrid", "te_integration",
        ]
        try:
            scc_rows = conn.execute(
                "SELECT item_key, status FROM scc_checklist WHERE pod_id=?", (p["pod_id"],)
            ).fetchall()
            scc_map = {r["item_key"]: r["status"] for r in scc_rows}
            p["scc_all_confirmed"] = all(scc_map.get(k) == "completed" for k in ALL_SCC_KEYS)
        except Exception:
            p["scc_all_confirmed"] = False
        result.append(p)
    conn.close()
    return jsonify(result)

# ── Patch: the virtual proctor (Webex bot → proctor's Claude session) ───────────
# The kit lives in its own repo (PROCTOR_KIT_DIR); the dashboard only preps an
# event and hands back a claude:// link that opens a Claude desktop session there.
PROCTOR_KIT_DIR = Path(os.environ.get("PROCTOR_KIT_DIR",
                                      str(Path.home() / "sw_projects" / "proctor_kit")))


def _patch_kit(*args, timeout=60):
    """Run `webex_tickets.py <args>` in the proctor kit. Returns (ok, output)."""
    if not (PROCTOR_KIT_DIR / "webex_tickets.py").exists():
        return False, f"Proctor kit not found at {PROCTOR_KIT_DIR} (set PROCTOR_KIT_DIR)"
    # Drop this process's virtualenv so `uv run` uses the kit's own project.
    env = {k: v for k, v in os.environ.items() if k not in ("VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT")}
    try:
        r = subprocess.run(["uv", "run", "python3", "webex_tickets.py", *args],
                           cwd=PROCTOR_KIT_DIR, env=env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL,
                           timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"{e.__class__.__name__}: {e}"
    out = (r.stdout + ("\n" + r.stderr if r.returncode else "")).strip()
    return r.returncode == 0, out


def _patch_session_link():
    from urllib.parse import quote
    prompt = "Start proctoring."
    return f"claude://code/new?folder={quote(str(PROCTOR_KIT_DIR))}&q={quote(prompt)}"


@app.route("/api/patch/status")
def api_patch_status():
    ok, out = _patch_kit("whoami", timeout=30)
    conn = _db()
    with_session = conn.execute(
        "SELECT COUNT(*) FROM pods WHERE TRIM(COALESCE(session_id,'')) <> ''").fetchone()[0]
    conn.close()
    return jsonify({"ok": ok, "detail": out, "kit_dir": str(PROCTOR_KIT_DIR),
                    "pods_with_session": with_session, "session_link": _patch_session_link()})


@app.route("/api/patch/start", methods=["POST"])
def api_patch_start():
    """New event: check the bot, archive the last event's tickets, pull the latest fixes."""
    ok, who = _patch_kit("whoami", timeout=30)
    if not ok:
        return jsonify({"ok": False, "error": who}), 400
    prep_ok, prep = _patch_kit("prep", timeout=90)
    if prep_ok:
        _clear_proctor_board()   # new event: last event's ticket board goes; fixes stay in git
    return jsonify({"ok": prep_ok, "bot": who, "prep": prep,
                    "session_link": _patch_session_link()}), (200 if prep_ok else 500)


@app.route("/api/generate-lab-pdf")
def api_generate_lab_pdf():
    """Generate and stream a Cisco-branded lab details PDF (4 cards per page).

    ?pods=POD-1,POD-3 limits the PDF to those PODs (the Generate Lab Details
    picker sends it), so one event's cards can be printed while another
    event's PODs share the dashboard. No parameter = every POD, as before.
    """
    import generate_lab_cards
    from flask import Response
    wanted = [x.strip() for x in (request.args.get("pods") or "").split(",") if x.strip()]
    conn = _db()
    pods_raw = conn.execute("SELECT * FROM pods ORDER BY pod_id").fetchall()
    ad_results = {r[0]: r[1] or "" for r in conn.execute(
        "SELECT pod_id, result FROM pipeline_steps WHERE step_name='ad_verify'").fetchall()}
    conn.close()
    if wanted:
        pods_raw = [p for p in pods_raw if p["pod_id"] in set(wanted)]
        if not pods_raw:
            return jsonify({"error": "none of the selected PODs exist"}), 400
    pods = []
    for p in pods_raw:
        p = dict(p)
        pods.append({
            "pod_id":       p.get("pod_id", ""),
            "pod_number":   p.get("pod_number", ""),
            "pod_site":     p.get("pod_site", ""),
            "session_id":   p.get("session_id", ""),
            "event_id":     p.get("event_id", "") or "",
            "scc_org":      p.get("scc_org", ""),
            "assigned_to":  p.get("assigned_to", ""),
            "vpn_host":     p.get("vpn_host", ""),
            "vpn_username": p.get("vpn_user", ""),
            "vpn_password": p.get("vpn_pass", ""),
            "lab_users":    generate_lab_cards.lab_user_emails(
                ad_results.get(p.get("pod_id", ""), ""), p.get("pod_site", ""), p.get("pod_number", "")),
        })
    pdf_bytes = generate_lab_cards.generate_pdf(pods)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=cisco_lab_details"
                 + (f"_{len(pods)}pods" if wanted else "") + ".pdf"}
    )

@app.route("/api/pipeline/<pod_id>")
def api_pipeline(pod_id):
    conn = _db()
    try:
        steps = conn.execute(
            "SELECT * FROM pipeline_steps WHERE pod_id = ? ORDER BY rowid",
            (pod_id,)
        ).fetchall()
        result = [dict(s) for s in steps]
    except Exception:
        result = []
    conn.close()
    return jsonify(result)

@app.route("/api/pipeline-summary")
def api_pipeline_summary():
    """Every POD's step statuses in ONE call, for the compact multi-POD view.

    The detail view fetches /api/pipeline/<pod> per POD; at 20+ PODs on a 5s
    poll that is 240 requests a minute for data the table already needs in
    aggregate. One query serves the lot.

    Returns per POD: the status of each pipeline step in PIPELINE_STEP_NAMES
    order, the step currently running, how many are done, and when the run
    started so the UI can show elapsed time. ETA is left to the client, which
    already holds the measured per-step medians in window.STEP_SECS.
    """
    conn = _db()
    conn.row_factory = sqlite3.Row
    try:
        pods = [dict(r) for r in conn.execute(
            "SELECT pod_id, pod_number, pod_site, run_addons, session_id "
            "FROM pods ORDER BY pod_id")]
        rows = conn.execute(
            "SELECT pod_id, step_name, status, result, started_at, completed_at "
            "FROM pipeline_steps").fetchall()
        addon_rows = {}
        for _t in ("duo_steps", "duo_scc_steps", "ise_steps"):
            addon_rows[_t] = {}
            try:
                for _r in conn.execute(f"SELECT pod_id, step_name, status, result FROM {_t}"):
                    addon_rows[_t].setdefault(_r["pod_id"], {})[_r["step_name"]] = {
                        "status": _r["status"], "result": _r["result"]}
            except sqlite3.Error:
                pass
    finally:
        conn.close()

    _pf_all = _preflight_load_all()      # one query for every POD's dash flag
    by_pod: dict = {}
    for r in rows:
        by_pod.setdefault(r["pod_id"], {})[r["step_name"]] = dict(r)

    def _parse(ts):
        # Rows carry both "%Y-%m-%dT%H:%M:%SZ" and "%Y-%m-%d %H:%M:%S".
        import datetime as _dt
        for f in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
            try:
                return _dt.datetime.strptime((ts or "").strip(), f)
            except Exception:
                continue
        return None

    out = []
    for p in pods:
        steps = by_pod.get(p["pod_id"], {})
        seq, running, done = [], "", 0
        for name in PIPELINE_STEP_NAMES:
            _row = steps.get(name) or {}
            st = _row.get("status", "")
            # A "skipped" row carrying [soft-fail] is a stepped-over FAILURE, not
            # a deliberate skip. Without this the summary counts it toward done
            # and reports "all N steps complete / 100%" over a real gap.
            _soft = str(_row.get("result") or "").startswith(_SOFT_PREFIX)
            seq.append({"name": name, "status": st, "phase": "pipeline",
                        "soft": _soft})
            if st in ("completed", "skipped"):
                done += 1
            elif st == "running":
                running = name

        starts = [_parse(v.get("started_at")) for v in steps.values()]
        starts = [x for x in starts if x]
        started = min(starts).strftime("%Y-%m-%dT%H:%M:%SZ") if starts else ""

        # A run is finished when nothing is running; use the last completion so
        # elapsed stops climbing on an idle POD.
        ends = [_parse(v.get("completed_at")) for v in steps.values()]
        ends = [x for x in ends if x]
        ended = "" if running else (max(ends).strftime("%Y-%m-%dT%H:%M:%SZ") if ends else "")

        # Addon phases are part of the run when the POD was launched with them,
        # so their steps belong in the dots and in done/total. Without this a
        # "+ Duo + ISE" run reads 21/21 while 17 steps are still outstanding.
        _ad = {"addon_total": 0, "addon_done": 0, "addon_running": ""}
        addons = [a for a in ((p.get("run_addons") or "").split(",")) if a]
        for key, table, mod_name, attr, label in (
            ("duo", "duo_steps", "duo_automation", "DUO_CARD_STEPS", "duo"),
            ("duoscc", "duo_scc_steps", "duo_scc", "DUO_SCC_STEPS", "duo-scc"),
            ("ise", "ise_steps", "ise_integrations", "ISE_STEPS", "ise"),
        ):
            if key not in addons:
                continue
            try:
                mod = __import__(mod_name)
                order = list(getattr(mod, attr))
            except Exception:
                order = []
            arows = addon_rows.get(table, {}).get(p["pod_id"], {})
            for name in order:
                _ar = arows.get(name) or {}
                st = _ar.get("status", "") if isinstance(_ar, dict) else _ar
                _res = _ar.get("result", "") if isinstance(_ar, dict) else ""
                seq.append({"name": f"{label}: {name}", "status": st, "phase": label,
                            "soft": str(_res or "").startswith(_SOFT_PREFIX)})
                if st in ("completed", "skipped"):
                    done += 1
                elif st == "running" and not running:
                    running = f"{label}: {name}"

        out.append({
            "pod_id": p["pod_id"],
            "pod_number": p.get("pod_number") or "",
            "pod_site": p.get("pod_site") or "",
            "run_addons": p.get("run_addons") or "",
            "session_id": p.get("session_id") or "",
            "dash_fail": (_pf_all.get(p["pod_id"]) or {}).get("dash_fail", ""),
            "steps": seq,
            "running": running,
            "done": done,
            "total": len(seq),
            "failed": any(x["status"] == "failed" for x in seq),
            "started_at": started,
            "ended_at": ended,
        })
    return jsonify(out)


@app.route("/api/pipeline-full/<pod_id>")
def api_pipeline_full(pod_id):
    """Pipeline steps plus whichever optional cards this POD was launched with.

    One request instead of three, and the server decides which phases apply from
    pods.run_addons, so the UI cannot drift from what was actually requested.
    Phases are returned in execution order: pipeline -> duo -> ise.
    """
    conn = _db()
    try:
        row = conn.execute("SELECT run_addons FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        addons = [a for a in ((row["run_addons"] if row else "") or "").split(",") if a]

        def _rows(table):
            try:
                return [dict(r) for r in conn.execute(
                    f"SELECT * FROM {table} WHERE pod_id=? ORDER BY rowid", (pod_id,))]
            except sqlite3.Error:
                return []

        phases = [{"key": "pipeline", "title": "Pipeline",
                   "steps": _rows("pipeline_steps"), "labels": {}}]
        if "duo" in addons:
            try:
                import duo_automation as _da
                order = list(_da.DUO_CARD_STEPS)
                labels = getattr(_da, "DUO_STEP_LABELS", {}) or {}
            except Exception:
                order, labels = [], {}
            phases.append({"key": "duo", "title": "Duo / Secure Access",
                           "steps": _rows("duo_steps"), "order": order, "labels": labels})
        if "duoscc" in addons:
            try:
                import duo_scc as _ds
                order = list(_ds.DUO_SCC_STEPS)
                labels = dict(_ds.DUO_SCC_LABELS)
            except Exception:
                order, labels = [], {}
            phases.append({"key": "duoscc", "title": "DUO-SCC",
                           "steps": _rows("duo_scc_steps"), "order": order, "labels": labels})
        if "ise" in addons:
            try:
                import ise_integrations as _ii
                order = list(_ii.ISE_STEPS)
                labels = getattr(_ii, "ISE_STEP_LABELS", {}) or {}
            except Exception:
                order, labels = [], {}
            phases.append({"key": "ise", "title": "ISE Integrations",
                           "steps": _rows("ise_steps"), "order": order, "labels": labels})
        return jsonify({"pod_id": pod_id, "run_addons": ",".join(addons), "phases": phases})
    finally:
        conn.close()


@app.route("/api/pods/<pod_id>/run-addons", methods=["POST"])
def api_set_run_addons(pod_id):
    """Record which optional cards a POD should run alongside the pipeline."""
    data = request.get_json(silent=True) or {}
    try:
        wanted = _clean_addons(data.get("addons"))
    except ValueError as e:
        return jsonify({"status": "error", "message": str(e)}), 400
    _why = _one_lab_duo_conflict(pod_id, wanted)
    if _why:
        return jsonify({"status": "error", "message": _why}), 409
    conn = _db()
    try:
        conn.execute("UPDATE pods SET run_addons=? WHERE pod_id=?",
                     (",".join(wanted), pod_id))
        conn.commit()
    finally:
        conn.close()
    return jsonify({"status": "ok", "pod_id": pod_id, "run_addons": ",".join(wanted)})


@app.route("/api/logs/<pod_id>")
def api_logs(pod_id):
    conn = _db()
    logs = conn.execute(
        "SELECT id, log_line, timestamp FROM pipeline_logs WHERE pod_id = ? ORDER BY id",
        (pod_id,)
    ).fetchall()
    conn.close()
    return jsonify([dict(l) for l in logs])

SWITCH_CHECKS = {
    "border_spine": {"name": "Border Spine", "ip": "198.18.128.24", "checks": [
        "OSPF neighbors (expect 2)",
        "VRF (expect Mgmt-vrf only)",
        "Version (expect 17.12.1 or newer)",
        "VLAN (expect default + VLAN 5)",
        "AAA (base config only)",
    ]},
    "leaf1": {"name": "Leaf 1", "ip": "198.18.128.22", "checks": [
        "VRF (expect Mgmt-vrf only)",
        "Version (expect 17.12.1 or newer)",
        "VLAN (expect default only)",
        "AAA (base config only)",
    ]},
    "leaf2": {"name": "Leaf 2", "ip": "198.18.128.23", "checks": [
        "VRF (expect Mgmt-vrf only)",
        "Version (expect 17.12.1 or newer)",
        "VLAN (expect default only)",
        "AAA (base config only)",
    ]},
}

# Last preflight result per POD, for the dashboard badge.
#
# Deliberately TIMESTAMPED and never inferred. A bare green tick would recreate
# the exact failure this project keeps hitting: on 2026-09-10 the VPN read
# healthy for 43 minutes while the whole 198.18.5.0/24 segment was unreachable.
# A check is only evidence about the moment it ran, so the row always carries
# its age and the UI decides whether that age is still meaningful.
#
# Stored in the DB, not a dict: an in-memory cache did not survive a dashboard
# restart, so the badge fell back to a grey "?" on a perfectly healthy lab.


def _preflight_load_all() -> dict:
    """Every stored preflight result, keyed by pod_id."""
    try:
        conn = _db()
        try:
            rows = conn.execute(
                "SELECT pod_id, ok, at, message, phases, degraded, dash_fail "
                "FROM preflight_results").fetchall()
        finally:
            conn.close()
        return {r["pod_id"]: {"ok": bool(r["ok"]) if r["ok"] is not None else None,
                              "at": r["at"] or 0,
                              "message": r["message"] or "",
                              "phases": [x for x in (r["phases"] or "").split(",") if x],
                              "degraded": bool(r["degraded"]),
                              "dash_fail": r["dash_fail"] or ""}
                for r in rows}
    except sqlite3.Error:
        return {}


def _preflight_load(pod_id: str):
    return _preflight_load_all().get(pod_id)


@app.route("/api/preflight/<pod_id>", methods=["GET", "POST"])
def api_preflight(pod_id):
    """GET returns the last result (if any); POST runs the check now.

    GET never runs a probe, so polling the dashboard cannot spawn a docker exec
    per POD per refresh.
    """
    if request.method == "GET":
        return jsonify(_preflight_load(pod_id) or {"ok": None, "at": 0,
                                                   "message": "not checked yet"})
    data = request.get_json(silent=True) or {}
    phases = data.get("phases") or ["pipeline", "duo", "ise"]
    _d = {}
    ok, msg = _preflight_gate(pod_id, phases, detail=_d)
    _preflight_remember(pod_id, ok, msg, phases, _d.get("degraded"),
                        _d.get("dash_fail", ""))
    return jsonify(_preflight_load(pod_id) or {"ok": bool(ok), "at": time.time(),
                                               "message": msg, "phases": phases})


@app.route("/api/switches/<pod_id>")
def api_switches(pod_id):
    conn = _db()
    steps = conn.execute(
        "SELECT * FROM pipeline_steps WHERE pod_id = ? AND step_name IN ('verify_border_spine','verify_leaf1','verify_leaf2','connectivity_test','route_verification') ORDER BY rowid",
        (pod_id,)
    ).fetchall()
    conn.close()

    results = {}
    for s in steps:
        name = s["step_name"]
        result_text = s["result"] or ""
        status = s["status"]
        # A soft-failed step is stored as status 'skipped' with the result
        # prefixed "WARN: ". The prefix broke the MODEL: detection below, which
        # is why a warned switch showed no model while its healthy siblings
        # did. Strip it and remember that it was there.
        soft = result_text.startswith("WARN:")
        if soft:
            result_text = result_text[len("WARN:"):].strip()
        parts = [p.strip() for p in result_text.split("|")]
        results[name] = {"status": status, "parts": parts,
                         "result_text": result_text, "soft_failed": soft}

    switch_data = []
    for key, info in SWITCH_CHECKS.items():
        step_name = f"verify_{key}"
        step = results.get(step_name, {})
        # Extract MODEL prefix and re-align check indices
        model = ""
        check_parts = step.get("parts", [])[:]
        model = ""
        if check_parts and check_parts[0].startswith("MODEL:"):
            model = check_parts[0].replace("MODEL: ", "")
            check_parts = check_parts[1:]  # remove MODEL prefix, shift indices

        # Detect top-level SSH/connection failure: single error string, not per-check results
        error_msg = ""
        if (step.get("status") == "failed"
                and len(check_parts) == 1
                and not check_parts[0].startswith(("PASS", "FAIL", "MODEL:"))):
            error_msg = check_parts[0]  # e.g. "SSH FAILED: timed out"

        # 'skipped' belongs here: it is how a soft-failed step is recorded, and
        # its result carries a verdict for every check. Leaving it out showed
        # all five checks as "pending" on a switch that had answered every one
        # of them, and the card then had nothing to contradict the GUI's claim
        # that the switch had been unreachable.
        _DONE = ("completed", "failed", "skipped")
        checks = []
        for i, label in enumerate(info["checks"]):
            if error_msg:
                checks.append({"label": label, "status": "fail", "result": error_msg})
            elif step.get("status") in _DONE and i < len(check_parts):
                part = check_parts[i]
                if part.startswith("PASS"):
                    checks.append({"label": label, "status": "pass", "result": part.replace("PASS: ", "")})
                elif part.startswith("FAIL"):
                    checks.append({"label": label, "status": "fail", "result": part.replace("FAIL: ", "")})
                else:
                    checks.append({"label": label, "status": "pass", "result": part})
            elif step.get("status") in _DONE:
                checks.append({"label": label, "status": "na", "result": "no data"})
            elif step.get("status") == "running":
                checks.append({"label": label, "status": "na", "result": "checking..."})
            else:
                checks.append({"label": label, "status": "na", "result": "pending"})

        passed = sum(1 for c in checks if c["status"] == "pass")
        failed = sum(1 for c in checks if c["status"] == "fail")

        # Say what actually went wrong. The card used to print "switch
        # unreachable during pipeline" for ANY skipped status, so POD-18's
        # border spine -- which answered every check and failed only on a
        # version expectation -- was reported as an unreachable switch.
        note = ""
        if step.get("status") == "skipped":
            _bad = [c for c in checks if c["status"] == "fail"]
            if error_msg:
                note = f"Verification could not run: {error_msg}"
            elif _bad:
                note = ("Verified with warnings: "
                        + "; ".join(f"{c['label'].split(' (')[0]} — {c['result']}"
                                    for c in _bad[:3]))
            elif not any(c["status"] == "pass" for c in checks):
                note = ("Verification skipped — the switch did not answer during "
                        "the pipeline. Click Re-check Switches to retry.")
            else:
                note = "Verified with a warning (see the step result)"

        switch_data.append({
            "name": info["name"],
            "model": model,
            "ip": info.get("ip", ""),
            "host": key,
            "checks": checks,
            "passed": passed,
            "failed": failed,
            "total": len(checks),
            "step_status": step.get("status", "pending"),
            "note": note,
        })

    # Add connectivity_test as a separate card
    ct_step = results.get("connectivity_test", {})
    ct_status = ct_step.get("status", "pending")
    ct_parts = ct_step.get("parts", [])
    ct_checks = []
    switch_order = [("border_spine", "Border Spine"), ("leaf1", "Leaf 1"), ("leaf2", "Leaf 2")]
    for i, (_, label) in enumerate(switch_order):
        if ct_status in ("completed", "failed") and i < len(ct_parts):
            part = ct_parts[i]
            if part.startswith("PASS"):
                ct_checks.append({"label": label + " → 198.18.5.100", "status": "pass", "result": part.replace("PASS: ", "")})
            elif part.startswith("FAIL"):
                ct_checks.append({"label": label + " → 198.18.5.100", "status": "fail", "result": part.replace("FAIL: ", "")})
            else:
                ct_checks.append({"label": label + " → 198.18.5.100", "status": "pass", "result": part})
        elif ct_status in ("completed", "failed"):
            ct_checks.append({"label": label + " → 198.18.5.100", "status": "na", "result": "no data"})
        elif ct_status == "running":
            ct_checks.append({"label": label + " → 198.18.5.100", "status": "na", "result": "checking..."})
        elif ct_status == "failed":
            ct_checks.append({"label": label + " → 198.18.5.100", "status": "fail", "result": "ping failed"})
        else:
            ct_checks.append({"label": label + " → 198.18.5.100", "status": "na", "result": "pending"})

    ct_passed = sum(1 for c in ct_checks if c["status"] == "pass")
    ct_failed = sum(1 for c in ct_checks if c["status"] == "fail")
    switch_data.append({
        "name": "Switch Connectivity",
        "model": "",
        "ip": "",
        "host": "connectivity_test",
        "checks": ct_checks,
        "passed": ct_passed,
        "failed": ct_failed,
        "total": len(ct_checks),
        "step_status": ct_status,
    })

    # ── Route Verification card ──
    rv_step   = results.get("route_verification", {})
    rv_status = rv_step.get("status", "pending")
    rv_full   = rv_step.get("result_text", "")

    # Split raw route table from summary (separator injected by onboard_router)
    _ROUTE_SEP = "\n---ROUTES---\n"
    if _ROUTE_SEP in rv_full:
        rv_result, rv_raw_routes = rv_full.split(_ROUTE_SEP, 1)
        rv_raw_routes = rv_raw_routes.strip()
    else:
        rv_result    = rv_full
        rv_raw_routes = ""

    # Parse pipe-delimited summary: PASS|found=13/13|reloaded=no
    rv_parts_map = {}
    for _p in rv_result.split("|"):
        if "=" in _p:
            k, v = _p.split("=", 1)
            rv_parts_map[k.strip()] = v.strip()
    rv_overall   = rv_result.split("|")[0].strip() if rv_result else ""  # "PASS" or "WARN"
    rv_missing   = set(rv_parts_map.get("missing", "").split(",")) - {""}
    rv_reloaded  = rv_parts_map.get("reloaded", "no")

    from onboard_router import ROUTE_VRF10_CHECKS
    rv_checks = []
    for label, prefixes in ROUTE_VRF10_CHECKS:
        if rv_status in ("completed", "failed"):
            grp_missing = [p for p in prefixes if p in rv_missing]
            if rv_overall == "WARN" and grp_missing:
                rv_checks.append({"label": label, "status": "fail",
                                  "result": f"MISSING: {', '.join(grp_missing)}"})
            else:
                rv_checks.append({"label": label, "status": "pass", "result": "found"})
        elif rv_status == "running":
            rv_checks.append({"label": label, "status": "na", "result": "checking..."})
        else:
            rv_checks.append({"label": label, "status": "na", "result": "pending"})

    if rv_reloaded == "yes" and rv_status in ("completed", "failed"):
        rv_checks.append({"label": "Router reloaded during verification",
                          "status": "pass" if rv_overall == "PASS" else "fail",
                          "result": "reloaded — routes re-verified after reload"
                                    if rv_overall == "PASS"
                                    else "reloaded but routes still missing"})

    rv_passed = sum(1 for c in rv_checks if c["status"] == "pass")
    rv_failed = sum(1 for c in rv_checks if c["status"] == "fail")
    switch_data.append({
        "name":        "HQ CEDGE Route Verification",
        "model":       "IOS XE SD-WAN",
        "ip":          "198.18.133.13",
        "host":        "route_verification",
        "checks":      rv_checks,
        "passed":      rv_passed,
        "failed":      rv_failed,
        "total":       len(rv_checks),
        "step_status": rv_status,
        "reloaded":    rv_reloaded,
        "raw_routes":  rv_raw_routes,
    })

    return jsonify(switch_data)


SWITCH_RECHECK_RUNNERS = {}


def _ensure_pipeline_container(pod_id):
    """Ensure the pipeline container is running for the given POD.
    Launches it via docker compose if not already running. Returns (ok, message)."""
    import os, tempfile
    from docker.generate import generate_compose, read_db

    # Check if already running
    r = subprocess.run(
        ["docker", "inspect", f"pipeline-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=8
    )
    if r.returncode == 0 and r.stdout.strip() == "running":
        return True, "already running"

    # Not running — launch it
    pods = read_db(status_filter=("pending", "available", "ready", "running", "in_progress", ""))
    p = next((x for x in pods if x["pod_id"] == pod_id), None)
    if not p:
        return False, f"POD {pod_id} not found in DB"

    compose = generate_compose(p)
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False)
    tmp.write(compose)
    tmp.close()
    try:
        r2 = subprocess.run(
            ["docker", "compose", "-p", pod_id.lower(), "-f", tmp.name, "up", "-d", "pipeline"],
            capture_output=True, text=True, timeout=30
        )
        if r2.returncode == 0:
            time.sleep(3)  # give container a moment to start
            return True, "launched"
        return False, (r2.stderr or r2.stdout)[:300]
    finally:
        os.unlink(tmp.name)


@app.route("/api/switches/recheck/<pod_id>", methods=["POST"])
def api_switches_recheck(pod_id):
    """Re-run switch checks inside the POD's VPN namespace."""
    import threading

    conn = _db()
    row = conn.execute("SELECT * FROM pods WHERE pod_id = ?", (pod_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"status": "error", "message": "POD not found"}), 404
    router_ip = row["router_ip"]
    conn.close()

    # Verify VPN container is running — switch recheck uses docker run --rm
    # against the VPN network namespace directly, no pipeline container needed
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    def _recheck():
        try:
            switches = ["verify_border_spine", "verify_leaf1", "verify_leaf2", "connectivity_test", "route_verification"]
            # Mark ALL steps as running upfront so UI shows spinner with 0/5 done
            _c = _db()
            for step_name in switches:
                _c.execute("INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, started_at, completed_at, result) VALUES (?, ?, 'running', datetime('now'), NULL, '')", (pod_id, step_name))
            _c.execute("UPDATE pods SET updated_at=datetime('now') WHERE pod_id=?", (pod_id,))
            _c.commit()
            _c.close()

            for step_name in switches:
                if step_name == "connectivity_test":
                    func_call = "onboard_router.phase_connectivity_test()"
                elif step_name == "route_verification":
                    func_call = "onboard_router.phase_route_verification()"
                else:
                    func_call = f"onboard_router.run_switch_checks('{step_name}')"
                script = (
                    "import sys; sys.path.insert(0, '.'); import onboard_router; "
                    f"onboard_router.ROUTER_IP = '{router_ip}'; "
                    f"ok, result = {func_call}; "
                    "print(repr((ok, result)))"
                )
                result = subprocess.run([
                    "docker", "run", "--rm",
                    "--network", f"container:vpn-{pod_id}",
                    "--entrypoint", "python3",
                    "pod-automator:latest", "-c", script
                ], capture_output=True, text=True, timeout=240)
                # Parse the printed repr (last line of stdout)
                stdout = result.stdout.strip()
                stderr = result.stderr.strip()
                last_line = stdout.splitlines()[-1] if stdout else ""
                if last_line.startswith("("):
                    try:
                        ok_val, result_val = eval(last_line)
                        if stderr:
                            result_val += f" | {stderr}"
                    except Exception as e2:
                        ok_val, result_val = False, f"parse error: {e2}"
                else:
                    ok_val, result_val = False, f"no tuple in output: {stdout[:200]}"

                status = "completed" if ok_val else "failed"
                conn2 = _db()
                conn2.execute("""INSERT OR REPLACE INTO pipeline_steps
                    (pod_id, step_name, status, started_at, completed_at, result)
                    VALUES (?, ?, ?, COALESCE((SELECT started_at FROM pipeline_steps WHERE pod_id=? AND step_name=?), datetime('now')),
                            datetime('now'), ?)""",
                    (pod_id, step_name, status, pod_id, step_name, str(result_val)[:8000]))
                conn2.execute("UPDATE pods SET updated_at=datetime('now') WHERE pod_id=?", (pod_id,))
                conn2.commit()
                conn2.close()

            # Update notes if all switches passed
            conn3 = _db()
            steps = conn3.execute(
                "SELECT step_name, status FROM pipeline_steps WHERE pod_id=? AND step_name IN ('verify_border_spine','verify_leaf1','verify_leaf2','connectivity_test','route_verification')",
                (pod_id,)
            ).fetchall()
            switch_statuses = {s["step_name"]: s["status"] for s in steps}
            all_ok = all(v == "completed" for v in switch_statuses.values())
            if all_ok:
                # Check if full pipeline is complete too
                pipe_steps = conn3.execute(
                    "SELECT step_name, status FROM pipeline_steps WHERE pod_id=?",
                    (pod_id,)
                ).fetchall()
                all_done = all(s["status"] == "completed" for s in pipe_steps)
                if all_done:
                    conn3.execute("UPDATE pods SET notes='POD READY', sdwan_online='yes', status='ready', updated_at=datetime('now') WHERE pod_id=?", (pod_id,))
                else:
                    conn3.execute("UPDATE pods SET notes='Switches OK', updated_at=datetime('now') WHERE pod_id=?", (pod_id,))
            conn3.commit()
            conn3.close()
        except Exception as e:
            import traceback
            log(pod_id, f"Re-check error: {e}")
            log(pod_id, traceback.format_exc())
            # Reset any steps stuck in 'running' back to 'failed' so UI doesn't loop forever
            _c = _db()
            _c.execute(
                "UPDATE pipeline_steps SET status='failed', result='Re-check error: ' || ? WHERE pod_id=? AND step_name IN ('verify_border_spine','verify_leaf1','verify_leaf2','connectivity_test','route_verification') AND status='running'",
                (str(e)[:200], pod_id)
            )
            _c.commit()
            _c.close()

    t = threading.Thread(target=_recheck, daemon=True)
    t.start()
    return jsonify({"status": "ok", "message": "Switch re-check started for " + pod_id})


@app.route("/api/routes/manual-retest/<pod_id>", methods=["POST"])
def api_routes_manual_retest(pod_id):
    """
    Manual Reboot / Re-test: forces a CEDGE reload by injecting 192.0.2.254
    (RFC 5737 — never a real route), then re-verifies all VRF 10 routes after
    the router comes back online.  Always soft-fails (WARN) and proceeds.
    """
    import threading

    conn = _db()
    row = conn.execute("SELECT router_ip FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"status": "error", "message": "POD not found"}), 404

    # Verify VPN container is running
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error",
                        "message": f"VPN container vpn-{pod_id} not running"}), 400

    # Mark as running immediately
    _c = _db()
    _c.execute(
        "INSERT OR REPLACE INTO pipeline_steps "
        "(pod_id, step_name, status, started_at, completed_at, result) "
        "VALUES (?, 'route_verification', 'running', datetime('now'), NULL, 'Manual reboot / re-test in progress...')",
        (pod_id,)
    )
    _c.commit(); _c.close()

    def _run_test():
        script = (
            "import sys; sys.path.insert(0, '.'); import onboard_router; "
            f"onboard_router.ROUTER_IP = '{row['router_ip']}'; "
            "ok, result = onboard_router.phase_route_verification_test(); "
            "print(repr((ok, result)))"
        )
        res = subprocess.run([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "--entrypoint", "python3",
            "pod-automator:latest", "-c", script
        ], capture_output=True, text=True, timeout=600)
        stdout = res.stdout.strip()
        last_line = stdout.splitlines()[-1] if stdout else ""
        try:
            ok_val, result_val = eval(last_line)
        except Exception as e:
            ok_val, result_val = False, f"parse error: {e} | raw: {stdout[:200]}"
        status = "completed" if ok_val else "failed"
        _c2 = _db()
        _c2.execute(
            "INSERT OR REPLACE INTO pipeline_steps "
            "(pod_id, step_name, status, started_at, completed_at, result) "
            "VALUES (?, 'route_verification', ?, "
            "COALESCE((SELECT started_at FROM pipeline_steps WHERE pod_id=? AND step_name='route_verification'), datetime('now')), "
            "datetime('now'), ?)",
            (pod_id, status, pod_id, str(result_val)[:8000])
        )
        _c2.commit(); _c2.close()
        log(pod_id, f"[route-manual-retest] {status}: {result_val}")

    threading.Thread(target=_run_test, daemon=True).start()
    return jsonify({"status": "started",
                    "message": "Manual reboot / re-test started — CEDGE will be reloaded"})


@app.route("/api/cdfmc/<pod_id>", methods=["GET"])
def api_cdfmc_status(pod_id):
    """Return current cdFMC step result parsed into structured fields."""
    conn = _db()
    row = conn.execute(
        "SELECT status, result FROM pipeline_steps WHERE pod_id=? AND step_name='cdfmc_check'",
        (pod_id,)
    ).fetchone()
    scc_org = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    conn.close()

    result = dict(
        step_status=row["status"] if row else "pending",
        step_result=row["result"] if row else "",
        scc_org=(scc_org["scc_org"] if scc_org else "") or "",
        deployed="unknown",
        ftd_status="",
    )
    if row and row["result"]:
        r = row["result"]
        import re as _re
        m = _re.search(r"deployed=(yes|no)", r)
        if m:
            result["deployed"] = m.group(1)
        m = _re.search(r"ftd=(.+)$", r)
        if m:
            result["ftd_status"] = m.group(1).strip()
        if not result["scc_org"]:
            m = _re.search(r"scc_org=([^\s|]+)", r)
            if m:
                result["scc_org"] = m.group(1)
    return jsonify(result)


@app.route("/api/cdfmc/recheck/<pod_id>", methods=["POST"])
def api_cdfmc_recheck(pod_id):
    """Re-run the cdFMC check inside the POD's VPN namespace."""
    import threading

    conn = _db()
    row = conn.execute("SELECT router_ip FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"status": "error", "message": "POD not found"}), 404

    # Check VPN container is at least running (don't require healthy — tunnel may still work)
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=8
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container not running for {pod_id} — connect VPN first"}), 400

    # Mark as running immediately so UI shows feedback right away
    conn2 = _db()
    conn2.execute(
        "INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, started_at, result) "
        "VALUES (?, 'cdfmc_check', 'running', datetime('now'), 'Checking — please wait...')",
        (pod_id,)
    )
    conn2.commit(); conn2.close()

    def _recheck():
        script = (
            "import sys; sys.path.insert(0, '.'); import onboard_router; "
            f"onboard_router.ROUTER_IP = '{row['router_ip']}'; "
            "ok, result = onboard_router.phase_cdfmc_check(); "
            "print(repr((ok, result)))"
        )
        res = subprocess.run([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "--entrypoint", "python3",
            "pod-automator:latest", "-c", script
        ], capture_output=True, text=True, timeout=120)
        stdout = res.stdout.strip()
        last_line = stdout.splitlines()[-1] if stdout else ""
        ok_val, result_val = False, "no output"
        if last_line.startswith("("):
            try:
                ok_val, result_val = eval(last_line)
            except Exception as e:
                result_val = f"parse error: {e}"
        elif res.stderr:
            result_val = res.stderr.strip()[:300]
        status = "completed" if ok_val else "failed"
        conn3 = _db()
        conn3.execute(
            "INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, started_at, completed_at, result) "
            "VALUES (?, 'cdfmc_check', ?, datetime('now'), datetime('now'), ?)",
            (pod_id, status, str(result_val)[:500])
        )
        import re as _re
        m = _re.search(r"scc_org=([^\s|]+)", str(result_val))
        if m:
            conn3.execute("UPDATE pods SET scc_org=?, updated_at=datetime('now') WHERE pod_id=?",
                          (m.group(1), pod_id))
        conn3.commit(); conn3.close()
        log(pod_id, f"[cdfmc_check] {'OK' if ok_val else 'FAILED'}: {result_val}")

    threading.Thread(target=_recheck, daemon=True).start()
    return jsonify({"status": "ok", "message": "cdFMC re-check started for " + pod_id})


@app.route("/api/cdfmc/redeploy/<pod_id>", methods=["POST"])
def api_cdfmc_redeploy(pod_id):
    """SSH to automation PC and run cli.py reset then cli.py deploy. Streams output to pipeline_logs."""
    import threading

    conn = _db()
    row = conn.execute("SELECT * FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"status": "error", "message": "POD not found"}), 404

    ok, msg = _ensure_pipeline_container(pod_id)
    if not ok:
        return jsonify({"status": "error", "message": f"Could not start pipeline container: {msg}"}), 400

    def _live_log(msg):
        try:
            c = _db()
            c.execute("INSERT INTO pipeline_logs (pod_id, log_line) VALUES (?, ?)", (pod_id, msg))
            c.commit(); c.close()
        except Exception:
            pass

    def _redeploy():
        import paramiko as _p
        _live_log("[cdFMC] Starting Reset & Redeploy on automation PC...")
        try:
            client = _p.SSHClient()
            client.set_missing_host_key_policy(_p.AutoAddPolicy())
            client.connect("198.18.134.12", username="cisco", password=LAB_PASS,
                           look_for_keys=False, allow_agent=False, timeout=15)
        except Exception as e:
            _live_log(f"[cdFMC] SSH to automation PC failed: {e}")
            return

        lab_dir = "/home/cisco/Documents/elevateLab"
        for label, cmd in [("reset", f"cd {lab_dir} && ./cli.py reset 2>&1"),
                           ("deploy", f"cd {lab_dir} && ./cli.py deploy 2>&1")]:
            _live_log(f"[cdFMC] Running cli.py {label}...")
            try:
                _, stdout, _ = client.exec_command(cmd, timeout=1200)
                for line in iter(stdout.readline, ""):
                    line = line.rstrip()
                    if line:
                        _live_log(f"[cdFMC/{label}] {line}")
                rc = stdout.channel.recv_exit_status()
                if rc != 0:
                    _live_log(f"[cdFMC] cli.py {label} exited with code {rc}")
                    client.close()
                    return
                _live_log(f"[cdFMC] cli.py {label} completed ✓")
            except Exception as e:
                _live_log(f"[cdFMC] Error during {label}: {e}")
                client.close()
                return

        client.close()
        _live_log("[cdFMC] Reset & Redeploy finished — running verification check...")

        # Auto re-check after deploy
        import sys, os
        script = (
            "import sys; sys.path.insert(0, '.'); import onboard_router; "
            f"onboard_router.ROUTER_IP = '{row['router_ip']}'; "
            "ok, result = onboard_router.phase_cdfmc_check(); "
            "print(repr((ok, result)))"
        )
        res = subprocess.run([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "--entrypoint", "python3",
            "pod-automator:latest", "-c", script
        ], capture_output=True, text=True, timeout=120)
        stdout = res.stdout.strip()
        last_line = stdout.splitlines()[-1] if stdout else ""
        ok_val, result_val = False, "no output"
        if last_line.startswith("("):
            try:
                ok_val, result_val = eval(last_line)
            except Exception:
                pass
        status = "completed" if ok_val else "failed"
        c2 = _db()
        c2.execute(
            "INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, started_at, completed_at, result) "
            "VALUES (?, 'cdfmc_check', ?, datetime('now'), datetime('now'), ?)",
            (pod_id, status, str(result_val)[:500])
        )
        import re as _re
        m = _re.search(r"scc_org=([^\s|]+)", str(result_val))
        if m:
            c2.execute("UPDATE pods SET scc_org=?, updated_at=datetime('now') WHERE pod_id=?",
                       (m.group(1), pod_id))
        c2.commit(); c2.close()
        _live_log(f"[cdFMC] Verification: {'✓ OK' if ok_val else '✗ FAILED'} — {str(result_val)[:200]}")

    threading.Thread(target=_redeploy, daemon=True).start()
    return jsonify({"status": "ok", "message": "Reset & Redeploy started for " + pod_id})


# ---------------------------------------------------------------------------
# AD Verification endpoints
# ---------------------------------------------------------------------------

def _run_ad_phase(pod_id, phase_fn_name):
    """Run an onboard_router AD phase inside the POD's VPN container, return (ok, result)."""
    import subprocess
    script = (
        "import sys; sys.path.insert(0, '.'); import onboard_router; "
        f"ok, result = onboard_router.{phase_fn_name}(); "
        "print(repr((ok, result)))"
    )
    res = subprocess.run([
        "docker", "run", "--rm",
        "--network", f"container:vpn-{pod_id}",
        "--entrypoint", "python3",
        "pod-automator:latest", "-c", script
    ], capture_output=True, text=True, timeout=180)
    stdout = res.stdout.strip()
    last_line = stdout.splitlines()[-1] if stdout else ""
    if last_line.startswith("("):
        try:
            return eval(last_line)
        except Exception:
            pass
    return False, res.stderr.strip()[:300] or "no output"


def _persist_ad_step(pod_id, ok, result, step="ad_verify"):
    c = _db()
    status = "completed" if ok else "failed"
    c.execute(
        "INSERT OR REPLACE INTO pipeline_steps "
        "(pod_id, step_name, status, started_at, completed_at, result) "
        "VALUES (?, ?, ?, datetime('now'), datetime('now'), ?)",
        (pod_id, step, status, str(result)[:500])
    )
    c.commit(); c.close()


@app.route("/api/ad/status/<pod_id>")
def api_ad_status(pod_id):
    """Return latest ad_verify step status for a POD."""
    c = _db()
    row = c.execute(
        "SELECT status, result, completed_at FROM pipeline_steps "
        "WHERE pod_id=? AND step_name='ad_verify' ORDER BY completed_at DESC LIMIT 1",
        (pod_id,)
    ).fetchone()
    c.close()
    if not row:
        return jsonify({"status": "pending", "result": "", "completed_at": ""})
    return jsonify({"status": row["status"], "result": row["result"],
                    "completed_at": row["completed_at"]})


@app.route("/api/ad/recheck/<pod_id>", methods=["POST"])
def api_ad_recheck(pod_id):
    """Re-run AD verification (read-only LDAP query) inside POD VPN namespace."""
    import threading
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=8
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container not running for {pod_id}"}), 400

    def _check():
        ok, result = _run_ad_phase(pod_id, "phase_ad_verify")
        _persist_ad_step(pod_id, ok, result, "ad_verify")

    threading.Thread(target=_check, daemon=True).start()
    return jsonify({"status": "ok", "message": f"AD re-check started for {pod_id}"})


@app.route("/api/ad/rerun/<pod_id>", methods=["POST"])
def api_ad_rerun(pod_id):
    """Run ADDuoTenantUserProvisioning.ps1 on Jumphost1 via WinRM, then re-verify."""
    import threading
    ok, msg = _ensure_pipeline_container(pod_id)
    if not ok:
        return jsonify({"status": "error", "message": f"Could not start pipeline container: {msg}"}), 400

    def _rerun():
        def _live_log(msg):
            try:
                c = _db()
                c.execute("INSERT INTO pipeline_logs (pod_id, log_line) VALUES (?, ?)", (pod_id, msg))
                c.commit(); c.close()
            except Exception:
                pass

        _live_log("[AD] Running ADDuoTenantUserProvisioning.ps1 on Jumphost1...")
        ok, result = _run_ad_phase(pod_id, "phase_ad_rerun")
        _live_log(f"[AD] Result: {'✓ OK' if ok else '✗ FAILED'} — {str(result)[:300]}")
        _persist_ad_step(pod_id, ok, result, "ad_verify")

    threading.Thread(target=_rerun, daemon=True).start()
    return jsonify({"status": "ok", "message": f"AD re-run started for {pod_id}"})


@app.route("/api/scc/status/<pod_id>")
def api_scc_status(pod_id):
    """Return all SCC checklist items for a POD."""
    c = _db()
    rows = c.execute(
        "SELECT item_key, status, detail, confirmed_by, confirmed_at "
        "FROM scc_checklist WHERE pod_id=?", (pod_id,)
    ).fetchall()
    c.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/scc/recheck/<pod_id>", methods=["POST"])
def api_scc_recheck(pod_id):
    """Re-run automated SCC checks directly on host (needs public internet)."""
    import threading, importlib, os as _os

    # Mark as running immediately so UI can poll
    c = _db()
    c.execute(
        "INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, started_at, result) VALUES (?,?,?,datetime('now'),?)",
        (pod_id, "scc_reset_check", "running", "")
    )
    c.commit(); c.close()
    log(pod_id, "[scc_reset_check] Starting SCC API checks...")

    def _check():
        _db_path = str(Path(__file__).parent / "data" / "pod_state.db")
        _os.environ["POD_ID"] = pod_id
        _os.environ["DB_PATH"] = _db_path
        _os.environ["SCC_KEYS_DIR"] = str(Path(__file__).parent / "data" / "scc_keys")
        try:
            import onboard_router as _or
            importlib.reload(_or)
            # Pass explicitly rather than relying on the os.environ side effect
            # above — this Flask process is multi-threaded, so a concurrent
            # request for a different POD can overwrite os.environ["POD_ID"]
            # mid-flight and this call would silently read the wrong POD.
            ok, result = _or.phase_scc_reset_check(pod_id=pod_id, db_path=_db_path)
            log(pod_id, f"[scc_reset_check] {'OK' if ok else 'FAILED'}: {result}")
            c2 = _db()
            c2.execute(
                "INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, result) VALUES (?,?,?,?)",
                (pod_id, "scc_reset_check", "completed" if ok else "failed", result)
            )
            c2.commit(); c2.close()
        except Exception as e:
            msg = f"ERROR: {e}"
            log(pod_id, f"[scc_reset_check] {msg}")
            c3 = _db()
            c3.execute(
                "INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, result) VALUES (?,?,?,?)",
                (pod_id, "scc_reset_check", "failed", msg)
            )
            c3.commit(); c3.close()

    threading.Thread(target=_check, daemon=True).start()
    return jsonify({"status": "ok", "message": f"SCC re-check started for {pod_id}"})


@app.route("/api/pipeline-steps/<pod_id>", methods=["GET"])
def api_pipeline_steps(pod_id):
    """Return all pipeline steps for a POD."""
    c = _db()
    rows = c.execute(
        "SELECT step_name, status, result, started_at, completed_at FROM pipeline_steps WHERE pod_id=? ORDER BY rowid",
        (pod_id,)
    ).fetchall()
    c.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/scc/recheck-timeout/<pod_id>", methods=["POST"])
def api_scc_recheck_timeout(pod_id):
    """Mark a stuck SCC recheck as failed (called on cancel or UI timeout)."""
    c = _db()
    c.execute(
        "INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, result) VALUES (?,?,?,?)",
        (pod_id, "scc_reset_check", "failed", "Timed out or cancelled — re-check manually")
    )
    c.commit(); c.close()
    log(pod_id, "[scc_reset_check] Timed out or cancelled by user")
    return jsonify({"status": "ok"})


@app.route("/api/scc/run-check-sync/<pod_id>", methods=["POST"])
def api_scc_run_check_sync(pod_id):
    """Run the full SCC reset (all 13 items) synchronously on the host.
    Called by the pipeline container via host.docker.internal when inside Docker.
    Phase 1: 6 API-based items via phase_scc_reset_check().
    Phase 2: 7 browser-based items via _scc_auto_reset_manual().
    Both phases run to completion before returning so the pipeline step is only
    marked Done after all 13 checklist items are persisted.
    Returns ok=False and includes FAIL in result if any checklist item failed,
    so the pipeline badge shows orange Warn instead of green Done."""
    import sys, os as _os, importlib, sqlite3 as _sq3
    sys.path.insert(0, str(Path(__file__).parent))
    _os.environ["POD_ID"] = pod_id
    db_path = str(Path(__file__).parent / "data" / "pod_state.db")
    _os.environ["DB_PATH"] = db_path
    _os.environ["SCC_KEYS_DIR"] = str(Path(__file__).parent / "data" / "scc_keys")

    # Phase 1 — 6 API items
    try:
        import onboard_router
        importlib.reload(onboard_router)
        # Pass explicitly, not just via the os.environ side effect above —
        # this Flask process is multi-threaded and os.environ is shared
        # across concurrent requests for different PODs.
        api_ok, api_result = onboard_router.phase_scc_reset_check(
            pod_id=pod_id, db_path=db_path)
        log(pod_id, f"[scc-reset] API checks done: {api_result}")
    except Exception as e:
        api_ok, api_result = False, str(e)
        log(pod_id, f"[scc-reset] API checks error: {e}")

    # Phase 2 — 7 browser-based items (runs synchronously so step stays "running"
    # until all 13 items are persisted)
    try:
        # A host browser for ~3.5-4 min. Uncapped, seven pipelines finishing
        # together opened seven at once on top of any Duo cards. Queue instead;
        # the pipeline container waits up to 25 min for this request.
        if not _scc_reset_slots.acquire(blocking=False):
            log(pod_id, f"[scc-reset] queued for a browser slot "
                        f"({SCC_RESET_MAX_CONCURRENT} SCC resets run at once)")
            _scc_reset_slots.acquire()
        try:
            _wait_for_host_memory(lambda m: log(pod_id, f"[scc-reset] {m}"),
                                  "the SCC browser reset")
            log(pod_id, "[scc-reset] Starting browser reset (7 manual items)...")
            browser_ok, browser_result = _scc_auto_reset_manual(pod_id, lambda m: log(pod_id, m))
        finally:
            _scc_reset_slots.release()
        log(pod_id, f"[scc-reset] Browser reset done: {browser_result}")
    except Exception as e:
        browser_ok, browser_result = False, str(e)
        log(pod_id, f"[scc-reset] Browser reset error: {e}")

    # Check scc_checklist for any failed items — surface as FAIL in result
    # so the pipeline badge shows orange Warn rather than green Done.
    failed_items = []
    try:
        with contextlib.closing(_sq3.connect(db_path)) as _c, _c:
            _rows = _c.execute(
                "SELECT item_key FROM scc_checklist WHERE pod_id=? AND status='failed'",
                (pod_id,)
            ).fetchall()
            failed_items = [r[0] for r in _rows]
    except Exception:
        pass

    if failed_items:
        overall_ok = False
        combined = (f"FAIL: {len(failed_items)} item(s) need attention: "
                    f"{', '.join(failed_items)} | API: {api_result} | Browser: {browser_result}")
    else:
        overall_ok = api_ok and browser_ok
        combined = f"API: {api_result} | Browser: {browser_result}"

    return jsonify({"ok": overall_ok, "result": combined})


@app.route("/api/hostdb/<op>", methods=["POST"])
def api_hostdb(op):
    """Run a named db_ops operation for a container, on this process's DB.

    Host-writes-only: containers never open pod_state.db themselves (WAL
    across the Docker Desktop bind mount wedged this process's connections).
    They call hostdb.call(op, ...), which POSTs here. Only ops registered in
    db_ops.OPS can run — no SQL crosses the wire.
    """
    import db_ops
    if op not in db_ops.OPS:
        return jsonify({"ok": False, "error": f"unknown op {op!r}"}), 404
    params = request.get_json(silent=True)
    if not isinstance(params, dict):
        return jsonify({"ok": False, "error": "body must be a JSON object"}), 400
    try:
        conn = _db()
    except sqlite3.Error as e:
        return jsonify({"ok": False, "error": f"host DB unavailable: {e}"}), 503
    try:
        return jsonify({"ok": True, "result": db_ops.run(op, conn, **params)})
    except (TypeError, ValueError) as e:
        return jsonify({"ok": False, "error": f"{op}: {e}"}), 400
    except sqlite3.Error as e:
        return jsonify({"ok": False, "error": f"{op}: {type(e).__name__}: {e}"}), 500
    finally:
        conn.close()


@app.route("/api/duo-saml-setup/<pod_id>", methods=["POST"])
def api_duo_saml_setup(pod_id):
    """Run duo_saml_full_setup in a background thread.
    Called directly by the UI or delegated from the pipeline container."""
    import threading, importlib, sys, os as _os

    db_path = str(Path(__file__).parent / "data" / "pod_state.db")

    # Mark as running
    c = _db()
    c.execute(
        "INSERT OR REPLACE INTO pipeline_steps "
        "(pod_id, step_name, status, started_at, result) VALUES (?,?,?,datetime('now'),?)",
        (pod_id, "duo_saml_setup", "running", ""),
    )
    c.commit(); c.close()
    log(pod_id, "[duo_saml_setup] Starting SA+Duo SAML/SCIM setup...")

    def _run():
        sys.path.insert(0, str(Path(__file__).parent))
        _os.environ["POD_ID"] = pod_id
        _os.environ["DB_PATH"] = db_path
        try:
            import importlib as _il
            import duo_automation as _da
            _il.reload(_da)

            def _log_fn(msg):
                log(pod_id, f"[duo_saml_setup] {msg}")

            ok, result = _da.duo_saml_full_setup(pod_id, db_path, log=_log_fn)
            log(pod_id, f"[duo_saml_setup] {'OK' if ok else 'FAILED'}: {result}")
            c2 = _db()
            c2.execute(
                "INSERT OR REPLACE INTO pipeline_steps "
                "(pod_id, step_name, status, result) VALUES (?,?,?,?)",
                (pod_id, "duo_saml_setup", "completed" if ok else "failed", result),
            )
            c2.commit(); c2.close()
        except Exception as e:
            msg = f"ERROR: {e}"
            log(pod_id, f"[duo_saml_setup] {msg}")
            c3 = _db()
            c3.execute(
                "INSERT OR REPLACE INTO pipeline_steps "
                "(pod_id, step_name, status, result) VALUES (?,?,?,?)",
                (pod_id, "duo_saml_setup", "failed", msg),
            )
            c3.commit(); c3.close()

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "ok", "message": f"Duo SAML setup started for {pod_id}"})


@app.route("/api/duo-saml-setup-sync/<pod_id>", methods=["POST"])
def api_duo_saml_setup_sync(pod_id):
    """Synchronous variant — called by the pipeline container via host.docker.internal.

    Uses the no-browser headless path:
      1. duo_push_authproxy_config  — push authproxy.cfg to AD1 via WinRM (pre-stored cfg)
      2. duo_sa_configure_headless  — SA client-creds + saved scc_session.json cookies
    Avoids Cisco Okta MFA / browser login entirely.
    """
    import sys, os as _os
    db_path = str(Path(__file__).parent / "data" / "pod_state.db")
    sys.path.insert(0, str(Path(__file__).parent))
    _os.environ["POD_ID"] = pod_id
    _os.environ["DB_PATH"] = db_path
    try:
        import importlib, duo_automation
        importlib.reload(duo_automation)
        logs = []
        _log = lambda msg: logs.append(msg)

        # Step 1: push authproxy.cfg to AD1 via WinRM
        ok1, msg1 = duo_automation.duo_push_authproxy_config(pod_id, db_path, log=_log)
        _log(f"authproxy push: {'OK' if ok1 else 'FAILED'}: {msg1}")

        # Step 2: headless SA SAML + Duo SCIM (all soft-fail internally)
        ok2, msg2 = duo_automation.duo_sa_configure_headless(pod_id, db_path, log=_log)
        _log(f"headless SA/SCIM: {'OK' if ok2 else 'FAILED'}: {msg2}")

        ok = ok1 and ok2
        result = " | ".join(logs[-6:]) if logs else f"{msg1} | {msg2}"
        return jsonify({"ok": ok, "result": result, "authproxy": msg1, "sa_scim": msg2, "logs": logs})
    except Exception as e:
        return jsonify({"ok": False, "result": str(e)}), 500


@app.route("/api/duo-ext-dir-setup-sync/<pod_id>", methods=["POST"])
def api_duo_ext_dir_setup_sync(pod_id):
    """Synchronous variant — called by the pipeline container via host.docker.internal."""
    import sys, os as _os
    db_path = str(Path(__file__).parent / "data" / "pod_state.db")
    sys.path.insert(0, str(Path(__file__).parent))
    _os.environ["POD_ID"] = pod_id
    _os.environ["DB_PATH"] = db_path
    try:
        import importlib, duo_automation
        importlib.reload(duo_automation)
        ok, result = duo_automation.duo_push_authproxy_config(pod_id, db_path)
        return jsonify({"ok": ok, "result": result})
    except Exception as e:
        return jsonify({"ok": False, "result": str(e)}), 500


@app.route("/api/scc/confirm/<pod_id>/<item_key>", methods=["POST"])
def api_scc_confirm(pod_id, item_key):
    """Mark any SCC checklist item as confirmed (fallback/override for automation failures)."""
    data = request.get_json(silent=True) or {}
    confirmed_by = data.get("confirmed_by", "proctor")
    ALL_ITEMS = {
        "access_policy_rules", "network_tunnel_groups", "zta_profiles",
        "private_resources", "dns_servers", "epp_posture_profiles",
        "ravpn_profiles", "dlp_rules",
        "ravpn_ip_pool", "ise_pxgrid", "duo_saml", "te_integration",
    }
    if item_key not in ALL_ITEMS:
        return jsonify({"status": "error", "message": f"Unknown item: {item_key}"}), 400
    c = _db()
    c.execute(
        "INSERT OR REPLACE INTO scc_checklist "
        "(pod_id, item_key, status, detail, confirmed_by, confirmed_at) "
        "VALUES (?, ?, 'completed', 'Manually confirmed', ?, datetime('now'))",
        (pod_id, item_key, confirmed_by)
    )
    c.commit(); c.close()
    return jsonify({"status": "ok", "item_key": item_key})


@app.route("/api/scc/unconfirm/<pod_id>/<item_key>", methods=["POST"])
def api_scc_unconfirm(pod_id, item_key):
    """Reset a manual SCC checklist item back to pending."""
    c = _db()
    c.execute(
        "INSERT OR REPLACE INTO scc_checklist "
        "(pod_id, item_key, status, detail, confirmed_by, confirmed_at) "
        "VALUES (?, ?, 'pending', '', '', NULL)",
        (pod_id, item_key)
    )
    c.commit(); c.close()
    return jsonify({"status": "ok", "item_key": item_key})


@app.route("/api/scc/clear/<pod_id>", methods=["POST"])
def api_scc_clear(pod_id):
    """Delete all SCC checklist results for a POD (reset to blank slate)."""
    c = _db()
    c.execute("DELETE FROM scc_checklist WHERE pod_id=?", (pod_id,))
    c.commit(); c.close()
    return jsonify({"status": "ok", "pod_id": pod_id})


# ── EVPN Fabric endpoints ─────────────────────────────────────────────────────

@app.route("/api/fabric/status/<pod_id>")
def api_fabric_status(pod_id):
    """Return per-step fabric status for a POD."""
    import evpn_fabric
    evpn_fabric.ensure_fabric_table()
    c = _db()
    rows = c.execute(
        "SELECT step_name, status, result, started_at, completed_at "
        "FROM fabric_steps WHERE pod_id=?", (pod_id,)
    ).fetchall()
    c.close()
    steps = {}
    for row in rows:
        steps[row[0]] = {
            "status":       row[1],
            "result":       row[2] or "",
            "started_at":   row[3] or "",
            "completed_at": row[4] or "",
        }
    return jsonify({"pod_id": pod_id, "steps": steps})


@app.route("/api/fabric/run/<pod_id>", methods=["POST"])
def api_fabric_run(pod_id):
    """Kick off EVPN fabric via docker run inside the VPN network namespace."""
    import threading, evpn_fabric
    evpn_fabric.ensure_fabric_table()

    # Verify VPN container is running
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    data = request.get_json(silent=True) or {}
    from_step = int(data.get("from_step", 1))

    # Full re-run from step 1 — clear stale CatC discovery data so the tile starts fresh
    if from_step == 1:
        c = _db()
        c.execute("DELETE FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[catc:step]%'", (pod_id,))
        c.commit(); c.close()

    def _run():
        result = subprocess.run([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest",
            "evpn_fabric.py", "--from", str(from_step)
        ], capture_output=True, text=True, timeout=600)
        log(pod_id, f"[fabric] stdout: {result.stdout[-500:].strip()}")
        if result.stderr:
            log(pod_id, f"[fabric] stderr: {result.stderr[-300:].strip()}")
        _clear_stuck_running(pod_id, "fabric_steps")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "message": f"Fabric automation started for {pod_id} from step {from_step}"})


@app.route("/api/fabric/verify/<pod_id>", methods=["POST"])
def api_fabric_verify(pod_id):
    """Run verify-only fabric steps via docker run inside the VPN network namespace."""
    import threading, evpn_fabric
    evpn_fabric.ensure_fabric_table()

    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    def _run():
        result = subprocess.run([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest",
            "evpn_fabric.py", "--verify"
        ], capture_output=True, text=True, timeout=120)
        log(pod_id, f"[fabric-verify] stdout: {result.stdout[-500:].strip()}")
        if result.stderr:
            log(pod_id, f"[fabric-verify] stderr: {result.stderr[-300:].strip()}")
        _clear_stuck_running(pod_id, "fabric_steps")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "message": f"Fabric verify started for {pod_id}"})


@app.route("/api/fabric/reset/<pod_id>", methods=["POST"])
def api_fabric_reset(pod_id):
    """Clear all fabric steps for a POD so it can be re-run from scratch."""
    import evpn_fabric
    evpn_fabric.ensure_fabric_table()
    c = _db()
    c.execute("DELETE FROM fabric_steps WHERE pod_id=?", (pod_id,))
    c.commit(); c.close()
    return jsonify({"status": "ok", "message": f"Fabric steps reset for {pod_id}"})


# ---------------------------------------------------------------------------
# Watchdog helper — clears stuck 'running' rows after a container exits
# ---------------------------------------------------------------------------

# PODs whose Duo card this process is currently running. Duo runs in-process,
# so a 'running' duo_steps row left by a previous process is stale by
# definition — the thread that owned it no longer exists.
_DUO_INFLIGHT = set()


def _dns_preflight(pod_id, log_fn=None):
    """Repair the VPN namespace's DNS before a run, if it is broken.

    vpnc writes whatever resolver the tunnel advertises, and on 2026-09-02
    POD-5's session advertised 198.18.133.1 — a host that does not exist at all
    (every port timed out, not just 53). Everything addressed by IP kept working,
    so ISE, the jump host and SCC were all reachable and nothing looked wrong.
    The only casualty was the pxGrid Cloud OAuth popup, which must resolve a
    public Cisco hostname; it loaded chrome-error:// and the step blamed the
    browser. Three misdiagnoses followed.

    Runs on the HOST, before any container starts, so it covers the pipeline and
    both cards from one place. ise_run_card checks again inside the container —
    vpnc can rewrite resolv.conf on a reconnect at any point, so the two are
    complementary rather than redundant.

    Best-effort: never raises, never blocks a run.
    """
    _l = log_fn or (lambda m: log(pod_id, f"[dns] {m}"))
    try:
        sys.path.insert(0, str(Path(__file__).parent / "docker"))
        from generate import ensure_usable_dns
        ensure_usable_dns(pod_id)
    except Exception as e:
        _l(f"DNS preflight skipped ({type(e).__name__}: {str(e)[:80]})")


# ── Pre-run reachability gate ────────────────────────────────────────────────
#
# A VPN tunnel being up says nothing about the lab behind it. On 2026-09-10 the
# tunnel was healthy for 43 minutes while the whole 198.18.5.0/24 segment --
# AD1, ISE and Catalyst Center -- answered "No route to host". The run went
# 19/21 on the pipeline and then lost nine Duo steps and every ISE step to a
# condition that a 20-second check would have shown before it started.
#
# Scoped BY PHASE deliberately: a pipeline-only run must not be blocked because
# AD1 is down, and a Duo run must not be blocked because a switch is down.
# "required" blocks the run; "advisory" is probed and reported but never blocks.
#
# The first version of this blocked the pipeline on the three switches while not
# checking the router at all -- wrong in both directions. All three switch
# verifies are in onboard.SOFT_FAIL_STEPS, so an unreachable switch DEGRADES a
# run rather than stopping it, and blocking on them stopped a pipeline that
# would have finished. Meanwhile onboard_router.ROUTER_IP is the one host the
# pipeline genuinely cannot start without -- it has its own hard preflight that
# aborts with "Could not reach router ... Pipeline cannot start" -- and the gate
# was silent about it. POD-1 on 2026-09-11 showed both faults at once: blocked
# on the switches, then the run it did allow died on the router anyway.
PREFLIGHT_TARGETS = {
    "pipeline": {
        "required": [("router",       "198.18.133.25", 22),
                     ("vManage",      "198.18.133.10", 443),
                     ("jump host",    "198.18.133.36", 5985)],
        "advisory": [("border spine", "198.18.128.24", 22),
                     ("leaf1",        "198.18.128.22", 22),
                     ("leaf2",        "198.18.128.23", 22)],
    },
    "duo": {
        "required": [("AD1 WinRM",    "198.18.5.102",  5985),
                     ("AD1 LDAP",     "198.18.5.102",  389),
                     ("jump host",    "198.18.133.36", 5985)],
        "advisory": [],
    },
    "ise": {
        "required": [("ISE",          "198.18.5.101",  443)],
        "advisory": [],
    },
}

_PREFLIGHT_PY = """
import json, socket, sys
out = {}
for label, host, port in json.loads(sys.argv[1]):
    try:
        s = socket.create_connection((host, int(port)), timeout=6); s.close()
        out[label] = ""
    except Exception as e:
        out[label] = f"{type(e).__name__}: {e}"[:70]
print(json.dumps(out))
"""


def _preflight_probe(pod_id, targets):
    """TCP-connect to each target from inside the POD's VPN namespace.

    Returns (results, probe_error). results maps label -> "" when reachable or
    the error text when not. probe_error is set only when the CHECK ITSELF
    could not run, which is a different thing from the targets being down and
    must never be reported as one.

    Uses `docker exec` against the existing vpn container, which already has
    python3, rather than `docker run` off the 8.4GB image: measured about four
    times faster and with no dependency on that image being present or current.
    """
    import json as _json
    import subprocess as _sp
    try:
        r = _sp.run(["docker", "exec", f"vpn-{pod_id}", "python3", "-c",
                     _PREFLIGHT_PY, _json.dumps([list(t) for t in targets])],
                    capture_output=True, text=True, timeout=90)
        line = [l for l in r.stdout.splitlines() if l.strip().startswith("{")]
        if not line:
            return {}, (r.stderr or r.stdout or "no output")[-140:]
        return _json.loads(line[-1]), ""
    except Exception as e:
        return {}, f"{type(e).__name__}: {e}"[:140]


# ── dCloud dashboard automation (the iDAC "dashboard" favorite) ──────────────
#
# When a session boots, dCloud's C:\Scripts\master.py on the jump host asks
# iDAC for the session's auto-login URL, logs it to session_automation.log and
# copies it onto Chrome's bookmarks bar as "dashboard". Students reach every
# cloud console through that favorite, so a POD without it is useless for the
# lab — while every host still answers, which is why the reachability gate
# passed on every POD on 2026-12-06 with the favorite missing fleet-wide
# (master.py: "Request landed in error state" on all 5 iDAC attempts).
#
# Blocks a run (overridable, like the reachability gate). A check that could
# not RUN does not block: "could not read the jump host" is not "the favorite
# is missing". POD-45 is exempt — it does not use this automation.
DASHBOARD_FAV_EXEMPT = {x.strip() for x in os.environ.get(
    "DASHBOARD_FAV_EXEMPT_PODS", "POD-45").split(",") if x.strip()}
# pod_id -> session_id last confirmed to have the favorite. A favorite does not
# disappear mid-session, so a confirmed pass is not re-read over WinRM (~30s);
# a new session id (a reset) forces a fresh read.
_DASH_FAV_OK = {}

_DASH_FAV_PS = r"""
$bm = @()
Get-ChildItem C:\Users -Directory -EA SilentlyContinue | ForEach-Object {
  Get-ChildItem "$($_.FullName)\AppData\Local\Google\Chrome\User Data" -Filter Bookmarks -Recurse -Depth 2 -EA SilentlyContinue
} | ForEach-Object {
  try {
    $j = Get-Content $_.FullName -Raw | ConvertFrom-Json
    foreach ($c in @($j.roots.bookmark_bar.children)) {
      if ($c) { $bm += @{ name = [string]$c.name; idac = ([string]$c.url -like 'https://idac.cat-dcloud.com*') } }
    }
  } catch {}
}
$p = 'C:\dcloud\session_automation.log'
$log = ''; $idac = $false; $err = ''
if (Test-Path $p) {
  $log = Get-Content $p -Raw
  $idac = $log -match 'https://idac\.cat-dcloud\.com'
  $e = @(Select-String -Path $p -Pattern 'IDACRequestStateError|ERROR ' | Select-Object -Last 1)
  if ($e.Count) { $err = $e[0].Line }
}
@{ bookmarks = @($bm); log_exists = (Test-Path $p); log_has_idac = $idac; error = $err } | ConvertTo-Json -Compress -Depth 4
"""


def _dash_fav_classify(data):
    """Turn the jump host's report into '' (favorite present) or a reason.

    Pure, so the wording of each failure is pinned by a test.
    """
    bms = data.get("bookmarks") or []
    if isinstance(bms, dict):          # PowerShell 5 collapses 1-item arrays
        bms = [bms]
    if any((b.get("name") or "").strip().lower() == "dashboard" or b.get("idac")
           for b in bms if isinstance(b, dict)):
        return ""
    err = (data.get("error") or "").strip()
    # Keep only the message part of a log line; never echo a URL.
    err = re.sub(r"https?://\S+", "<url>", err)
    err = err.split(" ERROR ", 1)[-1].strip()[:160]
    if not data.get("log_exists"):
        why = "dCloud's session_automation.log is missing — the session automation never ran"
    elif not data.get("log_has_idac"):
        why = ("dCloud's iDAC request failed, so no dashboard URL was ever created"
               + (f" ({err})" if err else ""))
    else:
        why = ("the iDAC URL is in session_automation.log but was never copied "
               "to Chrome's bookmarks bar")
    return ("DASHBOARD AUTOMATION FAILED — no 'dashboard' favorite on the jump "
            f"host's Chrome bookmarks bar: {why}. Ask dCloud to re-run the "
            "dashboard automation for this session, then re-check.")


def _dashboard_fav_check(pod_id, log_fn):
    """Returns (state, reason): state is 'ok', 'failed', 'exempt' or 'unknown'."""
    if pod_id in DASHBOARD_FAV_EXEMPT:
        return "exempt", "exempt — this POD does not use the dCloud dashboard automation"
    try:
        conn = _db()
        try:
            row = conn.execute("SELECT session_id FROM pods WHERE pod_id=?",
                               (pod_id,)).fetchone()
        finally:
            conn.close()
        session = (row["session_id"] if row else "") or ""
    except sqlite3.Error:
        session = ""
    if session and _DASH_FAV_OK.get(pod_id) == session:
        return "ok", "dashboard favorite present (confirmed earlier this session)"
    import json as _json
    import duo_automation as _da
    sess = None
    try:
        sess = _da._winrm_connect_jump(pod_id)
        r = sess.run_ps(_DASH_FAV_PS, op_timeout=40, read_timeout=50)
        out = (r.std_out or b"").decode("utf-8", errors="replace")
        line = [l for l in out.splitlines() if l.strip().startswith("{")]
        if getattr(r, "status_code", 1) != 0 or not line:
            err = (r.std_err or b"").decode("utf-8", errors="replace").strip()
            return "unknown", f"could not read the jump host ({err[:100] or 'no output'})"
        data = _json.loads(line[-1])
    except Exception as e:   # WinRM/proxy failures take many shapes; logged below
        log_fn(f"dashboard favorite check could not run: {type(e).__name__}: {str(e)[:100]}")
        return "unknown", f"could not read the jump host ({type(e).__name__})"
    finally:
        try:
            if sess:
                sess.close()
        except Exception as e:
            log_fn(f"jump host session close failed: {type(e).__name__}")
    reason = _dash_fav_classify(data)
    if reason:
        _DASH_FAV_OK.pop(pod_id, None)
        return "failed", reason
    if session:
        _DASH_FAV_OK[pod_id] = session
    return "ok", "dashboard favorite present"


def _preflight_gate(pod_id, phases, log_fn=None, allow_override=False,
                    detail=None):
    """Block a run whose phase-required hosts are unreachable.

    Returns (ok, message). ok=False means: do not start, the lab is not ready.

    A probe that cannot RUN does not block. "I could not check" is not "the
    check failed", and conflating the two is the mistake that has cost this
    project more time than any other -- so an unrunnable probe warns and lets
    the run proceed, where an unreachable required host stops it.
    """
    _l = log_fn or (lambda m: log(pod_id, f"[preflight] {m}"))
    _ph = ["duo" if ph == "duoscc" else ph for ph in (phases or [])]  # same AD1/jump host needs
    wanted = [ph for ph in ("pipeline", "duo", "ise") if ph in _ph]
    targets, required, seen = [], set(), set()
    for ph in wanted:
        spec = PREFLIGHT_TARGETS.get(ph) or {}
        for kind in ("required", "advisory"):
            for t in spec.get(kind, []):
                if t[0] not in seen:
                    seen.add(t[0])
                    targets.append(t)
                if kind == "required":
                    required.add(t[0])
    if not targets:
        return True, "no targets for the selected phases"

    results, probe_error = _preflight_probe(pod_id, targets)
    if probe_error:
        _l(f"could not run the reachability check ({probe_error}) — "
           f"NOT blocking the run on a check that did not happen")
        return True, f"preflight skipped: {probe_error}"

    def _fmt(d):
        return "; ".join(f"{k} ({v.split(':')[0]})" for k, v in sorted(d.items()))

    down_req = {k: v for k, v in results.items() if v and k in required}
    down_adv = {k: v for k, v in results.items() if v and k not in required}
    # Structured, so callers never have to parse the English message to learn
    # whether anything was wrong.
    if detail is not None:
        detail["down_required"] = down_req
        detail["down_advisory"] = down_adv
        detail["degraded"] = bool(down_req or down_adv)

    if down_adv:
        # Reported, never blocking: these back steps that soft-fail by design.
        _l(f"advisory hosts unreachable (the run will degrade, not stop): "
           f"{_fmt(down_adv)}")

    # dCloud dashboard automation. Skipped when the jump host is already known
    # to be down: that is reported (and blocks) above, and a WinRM attempt
    # would only add a 30s timeout to say the same thing.
    dash_fail, dash_note = "", ""
    if not results.get("jump host"):
        _st, _why = _dashboard_fav_check(pod_id, _l)
        if _st == "failed":
            dash_fail = _why
            _l(_why)
        elif _st == "unknown":
            dash_note = f"dashboard favorite NOT checked: {_why}"
            _l(dash_note + " — not blocking on a check that did not happen")
        else:
            _l(_why)
    if detail is not None:
        detail["dash_fail"] = dash_fail
        if dash_fail or dash_note:
            detail["degraded"] = True

    if (down_req or dash_fail) and not allow_override:
        if down_req:
            _l(f"BLOCKED — {len(down_req)} required host(s) unreachable for phases "
               f"{wanted}: {_fmt(down_req)}")
        parts = []
        if dash_fail:
            parts.append(dash_fail)
        if down_req:
            parts.append(f"lab not ready for {'+'.join(wanted)}: {_fmt(down_req)}. "
                         f"The VPN tunnel is up, but these hosts are not answering "
                         f"— check the dCloud session has finished booting, then "
                         f"re-run.")
        if down_adv:
            parts.append(f"(also unreachable, but not blocking: {_fmt(down_adv)})")
        return False, " ".join(parts)
    if (down_req or dash_fail) and allow_override:
        what = "; ".join(x for x in (
            f"unreachable: {_fmt(down_req)}" if down_req else "",
            "dashboard automation FAILED" if dash_fail else "") if x)
        _l(f"OVERRIDDEN — proceeding anyway ({what})")
        return True, f"started with the pre-check overridden — {what}"

    msg = f"{len(results) - len(down_adv)} of {len(results)} host(s) reachable"
    if dash_note:
        msg += f"; {dash_note}"
    if down_adv:
        _l(f"required hosts reachable for {wanted}; {_fmt(down_adv)} not answering")
        return True, msg + f" (not blocking: {_fmt(down_adv)})"
    _l(f"all {len(results)} host(s) reachable for {wanted}")
    return True, msg


def _preflight_remember(pod_id, ok, msg, phases, degraded=False, dash_fail=""):
    """Record a gate result so the badge shows real runs, not only UI checks.

    Never raises: a failure to record the outcome of a check must not fail the
    run that the check just cleared.
    """
    try:
        conn = _db()
        try:
            conn.execute(
                "INSERT INTO preflight_results "
                "(pod_id, ok, at, message, phases, degraded, dash_fail) "
                "VALUES (?,?,?,?,?,?,?) ON CONFLICT(pod_id) DO UPDATE SET "
                "ok=excluded.ok, at=excluded.at, message=excluded.message, "
                "phases=excluded.phases, degraded=excluded.degraded, "
                "dash_fail=excluded.dash_fail",
                (pod_id, 1 if ok else 0, time.time(), str(msg)[:600],
                 ",".join(phases), 1 if degraded else 0, str(dash_fail or "")[:400]))
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log(pod_id, f"[preflight] could not store the result ({e})")


def _card_already_running(pod_id, table):
    """Is a card already mid-run for this POD? Returns the step name, or "".

    Two cards on one POD is not merely wasteful — it corrupted the database on
    2026-09-01. A POD-24 ISE run was started while an earlier one was still
    going, and with three writers on one SQLite file over the Docker bind mount
    the file went "database disk image is malformed" and had to be recovered.
    The two runs also fought over ISE admin sessions, producing a spurious
    "[soft-fail] ISE login failed", and the older container finished by writing a
    row whose step had already been reset — leaving completed_at set with
    started_at NULL.

    Nothing stopped that: the endpoints happily launched a second container. So
    refuse instead, and make the caller stop the first one deliberately.
    """
    try:
        c = _db()
        try:
            row = c.execute(
                f"SELECT step_name FROM {table} WHERE pod_id=? AND status='running' "
                f"LIMIT 1", (pod_id,)).fetchone()
        finally:
            c.close()
    except sqlite3.Error:
        # Never block a run because the check itself failed — the guard is a
        # safety net, not a gate we can afford to fail closed on.
        return ""
    if not row:
        return ""

    # A 'running' ROW is not a running CARD. If a container was killed — or the
    # dashboard was restarted mid-run — the row stays 'running' forever, and
    # guarding on it alone would lock that POD out permanently. That is a worse
    # failure than the one this guard exists to prevent, so confirm against
    # something real before refusing.
    if table == "ise_steps":
        # ISE cards run as `docker run` with no --name, so identify them by the
        # VPN namespace they attach to.
        try:
            _vpn = subprocess.run(
                ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.Id}}"],
                capture_output=True, text=True, timeout=10)
            _vpn_id = (_vpn.stdout or "").strip()
            if not _vpn_id:
                return ""
            _ps = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}"],
                capture_output=True, text=True, timeout=10)
            for _name in (_ps.stdout or "").split():
                if _name.startswith("vpn-"):
                    continue
                _ins = subprocess.run(
                    ["docker", "inspect", _name, "--format",
                     "{{.HostConfig.NetworkMode}}"],
                    capture_output=True, text=True, timeout=10)
                if (_ins.stdout or "").strip() == f"container:{_vpn_id}":
                    return (row["step_name"] or "")
            # Row says running, no container backing it — stale.
            return ""
        except Exception:
            # Cannot tell; prefer letting the operator proceed.
            return ""

    # Duo runs in THIS process, so a live run is one this process started.
    return (row["step_name"] or "") if pod_id in _DUO_INFLIGHT else ""


def _clear_stuck_running(pod_id, table, mode=None):
    """After a docker container exits, any row still at status='running' for
    this pod was never updated (container crashed/OOM/killed).  Mark them
    failed so the UI doesn't show a forever-spinning badge.

    Args:
        pod_id: POD identifier string
        table:  'sda_steps' or 'fabric_steps'
        mode:   optional mode column filter (used by sda_steps which has a
                'mode' column — 'deploy' or 'rollback')
    """
    try:
        c = _db()
        if mode:
            c.execute(
                f"UPDATE {table} SET status='failed', result='container exited unexpectedly' "
                "WHERE pod_id=? AND mode=? AND status='running'",
                (pod_id, mode)
            )
        else:
            c.execute(
                f"UPDATE {table} SET status='failed', result='container exited unexpectedly' "
                "WHERE pod_id=? AND status='running'",
                (pod_id,)
            )
        c.commit()
        c.close()
    except Exception as e:
        log(pod_id, f"[watchdog] WARNING: could not clear stuck running rows in {table}: {e}")


# ---------------------------------------------------------------------------
# SDA Fabric API routes
# ---------------------------------------------------------------------------

SDA_DEPLOY_STEPS   = ["discovery", "provision", "fabric_site", "virtual_networks",
                       "anycast_gateways", "transit", "fabric_devices", "ise_nads",
                       "l3_handoff", "configure_handoff_interface", "deploy_anycast_gateways",
                       "port_assignments", "verify"]
SDA_ROLLBACK_STEPS = ["remove_port_assignments", "remove_l3_handoffs", "restore_handoff_interface",
                       "remove_fabric_devices", "remove_anycast_gateways", "disable_gbac_policy",
                       "remove_transit", "remove_vn_assignments", "remove_virtual_networks",
                       "remove_fabric_site", "delete_devices", "delete_discovery",
                       "delete_ise_nads", "remove_network_profile"]


SDA_DEPLOY_STEP_KEYS   = ["discovery","provision","fabric_site","virtual_networks","anycast_gateways","transit","fabric_devices","ise_nads","l3_handoff","configure_handoff_interface","deploy_anycast_gateways","port_assignments","verify"]
SDA_ROLLBACK_STEP_KEYS = ["remove_port_assignments","remove_l3_handoffs","restore_handoff_interface","remove_fabric_devices","remove_anycast_gateways","disable_gbac_policy","remove_transit","remove_vn_assignments","remove_virtual_networks","remove_fabric_site","delete_devices","delete_discovery","delete_ise_nads","remove_network_profile"]


def _ensure_sda_table():
    import sda_fabric
    sda_fabric.DB_PATH = str(DATA_DIR / "data" / "pod_state.db")
    sda_fabric.ensure_sda_table()


@app.route("/api/sda/status/<pod_id>")
def api_sda_status(pod_id):
    """Return SDA step status from sda_steps table."""
    _ensure_sda_table()
    c = _db()
    rows = c.execute(
        "SELECT mode, step_name, status, result, started_at, completed_at "
        "FROM sda_steps WHERE pod_id=?", (pod_id,)
    ).fetchall()
    c.close()
    steps = {"deploy": {}, "rollback": {}}
    for mode, step_name, status, result, started_at, completed_at in rows:
        steps.setdefault(mode, {})[step_name] = {
            "status":       status or "pending",
            "result":       result or "",
            "started_at":   started_at or "",
            "completed_at": completed_at or "",
        }
    # Compute overall from deploy steps
    deploy_statuses = [v["status"] for v in steps["deploy"].values()]
    if "running" in deploy_statuses:
        overall = "running"
    elif "failed" in deploy_statuses:
        overall = "failed"
    elif deploy_statuses and all(s == "completed" for s in deploy_statuses):
        overall = "completed"
    else:
        overall = "pending"
    # Include latest completed_at so JS can show "Last run: <date>"
    last_run = None
    all_ts = [v["completed_at"] for v in steps["deploy"].values() if v.get("completed_at")]
    if all_ts:
        last_run = sorted(all_ts)[-1]
    return jsonify({"pod_id": pod_id, "overall": overall, "deploy": steps["deploy"], "rollback": steps["rollback"], "last_run": last_run})


@app.route("/api/sda/deploy/<pod_id>", methods=["POST"])
def api_sda_deploy(pod_id):
    """Run full SDA fabric deploy pipeline."""
    _ensure_sda_table()
    from_step = request.json.get("from_step") if request.is_json else None
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    # Full run from beginning — clear stale CatC discovery data so the tile starts fresh
    if not from_step:
        c = _db()
        c.execute("DELETE FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[catc:step]%'", (pod_id,))
        c.commit(); c.close()

    from_arg = f"from_step='{from_step}'" if from_step else "from_step=None"
    script = (
        "import sys, os; sys.path.insert(0, '.'); import sda_fabric; "
        f"sda_fabric.POD_ID = '{pod_id}'; "
        "sda_fabric.DB_PATH = '/pipeline/host-data/pod_state.db'; "
        f"ok, msg = sda_fabric.run_deploy({from_arg}, log_fn=print); "
        "print(('OK: ' if ok else 'FAIL: ') + str(msg))"
    )

    import threading
    # ISE steps run inside the image, so a stale image silently ignores every
    # source change. Surface it in this POD's log before the run starts.
    _warn_if_image_stale(pod_id)

    def _run():
        proc = subprocess.Popen([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest", "-u", "-c", script
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(pod_id, f"[sda/log] {line}")
        proc.wait()
        _clear_stuck_running(pod_id, "sda_steps", mode="deploy")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "ok", "message": f"SDA deploy started for {pod_id}"})


@app.route("/api/sda/rollback/<pod_id>", methods=["POST"])
def api_sda_rollback(pod_id):
    """Run full SDA fabric rollback pipeline."""
    _ensure_sda_table()
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    script = (
        "import sys; sys.path.insert(0, '.'); import sda_fabric; "
        f"sda_fabric.POD_ID = '{pod_id}'; "
        "sda_fabric.DB_PATH = '/pipeline/host-data/pod_state.db'; "
        "ok, msg = sda_fabric.run_rollback(log_fn=print); "
        "print(('OK: ' if ok else 'FAIL: ') + str(msg))"
    )

    import threading
    # ISE steps run inside the image, so a stale image silently ignores every
    # source change. Surface it in this POD's log before the run starts.
    _warn_if_image_stale(pod_id)

    def _run():
        proc = subprocess.Popen([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest", "-u", "-c", script
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(pod_id, f"[sda/log] {line}")
        proc.wait()
        _clear_stuck_running(pod_id, "sda_steps", mode="rollback")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "ok", "message": f"SDA rollback started for {pod_id}"})



@app.route("/api/sda/clear/<pod_id>", methods=["POST"])
def api_sda_clear(pod_id):
    """Clear all SDA step rows and log lines for a POD."""
    _ensure_sda_table()
    c = _db()
    c.execute("DELETE FROM sda_steps WHERE pod_id=?", (pod_id,))
    c.execute("DELETE FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[sda/%'", (pod_id,))
    c.commit(); c.close()
    return jsonify({"status": "ok", "message": f"SDA state cleared for {pod_id}"})


# ---------------------------------------------------------------------------
# Cloud Fabric API routes (cloud_fabric.py — Meraki-managed EVPN fabric)
# ---------------------------------------------------------------------------

CLOUDFABRIC_SECRETS = ("MERAKI_API_KEY", "LAB_PASS")
# Catalyst Center login for onboard_router's CatC phases (discover / cleanup /
# baseconfig reset). Passed to those containers by name: `-e CATC_USER -e CATC_PASS`.
CATC_SECRETS = ("CATC_USER", "CATC_PASS")


def _cloudfabric_secrets(keys=CLOUDFABRIC_SECRETS):
    """The named secrets, from the environment or the gitignored .env.

    Returns (env, missing). They reach the container by name only (`-e NAME`), so
    the values never appear on a docker command line or in `ps`.
    """
    env = {k: os.environ.get(k, "") for k in keys}
    dotenv = Path(__file__).resolve().parent / ".env"
    if not all(env.values()) and dotenv.exists():
        for line in dotenv.read_text().splitlines():
            k, sep, v = line.strip().partition("=")
            if sep and k in env and not env[k]:
                env[k] = v.strip().strip('"').strip("'")
    return env, [k for k, v in env.items() if not v]


# Load them into this process once, so every `docker compose up` of a pipeline
# container inherits them (compose-template.yml interpolates ${MERAKI_API_KEY}
# and ${LAB_PASS} — the core pipeline's meraki_cleanup step needs both).
os.environ.update({k: v for k, v in _cloudfabric_secrets()[0].items() if v and not os.environ.get(k)})
os.environ.update({k: v for k, v in _cloudfabric_secrets(CATC_SECRETS)[0].items() if v and not os.environ.get(k)})

import lab_secrets as _lab_secrets  # noqa: E402
if _lab_secrets.missing():
    print(f"[startup] WARNING: missing from .env: {', '.join(_lab_secrets.missing())} "
          "— device/CatC logins will fail. See .env.example.", flush=True)


def _ensure_cloudfabric_table():
    import cloud_fabric
    cloud_fabric.DB_PATH = str(DATA_DIR / "data" / "pod_state.db")
    cloud_fabric.ensure_table()


@app.route("/api/cloudfabric/status/<pod_id>")
def api_cloudfabric_status(pod_id):
    _ensure_cloudfabric_table()
    c = _db()
    rows = c.execute(
        "SELECT mode, step_name, status, result, started_at, completed_at "
        "FROM cloudfabric_steps WHERE pod_id=?", (pod_id,)).fetchall()
    devices = {r["role"]: r["serial"] for r in c.execute(
        "SELECT role, serial FROM cloudfabric_devices WHERE pod_id=?", (pod_id,))}
    c.close()
    steps = {"deploy": {}, "rollback": {}}
    for mode, step_name, status, result, started_at, completed_at in rows:
        steps.setdefault(mode, {})[step_name] = {
            "status": status or "pending", "result": result or "",
            "started_at": started_at or "", "completed_at": completed_at or "",
        }
    _, missing = _cloudfabric_secrets()
    return jsonify({"pod_id": pod_id, "deploy": steps["deploy"], "rollback": steps["rollback"],
                    "devices": devices, "missing_secrets": missing})


def _cloudfabric_launch(pod_id, mode, from_step=None):
    """docker run cloud_fabric.py in the POD's VPN namespace, streaming its log."""
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5)
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400
    secrets, missing = _cloudfabric_secrets()
    if missing:
        return jsonify({"status": "error",
                        "message": "set " + ", ".join(missing) + " in the dashboard environment or .env"}), 400
    _ensure_cloudfabric_table()
    _warn_if_image_stale(pod_id)

    args = ["cloud_fabric.py", mode] + (["--from", from_step] if from_step else [])

    def _run():
        cmd = ["docker", "run", "--rm",
               "--network", f"container:vpn-{pod_id}",
               "-e", f"POD_ID={pod_id}",
               "-e", "DB_PATH=/pipeline/host-data/pod_state.db"]
        for k in CLOUDFABRIC_SECRETS:
            cmd += ["-e", k]                  # value comes from env= below, not argv
        cmd += ["-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
                "--entrypoint", "python3", "pod-automator:latest", "-u"] + args
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                env={**os.environ, **secrets})
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(pod_id, f"[cloudfabric/log] {line}")
        proc.wait()
        _clear_stuck_running(pod_id, "cloudfabric_steps", mode=mode)

    import threading
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "ok", "message": f"Cloud Fabric {mode} started for {pod_id}"})


@app.route("/api/cloudfabric/deploy/<pod_id>", methods=["POST"])
def api_cloudfabric_deploy(pod_id):
    """Resume the deploy from the first incomplete step, or rerun from `from_step`."""
    data = request.get_json(silent=True) or {}
    return _cloudfabric_launch(pod_id, "deploy", data.get("from_step") or None)


@app.route("/api/cloudfabric/rollback/<pod_id>", methods=["POST"])
def api_cloudfabric_rollback(pod_id):
    return _cloudfabric_launch(pod_id, "rollback")


@app.route("/api/cloudfabric/logs/<pod_id>")
def api_cloudfabric_logs(pod_id):
    """Incremental Cloud Fabric log lines for the live panel (same contract as /api/ise/logs)."""
    try:
        since = int(request.args.get("since", 0))
    except (TypeError, ValueError):
        since = 0
    try:
        limit = min(int(request.args.get("limit", 400)), 2000)
    except (TypeError, ValueError):
        limit = 400
    conn = _db()
    try:
        rows = conn.execute(
            "SELECT id, log_line, timestamp FROM pipeline_logs "
            "WHERE pod_id=? AND id>? AND log_line LIKE '[cloudfabric/%' "
            "ORDER BY id LIMIT ?", (pod_id, since, limit)).fetchall()
        lines = [{"id": r[0], "log_line": r[1], "timestamp": r[2]} for r in rows]
        return jsonify({"lines": lines, "last_id": lines[-1]["id"] if lines else since})
    finally:
        conn.close()


@app.route("/api/cloudfabric/clear/<pod_id>", methods=["POST"])
def api_cloudfabric_clear(pod_id):
    """Clear step rows and log lines. Recorded Cloud IDs are kept on purpose."""
    _ensure_cloudfabric_table()
    c = _db()
    c.execute("DELETE FROM cloudfabric_steps WHERE pod_id=?", (pod_id,))
    c.execute("DELETE FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[cloudfabric/%'", (pod_id,))
    c.commit(); c.close()
    return jsonify({"status": "ok", "message": f"Cloud Fabric state cleared for {pod_id}"})


# ---------------------------------------------------------------------------
# Fault Lab routes (fault_lab.py — reversible Meraki faults for demos)
# ---------------------------------------------------------------------------
# Runs in this process: Meraki is a cloud API, so no VPN namespace is needed.

import fault_lab
import hostdb as _hostdb
fault_lab.DB_PATH = str(DB_PATH)

_FAULTLAB_CLASS = {"busy": False, "results": []}   # last class-wide run, for the panel


def _faultlab_log_for(pod_id):
    return lambda msg: log(pod_id, msg)


def _faultlab_recent_logs(pod_id=None, limit=40):
    c = _db()
    try:
        sql = "SELECT pod_id, log_line, timestamp FROM pipeline_logs WHERE log_line LIKE '[faultlab]%'"
        args = ()
        if pod_id:
            sql, args = sql + " AND pod_id=?", (pod_id,)
        rows = c.execute(sql + " ORDER BY id DESC LIMIT ?", args + (limit,)).fetchall()
    finally:
        c.close()
    return [{"pod_id": r["pod_id"], "line": r["log_line"], "at": r["timestamp"]} for r in reversed(rows)]


def _faultlab_public(rec):
    """A record for the browser: the target parsed, the snapshot left out."""
    return {**{k: v for k, v in rec.items() if k != "snapshot"}, "target": json.loads(rec["target"])}


def _faultlab_teardown(pod_id=None):
    """Delete POD / Full Reset: revert faults while the org is still there.
    Returns (steps, errors) in the shape both callers report."""
    try:
        done, errs = fault_lab.revert_all(pod_id, log_for=_faultlab_log_for)
    except _hostdb.HostDBError as e:
        return [], [f"fault lab: could not list injections: {str(e)[:120]}"]
    steps = [f"fault lab: reverted {len(done)} injection(s)"] if done else []
    return steps, [f"fault lab revert FAILED — {e}" for e in errs]


def _faultlab_sweeper():
    """Auto-revert: put back every injection whose TTL has passed."""
    while True:
        time.sleep(60)
        try:
            fault_lab.revert_all(expired_only=True, log_for=_faultlab_log_for)
        except _hostdb.HostDBError as e:
            print(f"[faultlab] sweeper: {e}", flush=True)


threading.Thread(target=_faultlab_sweeper, daemon=True, name="faultlab-sweeper").start()


@app.route("/api/faultlab/scenarios")
def api_faultlab_scenarios():
    return jsonify({"scenarios": fault_lab.scenario_catalog(),
                    "default_ttl": fault_lab.DEFAULT_TTL_MINUTES})


@app.route("/api/faultlab/targets/<pod_id>")
def api_faultlab_targets(pod_id):
    """Targets in the POD's org, live from Meraki: {"ssid": [...], "leaf": [...]}."""
    try:
        return jsonify({"pod_id": pod_id, "targets": fault_lab.targets_for_pod(pod_id)})
    except fault_lab.FAULT_ERRORS as e:
        return jsonify({"status": "error", "message": str(e)[:300]}), 400


@app.route("/api/faultlab/status/<pod_id>")
def api_faultlab_status(pod_id):
    return jsonify({"pod_id": pod_id,
                    "injections": [_faultlab_public(r) for r in _hostdb.call("faultlab_list", db_path=str(DB_PATH), pod_id=pod_id)],
                    "logs": _faultlab_recent_logs(pod_id, 30)})


@app.route("/api/faultlab/inject/<pod_id>", methods=["POST"])
def api_faultlab_inject(pod_id):
    data = request.get_json(silent=True) or {}
    try:
        ttl = max(1, min(int(data.get("ttl_minutes") or fault_lab.DEFAULT_TTL_MINUTES), 480))
        rec = fault_lab.inject(pod_id, data.get("scenario", ""), data.get("target") or {},
                               ttl, log_fn=_faultlab_log_for(pod_id))
    except fault_lab.FAULT_ERRORS as e:
        log(pod_id, f"[faultlab] inject refused/failed: {str(e)[:200]}")
        return jsonify({"status": "error", "message": str(e)[:300]}), 400
    return jsonify({"status": "ok", "injection": _faultlab_public(rec)})


@app.route("/api/faultlab/revert/<record_id>", methods=["POST"])
def api_faultlab_revert(record_id):
    rec = _hostdb.call("faultlab_get", db_path=str(DB_PATH), record_id=record_id)
    if not rec:
        return jsonify({"status": "error", "message": f"no injection {record_id}"}), 404
    try:
        fault_lab.revert(record_id, log_fn=_faultlab_log_for(rec["pod_id"]))
    except fault_lab.FAULT_ERRORS as e:
        return jsonify({"status": "error", "message": str(e)[:300]}), 400
    return jsonify({"status": "ok"})


@app.route("/api/faultlab/forget/<record_id>", methods=["POST"])
def api_faultlab_forget(record_id):
    """Drop a record without reverting — for a fault whose org no longer exists
    (e.g. after a lab-session reset handed out new orgs)."""
    rec = _hostdb.call("faultlab_get", db_path=str(DB_PATH), record_id=record_id)
    if not rec:
        return jsonify({"status": "error", "message": f"no injection {record_id}"}), 404
    _hostdb.call("faultlab_delete", db_path=str(DB_PATH), record_id=record_id)
    log(rec["pod_id"], f"[faultlab] forgot {rec['scenario']} on {rec['network_name']} "
                       f"(id {record_id}) without reverting")
    return jsonify({"status": "ok"})


@app.route("/api/faultlab/class-status")
def api_faultlab_class_status():
    c = _db()
    try:
        pods = [{"pod_id": r["pod_id"], "pod_number": r["pod_number"] or ""}
                for r in c.execute("SELECT pod_id, pod_number FROM pods ORDER BY pod_id")]
    finally:
        c.close()
    return jsonify({"pods": pods, "busy": _FAULTLAB_CLASS["busy"],
                    "results": _FAULTLAB_CLASS["results"],
                    "injections": [_faultlab_public(r) for r in _hostdb.call("faultlab_list", db_path=str(DB_PATH))],
                    "logs": _faultlab_recent_logs(None, 40)})


@app.route("/api/faultlab/class-targets")
def api_faultlab_class_targets():
    """Every POD's targets, live from its Meraki org, for the class panel's per-POD pickers."""
    c = _db()
    try:
        pods = [{"pod_id": r["pod_id"], "pod_number": r["pod_number"] or ""}
                for r in c.execute("SELECT pod_id, pod_number FROM pods ORDER BY pod_id")]
    finally:
        c.close()
    found = fault_lab.targets_for_pods([p["pod_id"] for p in pods])
    return jsonify({"pods": [{**p, **found.get(p["pod_id"], {})} for p in pods]})


@app.route("/api/faultlab/class-inject", methods=["POST"])
def api_faultlab_class_inject():
    """Inject one scenario on many PODs. Each item names its own targets, picked
    from that POD's org exactly as the per-POD tab does:
    {"scenario", "ttl_minutes", "items": [{"pod_id", "targets": [target, ...]}]}"""
    data = request.get_json(silent=True) or {}
    scenario = data.get("scenario", "")
    items = [i for i in (data.get("items") or []) if i.get("pod_id") and i.get("targets")]
    if scenario not in fault_lab.SCENARIOS or not items:
        return jsonify({"status": "error", "message": "pick a scenario and at least one POD with a target"}), 400
    if _FAULTLAB_CLASS["busy"]:
        return jsonify({"status": "error", "message": "a class-wide run is already in progress"}), 409
    ttl = max(1, min(int(data.get("ttl_minutes") or fault_lab.DEFAULT_TTL_MINUTES), 480))

    def _run():
        _FAULTLAB_CLASS.update(busy=True, results=[])
        try:
            for item in items:
                pod_id, made, errors = item["pod_id"], 0, []
                for target in item["targets"]:
                    try:
                        fault_lab.inject(pod_id, scenario, target, ttl, log_fn=_faultlab_log_for(pod_id))
                        made += 1
                    except fault_lab.FAULT_ERRORS as e:
                        log(pod_id, f"[faultlab] class inject failed: {str(e)[:200]}")
                        errors.append(str(e)[:200])
                _FAULTLAB_CLASS["results"].append({
                    "pod_id": pod_id, "ok": not errors,
                    "message": "; ".join(errors) if errors else f"{made} target(s) faulted"})
        finally:
            _FAULTLAB_CLASS["busy"] = False

    threading.Thread(target=_run, daemon=True, name="faultlab-class").start()
    return jsonify({"status": "ok", "message": f"injecting {scenario} on {len(items)} POD(s)"})


@app.route("/api/faultlab/class-revert", methods=["POST"])
def api_faultlab_class_revert():
    """Revert the selected PODs' faults, or every fault when no PODs are given."""
    pod_ids = (request.get_json(silent=True) or {}).get("pod_ids") or [None]
    done, errors = [], []
    for pod_id in pod_ids:
        d, e = fault_lab.revert_all(pod_id, log_for=_faultlab_log_for)
        done += d
        errors += e
    return jsonify({"status": "error" if errors else "ok", "reverted": len(done), "errors": errors})


# ── Duo Card API ──────────────────────────────────────────────────────────────

@app.route("/api/duo/status/<pod_id>")
def api_duo_status(pod_id):
    """Return Duo card step status for a POD."""
    _ensure_duo_table()
    c = _db()
    rows = c.execute(
        "SELECT step_name, status, result, started_at, completed_at "
        "FROM duo_steps WHERE pod_id=?", (pod_id,)
    ).fetchall()
    c.close()
    steps = {r["step_name"]: dict(r) for r in rows}
    # Detect mode from org_credentials
    mode = "unknown"
    try:
        c2 = _db()
        pod_row = c2.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        if pod_row:
            import re as _re_dm, duo_automation as _da_dm
            m = _re_dm.search(r"pseudoco-(\d+)", pod_row["scc_org"] or "")
            if m:
                oc = c2.execute("SELECT duo_saml_app_ikey, sa_scim_token, authproxy_cfg FROM org_credentials WHERE org_number=?", (m.group(1),)).fetchone()
                if oc:
                    app_ikey  = (oc["duo_saml_app_ikey"] or "").strip()
                    scim_tok  = (oc["sa_scim_token"] or "").strip()
                    ap_cfg    = (oc["authproxy_cfg"] or "")
                    if app_ikey and scim_tok and "[sso]" in ap_cfg:
                        mode = "refresh"
                    elif app_ikey or scim_tok:
                        mode = "partial"
                    else:
                        mode = "full_setup"
        c2.close()
    except Exception:
        pass

    # Duo Admin Panel login details for the proctor.
    #
    # The pod jump hosts are VMs with no TPM, so Windows Hello is unavailable,
    # and Duo Push needs a phone. duo_provision_admin_totp() binds a TOTP
    # hardware token whose secret we hold, which lets us render the current
    # 6-digit code here — the proctor needs no authenticator app at all.
    # Login is: email -> password -> "Hardware token" -> this code.
    login = {}
    try:
        c3 = _db()
        pod_row = c3.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        import re as _re_lg
        m = _re_lg.search(r"pseudoco-(\d+)", (pod_row["scc_org"] or "")) if pod_row else None
        if m:
            oc = c3.execute(
                "SELECT duo_admin_host, duo_admin_email, duo_admin_password, "
                "duo_admin_totp_secret FROM org_credentials WHERE org_number=?",
                (m.group(1),)
            ).fetchone()
            if oc and (oc["duo_admin_email"] or "").strip():
                host = (oc["duo_admin_host"] or "").strip()
                login = {
                    "url":      f"https://{host}" if host else "",
                    "email":    (oc["duo_admin_email"] or "").strip(),
                    "password": (oc["duo_admin_password"] or "").strip(),
                    "code":     "",
                    "expires_in": 0,
                }
                secret = (oc["duo_admin_totp_secret"] or "").strip()
                if secret:
                    import time as _t
                    import duo_automation as _da_totp
                    login["code"] = _da_totp._totp_generate(secret)
                    login["expires_in"] = 30 - (int(_t.time()) % 30)
        c3.close()
    except Exception:
        pass

    return jsonify({"steps": steps, "mode": mode, "login": login})


@app.route("/api/duo/run/<pod_id>", methods=["POST"])
def api_duo_run(pod_id):
    """Start Duo card pipeline in a background thread."""
    import threading, duo_automation as _da_run
    _ensure_duo_table()
    data = request.get_json(silent=True) or {}
    # Accept from_step as a query param too, matching /api/ise/run. Only the body
    # was read here, so POST /api/duo/run/POD-5?from_step=4 silently restarted the
    # card at bootstrap and re-ran ten minutes of already-green steps.
    from_step = int(request.args.get("from_step", data.get("from_step", 0)))

    _dns_preflight(pod_id)
    # Stop here rather than 25 minutes in. skip_preflight=1 overrides, for the
    # case where the operator knows the check is wrong.
    if not (request.args.get("skip_preflight") or data.get("skip_preflight")):
        _pf_d = {}
        _pf_ok, _pf_msg = _preflight_gate(pod_id, ["duo"], detail=_pf_d)
        _preflight_remember(pod_id, _pf_ok, _pf_msg, ["duo"],
                            _pf_d.get("degraded"), _pf_d.get("dash_fail", ""))
        # (skip_preflight is handled by the enclosing `if`, which bypasses the
        #  gate entirely rather than overriding it.)
        if not _pf_ok:
            return jsonify({"status": "error", "message": _pf_msg,
                            "preflight": "blocked"}), 409

    _busy = _card_already_running(pod_id, "duo_steps")
    if _busy:
        return jsonify({"status": "error", "message":
                        f"Duo card is already running on {pod_id} (step {_busy!r}). "
                        f"Wait for it rather than starting a second — Duo runs in "
                        f"this process and two would share a Playwright slot and "
                        f"the same DB."}), 409
    db_path = str(DB_PATH)

    def _run():
        def _log_fn(msg):
            log(pod_id, f"[duo] {msg}")
        try:
            # Same slot + memory admission as run-pod-full: this path used to
            # bypass DUO_MAX_CONCURRENT entirely.
            with _duo_slot(_log_fn):
                ok, result = _da_run.duo_run_card(pod_id, db_path, from_step=from_step, log=_log_fn)
            log(pod_id, f"[duo] {'OK' if ok else 'FAILED'}: {result}")
        except Exception as e:
            log(pod_id, f"[duo] exception: {e}")
        finally:
            # Must be in a finally: an exception here would otherwise leave the
            # POD permanently marked in-flight and refuse every later run.
            _DUO_INFLIGHT.discard(pod_id)

    _DUO_INFLIGHT.add(pod_id)
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "pod_id": pod_id, "from_step": from_step})


@app.route("/api/step-timings")
def api_step_timings():
    """Median duration per step, measured from this deployment's own history.

    Feeds the "time remaining" estimates. Medians (not means) so one pathological
    run — a step that sat waiting on a human, or a stuck browser — does not skew
    the estimate for everyone.

    NOTE two timestamp formats live in this database: pipeline_steps writes
    "YYYY-MM-DD HH:MM:SS" and duo_steps writes "YYYY-MM-DDTHH:MM:SSZ". Parse
    both rather than silently returning nothing.
    """
    import datetime as _dt

    def _parse(t):
        if not t:
            return None
        for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
            try:
                return _dt.datetime.strptime(t, fmt)
            except ValueError:
                continue
        return None

    out = {}
    conn = _db()
    for table, key in (("pipeline_steps", "pipeline"), ("duo_steps", "duo"),
                       ("duo_scc_steps", "duoscc"),
                       ("ise_steps", "ise"), ("scc_checklist", "scc")):
        durs = {}
        try:
            rows = conn.execute(
                f"SELECT step_name, started_at, completed_at FROM {table} "
                f"WHERE started_at IS NOT NULL AND completed_at IS NOT NULL"
            ).fetchall()
        except Exception:
            rows = []
        for r in rows:
            a, b = _parse(r["started_at"]), _parse(r["completed_at"])
            if not a or not b:
                continue
            secs = (b - a).total_seconds()
            # Discard nonsense: clock skew, or a row left open across a restart.
            if secs < 0 or secs > 3600:
                continue
            durs.setdefault(r["step_name"], []).append(secs)
        out[key] = {k: round(sorted(v)[len(v) // 2]) for k, v in durs.items() if v}
    conn.close()
    return jsonify(out)


@app.route("/api/ise/logs/<pod_id>")
def api_ise_logs(pod_id):
    """Incremental ISE-card log lines for the live panel.

    The ISE card's output is spread across several prefixes because the work
    spans the container and two host-side helpers: [ise] itself, plus
    [scc-nav], [cdfmc-nav], [sgt-verify] and [ise-teardown]. Filtering to just
    "[ise]" would hide exactly the parts that fail most often.
    """
    try:
        since = int(request.args.get("since", 0))
    except (TypeError, ValueError):
        since = 0
    try:
        limit = min(int(request.args.get("limit", 400)), 2000)
    except (TypeError, ValueError):
        limit = 400
    conn = _db()
    try:
        rows = conn.execute(
            "SELECT id, log_line, timestamp FROM pipeline_logs "
            "WHERE pod_id=? AND id>? AND ("
            "     log_line LIKE '[ise]%' OR log_line LIKE '[scc-nav]%'"
            "  OR log_line LIKE '[cdfmc-nav]%' OR log_line LIKE '[sgt-verify]%'"
            "  OR log_line LIKE '[ise-teardown]%') "
            "ORDER BY id LIMIT ?",
            (pod_id, since, limit)).fetchall()
        lines = [{"id": r[0], "log_line": r[1], "timestamp": r[2]} for r in rows]
        last_id = lines[-1]["id"] if lines else since
        return jsonify({"lines": lines, "last_id": last_id})
    finally:
        conn.close()


@app.route("/api/duo/logs/<pod_id>")
def api_duo_logs(pod_id):
    """Incremental Duo-card log lines for the live panel.

    Filters to the "[duo]" prefix the card writes, and supports ?since=<id>
    so the UI polls deltas instead of re-fetching the whole pipeline log,
    which grows to thousands of lines over a POD's life.
    """
    try:
        since = int(request.args.get("since", 0))
    except (TypeError, ValueError):
        since = 0
    try:
        limit = min(int(request.args.get("limit", 400)), 2000)
    except (TypeError, ValueError):
        limit = 400
    conn = _db()
    rows = conn.execute(
        "SELECT id, log_line, timestamp FROM pipeline_logs "
        "WHERE pod_id=? AND id>? AND log_line LIKE '[duo]%' "
        "ORDER BY id LIMIT ?",
        (pod_id, since, limit),
    ).fetchall()
    conn.close()
    out = [dict(r) for r in rows]
    return jsonify({"lines": out, "last_id": out[-1]["id"] if out else since})


@app.route("/api/duo/reset/<pod_id>", methods=["POST"])
def api_duo_reset(pod_id):
    """Clear all Duo card step rows for a POD."""
    _ensure_duo_table()
    c = _db()
    c.execute("DELETE FROM duo_steps WHERE pod_id=?", (pod_id,))
    c.commit(); c.close()
    return jsonify({"status": "ok", "message": f"Duo state cleared for {pod_id}"})


# ── DUO-SCC Card API (persistent Duo inside the PseudoCo SCC org; duo_scc.py) ──

_DUO_SCC_INFLIGHT = set()


@app.route("/api/duo-scc/status/<pod_id>")
def api_duo_scc_status(pod_id):
    """DUO-SCC step rows plus which org/POD binding the org keys file records (never the keys)."""
    import duo_scc as _ds
    db_path = str(DB_PATH)
    steps = _ds.get_steps(pod_id, db_path)
    info = {"org": "", "bound_pod": "", "bound_at": "", "keys": False, "duo_conflict": ""}
    try:
        info["org"] = _ds.org_for_pod(pod_id, db_path)
        oc = _ds.load_org(info["org"])
        info.update(keys=True, bound_pod=oc.get("bound_pod", ""), bound_at=oc.get("bound_at", ""),
                    admin_host=oc.get("admin_host", ""))
    except (LookupError, FileNotFoundError, PermissionError, ValueError) as e:
        info["problem"] = str(e)[:200]
    info["duo_conflict"] = _ds.duo_card_conflict(pod_id, db_path)
    import automator_sso as _asso
    info["automator"] = _asso.status()  # org numbers and readiness only, never a key or id
    return jsonify({"steps": steps, "info": info, "order": _ds.DUO_SCC_STEPS,
                    "labels": _ds.DUO_SCC_LABELS, "running": pod_id in _DUO_SCC_INFLIGHT})


@app.route("/api/automator/status")
def api_automator_status():
    """Readiness and org numbers only, never a key, cert or id."""
    import automator_sso as _asso
    return jsonify(_asso.status())


@app.route("/api/automator/import", methods=["POST"])
def api_automator_import():
    """Install an encrypted automator bundle (automator_bundle.py) into this Mac's ~/.one_lab_automator.
    Local browser only: the dashboard listens on the LAN, and this replaces the keys every DUO-SCC run uses.
    The passphrase is never logged or stored."""
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify({"status": "error", "message": "Import the automator bundle from this Mac's own browser "
                        "(http://localhost:5050), not over the network."}), 403
    import automator_bundle as _ab
    f = request.files.get("bundle")
    pw = request.form.get("passphrase", "")
    if not f or not pw:
        return jsonify({"status": "error", "message": "choose the bundle file and type its passphrase"}), 400
    try:
        res = _ab.import_bundle(f.read(_ab.MAX_BUNDLE + 1), pw)
    except _ab.BundleError as e:
        return jsonify({"status": "error", "message": str(e)}), 400
    finally:
        pw = ""
    print(f"[automator] bundle imported: {len(res['orgs'])} orgs, org files "
          f"{','.join(res['org_files']) or 'none'}, written {len(res['written'])}", flush=True)
    return jsonify({"status": "ok", **res})


@app.route("/api/duo-scc/run/<pod_id>", methods=["POST"])
def api_duo_scc_run(pod_id):
    """Bind the POD's PseudoCo org Duo to this POD (background thread, Duo slot)."""
    import threading, duo_scc as _ds
    db_path = str(DB_PATH)
    _ds.ensure_table(db_path)
    data = request.get_json(silent=True) or {}
    try:
        from_step = int(request.args.get("from_step", data.get("from_step", 0)))
    except (TypeError, ValueError):
        from_step = 0
    why = _ds.duo_card_conflict(pod_id, db_path)
    if why:
        return jsonify({"status": "error", "message":
                        f"refused: {why}. Never run duo and DUO-SCC on the same POD."}), 409
    try:  # refuse before a thread starts when the POD or its org keys are missing
        _ds.load_org(_ds.org_for_pod(pod_id, db_path))
    except (LookupError, FileNotFoundError, PermissionError, ValueError) as e:
        return jsonify({"status": "error", "message": f"DUO-SCC not set up for {pod_id}: {e}"}), 409
    busy = _card_already_running(pod_id, "duo_scc_steps")
    if busy or pod_id in _DUO_SCC_INFLIGHT:
        return jsonify({"status": "error", "message":
                        f"DUO-SCC is already running on {pod_id} (step {busy or '?'!r})."}), 409

    def _run():
        def _log_fn(msg):
            log(pod_id, f"[duo-scc] {msg}")
        try:
            with _duo_slot(_log_fn):
                ok, result = _ds.run_card(pod_id, db_path, from_step=from_step, log=_log_fn)
            log(pod_id, f"[duo-scc] {'OK' if ok else 'FAILED'}: {result}")
        except Exception as e:  # thread top level: record it on the card log, never die silently
            log(pod_id, f"[duo-scc] exception: {type(e).__name__}: {e}")
        finally:
            _DUO_SCC_INFLIGHT.discard(pod_id)

    _DUO_SCC_INFLIGHT.add(pod_id)
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "pod_id": pod_id, "from_step": from_step})


@app.route("/api/duo-scc/logs/<pod_id>")
def api_duo_scc_logs(pod_id):
    """Incremental DUO-SCC log lines (?since=<id>)."""
    try:
        since = int(request.args.get("since", 0))
    except (TypeError, ValueError):
        since = 0
    conn = _db()
    try:
        rows = conn.execute(
            "SELECT id, log_line, timestamp FROM pipeline_logs "
            "WHERE pod_id=? AND id>? AND log_line LIKE '[duo-scc]%' ORDER BY id LIMIT 400",
            (pod_id, since)).fetchall()
    finally:
        conn.close()
    out = [dict(r) for r in rows]
    return jsonify({"lines": out, "last_id": out[-1]["id"] if out else since})


@app.route("/api/duo-scc/reset/<pod_id>", methods=["POST"])
def api_duo_scc_reset(pod_id):
    """Clear DUO-SCC step rows for a POD. The Duo org, its AD connection and the binding stay."""
    import duo_scc as _ds
    if pod_id in _DUO_SCC_INFLIGHT:
        return jsonify({"status": "error", "message": "DUO-SCC is running; wait for it"}), 409
    _ds.reset_steps(pod_id, str(DB_PATH))
    return jsonify({"status": "ok", "message": f"DUO-SCC steps cleared for {pod_id}"})


# ── ISE Integration Card API ──────────────────────────────────────────────────

@app.route("/api/ise/status/<pod_id>")
def api_ise_status(pod_id):
    """Return ISE card step status for a POD."""
    _ensure_ise_table()
    c = _db()
    rows = c.execute(
        "SELECT step_name, status, result, started_at, completed_at "
        "FROM ise_steps WHERE pod_id=?", (pod_id,)
    ).fetchall()
    c.close()
    steps = {r["step_name"]: dict(r) for r in rows}
    return jsonify({"steps": steps})


@app.route("/api/ise/run/<pod_id>", methods=["POST"])
def api_ise_run(pod_id):
    """Start ISE integration card via docker run inside the VPN network namespace."""
    import threading
    _ensure_ise_table()
    data = request.get_json(silent=True) or {}
    from_step = int(request.args.get("from_step", data.get("from_step", 0)))

    _dns_preflight(pod_id)
    if not (request.args.get("skip_preflight") or data.get("skip_preflight")):
        _pf_d = {}
        _pf_ok, _pf_msg = _preflight_gate(pod_id, ["ise"], detail=_pf_d)
        _preflight_remember(pod_id, _pf_ok, _pf_msg, ["ise"],
                            _pf_d.get("degraded"), _pf_d.get("dash_fail", ""))
        # (skip_preflight is handled by the enclosing `if`, which bypasses the
        #  gate entirely rather than overriding it.)
        if not _pf_ok:
            return jsonify({"status": "error", "message": _pf_msg,
                            "preflight": "blocked"}), 409

    _busy = _card_already_running(pod_id, "ise_steps")
    if _busy:
        return jsonify({"status": "error", "message":
                        f"ISE card is already running on {pod_id} (step {_busy!r}). "
                        f"Wait for it or stop its container first — two cards on one "
                        f"POD fight over ISE sessions and corrupted the DB once."}), 409

    # Verify VPN container is running
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    # Immediately mark the first step as running so the dashboard reflects the
    # true state before the container starts (~3-5s lag).
    # IMPORTANT: only touch rows that are NOT already completed/skipped — never
    # reset a completed step, as that allows a duplicate run to re-enter it.
    try:
        from ise_integrations import ISE_STEPS
        _c = _db()
        _now = __import__("datetime").datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        # from_step is a 0-indexed offset into ISE_STEPS, matching ise_run_card's
        # own `if i < from_step: continue`. This used to subtract 1, so the
        # dashboard marked step N-1 'running' while the container started at
        # step N — leaving an orphaned 'running' row that _clear_stuck_running
        # later relabelled "container exited unexpectedly" for a step that had
        # never run at all.
        _start_idx = max(0, from_step)
        for _i, _s in enumerate(ISE_STEPS):
            if _i < _start_idx:
                continue
            _status = "running" if _i == _start_idx else "pending"
            # Only INSERT new rows or update rows that are pending/failed/running.
            # Never overwrite completed or skipped rows.
            _c.execute("""
                INSERT INTO ise_steps (pod_id, step_name, status, result, started_at, completed_at)
                VALUES (?,?,?,?,?,NULL)
                ON CONFLICT(pod_id, step_name) DO UPDATE SET
                    status=excluded.status,
                    started_at=CASE WHEN excluded.status='running' THEN excluded.started_at ELSE started_at END,
                    completed_at=NULL
                WHERE ise_steps.status NOT IN ('completed', 'skipped', 'running')
                  -- 'running' added: without it a second seeding pass
                  -- (a re-run launched while a step is live) knocks the
                  -- active step back to 'pending' and the card looks idle
            """, (pod_id, _s, _status, "", _now if _status == "running" else ""))
        _c.commit(); _c.close()
    except Exception as _pre_err:
        log(pod_id, f"[ise] pre-run step init warning: {_pre_err}")

    # ISE steps run inside the image, so a stale image silently ignores every
    # source change. Surface it in this POD's log before the run starts.
    _warn_if_image_stale(pod_id)

    def _run():
        proc = subprocess.Popen([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
            # by name: values come from this process (loaded from .env at
            # startup), for the ise_meraki_integration step
            "-e", "MERAKI_API_KEY", "-e", "LAB_PASS",
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest", "-u", "-c",
            f"import sys; sys.path.insert(0,'/pipeline'); "
            f"from ise_integrations import ise_run_card, ise_ensure_table; "
            f"ise_ensure_table('/pipeline/host-data/pod_state.db'); "
            f"ok, r = ise_run_card('{pod_id}', '/pipeline/host-data/pod_state.db', "
            f"    log=print, from_step={from_step}); "
            f"print(('OK' if ok else 'FAIL') + ': ' + str(r))"
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(pod_id, f"[ise] {line}")

        proc.wait()
        _clear_stuck_running(pod_id, "ise_steps")
        log(pod_id, f"[ise] container exited (rc={proc.returncode})")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "pod_id": pod_id, "from_step": from_step})


@app.route("/api/ise/reset/<pod_id>", methods=["POST"])
def api_ise_reset(pod_id):
    """Clear all ISE card step rows for a POD.

    Dashboard state only — this does NOT remove anything from ISE, SCC or
    cdFMC. Use /api/ise/teardown for that.
    """
    _ensure_ise_table()
    c = _db()
    c.execute("DELETE FROM ise_steps WHERE pod_id=?", (pod_id,))
    c.commit(); c.close()
    return jsonify({"status": "ok",
                    "message": f"ISE dashboard state cleared for {pod_id} "
                               f"(integrations in ISE/SCC are untouched)"})


def _host_scc_storage(pod_id: str, log_fn) -> tuple:
    """Open SCC on the host (_host_scc_open: automator first, then iDAC) and hand back
    (storage_state, enterprise_id), so async Playwright code (ise_integrations) can reuse the session."""
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True)
        try:
            ctx, _page, eid = _host_scc_open(b, pod_id, log_fn)
            state = ctx.storage_state()
            ctx.close()
        finally:
            b.close()
    return state, eid


def _host_scc_delete_ise(pod_id: str, log_fn, count_only: bool = False) -> tuple:
    """SCC half of the ISE teardown, on the host: delete every ISE/pxGrid integration row
    (ise_integrations._scc_delete_ise_integrations, unchanged) in a context seeded from the host SCC session."""
    import asyncio
    import ise_integrations as _ii
    state, eid = _host_scc_storage(pod_id, log_fn)

    async def _go():
        from playwright.async_api import async_playwright
        async with async_playwright() as pw:
            b = await pw.chromium.launch(headless=True)
            try:
                c = await b.new_context(storage_state=state, viewport={"width": 1920, "height": 1080})
                pg = await c.new_page()
                pg.set_default_timeout(30_000)
                if count_only:
                    n = await _ii._scc_count_ise_integrations(pg, eid)
                    return True, f"SCC: {n} ISE row(s) present"
                return await _ii._scc_delete_ise_integrations(pg, eid, log_fn)
            finally:
                await b.close()
    return asyncio.run(_go())


@app.route("/api/ise/teardown/<pod_id>", methods=["POST"])
def api_ise_teardown(pod_id):
    """Actually remove the ISE integrations, for a clean-org re-test.

    Runs inside the VPN network namespace: ISE is only reachable from there,
    and the container can reach SCC too via a fresh iDAC login, so the whole
    teardown is one process rather than a host round-trip.
    """
    import threading
    _ensure_ise_table()

    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error",
                        "message": f"VPN container vpn-{pod_id} is not running"}), 400

    _warn_if_image_stale(pod_id)

    import automator_mode as _am
    _mode = _am.for_pod(pod_id, str(DB_PATH))

    def _run():
        proc = subprocess.Popen([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            *(["-e", "ISE_TEARDOWN_SCC_ON_HOST=1"] if _mode else []),
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest", "-u", "-c",
            f"import sys; sys.path.insert(0,'/pipeline'); "
            f"from ise_integrations import ise_teardown; "
            f"ok, r = ise_teardown('{pod_id}', '/pipeline/host-data/pod_state.db', log=print); "
            f"print(('OK' if ok else 'FAIL') + ': ' + str(r))"
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(pod_id, f"[ise-teardown] {line}")
        proc.wait()
        log(pod_id, f"[ise-teardown] container exited (rc={proc.returncode})")
        if _mode:
            _tl = lambda m: log(pod_id, f"[ise-teardown] {m}")
            try:
                ok, msg = _host_scc_delete_ise(pod_id, _tl)
            except Exception as e:   # Playwright/SCC failures take many shapes; reported, never swallowed
                ok, msg = False, f"SCC: host delete failed: {type(e).__name__}: {str(e)[:200]}"
            _tl(f"{'OK' if ok else 'FAIL'}: {msg}")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "pod_id": pod_id})


@app.route("/api/ise/reactivate/<pod_id>", methods=["POST"])
def api_ise_reactivate(pod_id):
    """Run ONLY the ISE→SCC deactivate+reactivate step (step 3) independently.

    Resets step 3 to pending so the skip-check doesn't skip it, then launches
    ise_run_card with from_step=2 inside the VPN network namespace.
    """
    import threading
    _ensure_ise_table()

    # Reset step 3 to pending so the skip check runs it
    c = _db()
    c.execute(
        "UPDATE ise_steps SET status='pending', result='', started_at=NULL, completed_at=NULL "
        "WHERE pod_id=? AND step_name='ise_scc_deactivate_reactivate'",
        (pod_id,)
    )
    c.commit(); c.close()

    # Verify VPN container is running
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    # ISE steps run inside the image, so a stale image silently ignores every
    # source change. Surface it in this POD's log before the run starts.
    _warn_if_image_stale(pod_id)

    def _run():
        proc = subprocess.Popen([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
            # by name: values come from this process (loaded from .env at
            # startup), for the ise_meraki_integration step
            "-e", "MERAKI_API_KEY", "-e", "LAB_PASS",
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest", "-u", "-c",
            f"import sys; sys.path.insert(0,'/pipeline'); "
            f"from ise_integrations import ise_run_card, ise_ensure_table; "
            f"ise_ensure_table('/pipeline/host-data/pod_state.db'); "
            f"ok, r = ise_run_card('{pod_id}', '/pipeline/host-data/pod_state.db', "
            f"    log=print, from_step=2); "
            f"print(('OK' if ok else 'FAIL') + ': ' + str(r))"
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(pod_id, f"[ise] {line}")

        proc.wait()
        _clear_stuck_running(pod_id, "ise_steps")
        log(pod_id, f"[ise] container exited (rc={proc.returncode})")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "pod_id": pod_id, "step": "ise_scc_deactivate_reactivate"})


def _idac_child_reason(proc) -> str:
    """Why did the containerised iDAC-URL read come back empty?

    read_idac_url_from_session distinguishes jump host unreachable, log file
    missing, log present but no match, and read failed after retries — but it
    reports that through its `log` callback, and only URL-looking lines were
    ever parsed out of the child's stdout. So every cause read as "no iDAC URL
    in the jump host session log", which on 2026-09-01 hid WinRM simply being
    off and sent an hour into a non-existent design gap.
    """
    if proc is None:
        return "no result from the reader"
    lines = [ln.split("IDAC-LOG:", 1)[1].strip()
             for ln in (proc.stdout or "").splitlines() if "IDAC-LOG:" in ln]
    if lines:
        return "; ".join(lines[-2:])
    err = (proc.stderr or "").strip().splitlines()
    if err:
        return f"reader stderr: {err[-1][:160]}"
    if getattr(proc, "returncode", 0) != 0:
        return f"reader exited rc={proc.returncode} with no diagnostic"
    return "reader produced no diagnostic"


def _scc_has_own_ise_row(page_text: str, pod_id: str) -> bool:
    """True if SCC's integrations page lists THIS POD's ISE integration.

    Our rows are named ISE-POD-<pod_id>-<n> (e.g. ISE-POD-POD-3-6175). Orgs are
    reused across lab sessions, so another POD's row can sit in this org; and
    the digit guard keeps POD-1 from matching POD-12's row.
    """
    import re as _re
    pat = r"\bise-pod-" + _re.escape(pod_id.lower()) + r"-\d+\b"
    return bool(_re.search(pat, (page_text or "").lower()))


def _scc_ise_row_count(page) -> int:
    """Rows in SCC's Active Integrations table that are ISE integrations.

    Names are not reliable (one was "PseudoCo-510-SCC"), so match the type
    column text or a whole-word ISE — never the bare letters, which "Enterprise"
    contains.
    """
    try:
        return page.evaluate(r"""() => Array.from(document.querySelectorAll('tr'))
            .filter(r => /Identity Service|\bISE\b/.test(r.innerText || '')).length""")
    except Exception as e:  # a navigating page reads as zero, and says so
        print(f"[scc-nav] ISE row count failed: {e}")
        return 0


def _scc_live_enterprise_id(page, tries: int = 10) -> str:
    """The enterprise id the SCC page is showing (localStorage, else the URL), "" if unreadable.
    SCC keeps navigating after landing, so a read can hit a destroyed context: retry."""
    for _ in range(tries):
        try:
            page.wait_for_load_state("load", timeout=30000)
            r = page.evaluate("() => [localStorage.getItem('enterpriseId') || '', location.href]")
            m = re.search(r"enterpriseId=([0-9a-fA-F-]{36})", r[1] or "")
            v = (r[0] or "").strip() or (m.group(1) if m else "")
            if v:
                return v
        except Exception as _e:   # navigation in progress; Playwright raises its own Error type
            if "context was destroyed" not in str(_e) and "navigat" not in str(_e):
                raise
        page.wait_for_timeout(2000)
    return ""


def _host_scc_open_automator(browser, mode, log_fn) -> tuple:
    """SCC as the automator (Cloud Control SAML -> Security), for a POD in automator mode.

    Returns (context, page, enterprise_id) like _host_scc_open. Raises on any failure, including a page that names
    a different PseudoCo org: the caller then falls back to iDAC. No iDAC URL is read or stored here."""
    import duo_scc as _ds
    ctx = browser.new_context(viewport={"width": 1920, "height": 1080})
    try:
        page, eid = _ds.enter_scc(ctx, mode.org, mode.oc(), lambda m: log_fn(f"[scc-nav] {m}"))
        page.set_default_timeout(30000)
        names = set(re.findall(r"PseudoCo-(\d+)", page.inner_text("body") or ""))
        if names and mode.org not in names:
            raise RuntimeError(f"SCC names PseudoCo-{'/'.join(sorted(names))}, not PseudoCo-{mode.org}")
        # The landing page rarely names its org, so the enterprise id SCC is actually showing is the check:
        # the automator is admin in every One Lab org, and the SCC reset deletes things.
        live = _scc_live_enterprise_id(page)
        if not live:
            raise RuntimeError("could not read the enterprise id SCC opened")
        if eid and live != eid:
            raise RuntimeError(f"SCC opened enterprise {live[:8]}…, PseudoCo-{mode.org} is {eid[:8]}…")
        if not eid:
            log_fn(f"[scc-nav] no SCC enterprise id on file for PseudoCo-{mode.org}; using the one SCC opened")
        eid = live
        log_fn(f"[scc-nav] SCC open as the automator for PseudoCo-{mode.org} (no iDAC)")
        return ctx, page, eid
    except BaseException:
        try:
            ctx.close()
        except Exception as _ce:   # the context may already be gone with the browser
            log_fn(f"[scc-nav] closing the automator context failed: {type(_ce).__name__}")
        raise


def _host_scc_open(browser, pod_id: str, log_fn, session_path: str = "") -> tuple:
    """Open an authenticated SCC session on the host. Returns (context, page, enterprise_id).

    Prefers a live iDAC SAML auto-login over the stored session file.

    The stored sessions (data/scc_session_<POD>.json) expire in about 12 hours
    and had to be refreshed by hand with refresh_scc_sessions.py. In practice
    they went stale and every SCC-dependent ISE step failed with
    "No SCC session file for <pod>" — three of the five steps on the card, all
    from one missing file. The iDAC URL is per-org, long-lived and already
    stored in org_credentials, and replaying it is read-only (only idac_sdk
    reprovisions), so a fresh session can be minted on demand instead.

    A fresh login also sidesteps the original reason this work was pushed to the
    host at all: Okta *silent renew* is what the VPN breaks, and a first-time
    SAML login never performs one.

    Raises RuntimeError if no session can be established — an unusable session
    must not be returned as if it were fine.
    """
    # One Lab orgs: the automator signs in through Cloud Control, no iDAC URL and no jump-host read
    # (one_lab_proctor/PLAN_AUTOMATOR_ALL_CARDS.md step 3a). Any failure falls back to the iDAC path below.
    import automator_mode as _am
    _mode = _am.for_pod(pod_id, str(DB_PATH), log=log_fn)
    if _mode:
        try:
            return _host_scc_open_automator(browser, _mode, log_fn)
        except Exception as _ae:
            log_fn(f"[scc-nav] automator sign-in failed ({type(_ae).__name__}: {str(_ae)[:160]}) "
                   f"— falling back to iDAC")

    import re as _re

    idac = ""
    try:
        _c = _db()
        _c.row_factory = sqlite3.Row
        _pod = _c.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        _m = _re.search(r"pseudoco-(\d+)", ((_pod["scc_org"] if _pod else "") or ""))
        if _m:
            _row = _c.execute("SELECT idac_url FROM org_credentials WHERE org_number=?",
                              (_m.group(1),)).fetchone()
            idac = ((_row["idac_url"] if _row else "") or "").strip()
        _c.close()
    except sqlite3.Error as _e:
        # Only DB trouble is tolerated here — a programming error must surface
        # rather than be reported as "no idac_url" and silently degrade to the
        # stale-file path.
        log_fn(f"[scc-nav] could not read idac_url for {pod_id}: {_e}")

    # ALWAYS re-read the session log — do not trust a stored URL.
    #
    # The iDAC URL is scoped to the dCloud SESSION but we key it by ORG, so a
    # session reset leaves a stale URL behind. A stale URL does not necessarily
    # FAIL: it can succeed against the WRONG org and silently configure another
    # tenant. Org 533's stored URL resolved to org 506 exactly that way.
    #
    # session_id cannot be used to detect staleness either — POD-5 carries the
    # same session_id (1353154) that POD-18 had before it was deleted.
    #
    # The log lives on the jump host, reachable only from the pod's VPN
    # namespace, hence the short-lived container. Read-only; nothing is minted.
    # This must happen HERE rather than in the orchestrator: the SCC reset is
    # pipeline step 21, before any optional card, and its browser half cannot
    # authenticate without a URL (POD-18 failed that way three times).
    if True:
        log_fn(f"[scc-nav] reading {pod_id}'s iDAC URL from the jump host session log"
               + ("" if idac else " (none stored yet)"))
        try:
            _r = subprocess.run([
                "docker", "run", "--rm",
                "--network", f"container:vpn-{pod_id}",
                "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
                "--entrypoint", "python3",
                "pod-automator:latest", "-u", "-c",
                "import sys; sys.path.insert(0,'/pipeline'); "
                "import duo_automation as d; "
                # Pass a log through. Without it read_idac_url_from_session's
                # _log defaults to a no-op, so the ONE thing that tells us why
                # the read failed was thrown away inside the container.
                "print(d.read_idac_url_from_session("
                f"'{pod_id}', log=lambda m: print('IDAC-LOG:', m)) or '')",
            ], capture_output=True, text=True, timeout=180)
            _found = ""
            for _line in (_r.stdout or "").splitlines():
                if _line.strip().startswith("https://idac.cat-dcloud.com"):
                    _found = _line.strip()
                    break
            if _found:
                # Deliberately NOT stored yet. The org number here comes from
                # pods.scc_org, which holds the cdFMC host — and that is not
                # always the SCC org: POD-17's cdFMC is org 517 while its iDAC
                # resolves to enterprise 73840d7e, which is org 502. Storing on
                # the way in filed the URL under the wrong org. The enterprise
                # id returned by the login is authoritative, so the write happens
                # after the session opens, below.
                if idac and _found != idac:
                    log_fn("[scc-nav] session log URL differs from the stored one "
                           "— the stored URL was stale, using the session's")
                idac = _found
                log_fn("[scc-nav] read the session iDAC URL from the jump host")
            elif idac:
                log_fn("[scc-nav] could not read the session log — falling back "
                       "to the stored URL (it may be stale): "
                       f"{_idac_child_reason(_r)}")
            else:
                # Say WHY, not just "no URL". read_idac_url_from_session already
                # distinguishes jump-host-unreachable / file-missing / no-match,
                # but only URL lines were parsed out of the child's stdout, so
                # every cause collapsed into one misleading message. On
                # 2026-09-01 step 21 logged "no iDAC URL in the jump host session
                # log" for both PODs when the real cause was WinRM not yet being
                # enabled — the identical code read the URL fine 15 minutes later
                # once it was. That cost an hour chasing a design gap that did
                # not exist, and it silently skipped the browser half of the SCC
                # reset, which left stale SSO config behind and failed sso_saml
                # on both PODs four steps later.
                log_fn("[scc-nav] no iDAC URL obtained — the browser half of the "
                       f"SCC reset will be skipped. Cause: {_idac_child_reason(_r)}")
        except Exception as _e:
            log_fn(f"[scc-nav] could not read the session log: "
                   f"{type(_e).__name__}: {_e}")

    if idac:
        ctx = browser.new_context(viewport={"width": 1920, "height": 1080})
        try:
            import duo_automation as _da
            # _scc_open_session LOADS a stored URL, which is read-only. It must
            # never be handed a path that MINTS one: idac_sdk reprovisions the
            # pod's entire identity — a new Duo org AND a new SCC org AND a new
            # Meraki org (see duo_automation.py, fetch_idac_url_from_dcloud).
            # Minting here would rotate the org out from under the very reset
            # that is cleaning it, and the damage would be silent.
            page, eid = _da._scc_open_session(ctx, idac,
                                              log=lambda m: log_fn(f"[scc-nav] {m}"))
            page.set_default_timeout(30000)

            # Now we know which org this URL really belongs to. Key it by the
            # enterprise id, not by the org parsed out of the cdFMC host.
            try:
                _c3 = _db()
                _c3.row_factory = sqlite3.Row
                _own = _c3.execute(
                    "SELECT org_number, idac_url FROM org_credentials WHERE scc_org_uuid=?",
                    (eid,)).fetchone()

                # SELF-CORRECT a stale scc_org_uuid.
                #
                # When no row carries this enterprise id the old code silently did
                # nothing, so the mismatch survived every session. Org 507 held
                # 6918f5f3 while POD-24's session was really enterprise 1a385f37;
                # the URL was never filed, and reading "enterpriseId unchanged"
                # as a failed org switch sent me chasing a wrong-tenant incident
                # that was not happening.
                #
                # Do NOT fall back to the org parsed from pods.scc_org: that is
                # the cdFMC host and it genuinely disagrees sometimes (POD-17's
                # cdFMC is org 517 while its iDAC resolves to org 502), so
                # trusting it would file the URL against the wrong org — the very
                # bug the enterprise-id keying exists to prevent.
                #
                # Ask SCC instead. The org picker renders the name, and the org
                # number is in it ("PseudoCo-507"), which ties this enterprise id
                # to an org number authoritatively.
                if not _own:
                    _name_org = ""
                    try:
                        _txt = page.inner_text("body")
                        _mm = re.findall(r"PseudoCo-(\d+)", _txt or "")
                        if _mm and len(set(_mm)) == 1:
                            _name_org = _mm[0]
                    except Exception as _ne:
                        log_fn(f"[scc-nav] could not read the org name: {_ne}")
                    if _name_org:
                        _clash = _c3.execute(
                            "SELECT org_number FROM org_credentials "
                            "WHERE scc_org_uuid=? AND org_number<>?",
                            (eid, _name_org)).fetchone()
                        if _clash:
                            log_fn(f"[scc-nav] enterprise {eid[:8]}… is already filed "
                                   f"against org {_clash['org_number']} — not "
                                   f"reassigning it to {_name_org}")
                        else:
                            _c3.execute(
                                "INSERT INTO org_credentials (org_number, scc_org_uuid) "
                                "VALUES (?,?) ON CONFLICT(org_number) DO UPDATE SET "
                                "scc_org_uuid=excluded.scc_org_uuid, "
                                "updated_at=datetime('now')", (_name_org, eid))
                            _c3.commit()
                            log_fn(f"[scc-nav] corrected org {_name_org}'s enterprise id "
                                   f"to {eid[:8]}… (SCC reports this session as "
                                   f"PseudoCo-{_name_org})")
                            _own = _c3.execute(
                                "SELECT org_number, idac_url FROM org_credentials "
                                "WHERE scc_org_uuid=?", (eid,)).fetchone()
                    else:
                        log_fn(f"[scc-nav] enterprise {eid[:8]}… matches no org and the "
                               f"page does not name exactly one PseudoCo org — leaving "
                               f"the iDAC URL unfiled rather than guessing")
                if _own and (_own["idac_url"] or "").strip() != idac:
                    _c3.execute("UPDATE org_credentials SET idac_url=? WHERE org_number=?",
                                (idac, _own["org_number"]))
                    # Drop the same URL from any OTHER org. A URL can end up
                    # filed against the wrong org (org 533 held one that resolved
                    # to org 506), and correcting the right org would otherwise
                    # leave that wrong pointer in place for the next run to find.
                    _stray = _c3.execute(
                        "SELECT org_number FROM org_credentials "
                        "WHERE idac_url=? AND org_number<>?",
                        (idac, _own["org_number"])).fetchall()
                    if _stray:
                        _c3.execute(
                            "UPDATE org_credentials SET idac_url='' "
                            "WHERE idac_url=? AND org_number<>?",
                            (idac, _own["org_number"]))
                        log_fn(f"[scc-nav] cleared the same URL from org(s) "
                               f"{', '.join(str(r[0]) for r in _stray)} — it belongs "
                               f"to org {_own['org_number']}")
                    _c3.commit()
                    log_fn(f"[scc-nav] stored the session iDAC URL for org "
                           f"{_own['org_number']} (enterprise {eid[:8]}...)")
                _c3.close()
            except sqlite3.Error as _se:
                log_fn(f"[scc-nav] could not record the iDAC URL: {_se}")

            return ctx, page, eid
        except Exception as _e:
            try:
                ctx.close()
            except Exception:
                pass
            log_fn(f"[scc-nav] iDAC login failed ({_e}) — falling back to stored session")
    else:
        log_fn(f"[scc-nav] no idac_url stored for {pod_id} — using stored session file")

    # Fallback: the pre-existing stored-session path.
    if not session_path or not Path(session_path).exists():
        raise RuntimeError(
            f"no SCC session for {pod_id}: iDAC login unavailable and "
            f"{Path(session_path).name if session_path else 'no session file'} not present")

    _sd = json.loads(Path(session_path).read_text())
    if isinstance(_sd, dict) and "cookies" in _sd:
        log_fn(f"[scc-nav] storage_state: {len(_sd.get('cookies', []))} cookies, "
               f"{len(_sd.get('origins', []))} origins")
        ctx = browser.new_context(storage_state=_sd,
                                  viewport={"width": 1920, "height": 1080})
    else:
        log_fn("[scc-nav] legacy cookie session")
        ctx = browser.new_context(viewport={"width": 1920, "height": 1080})
        ctx.add_cookies(_sd)

    eid = ""
    for _o in (_sd.get("origins", []) if isinstance(_sd, dict) else []):
        for _it in _o.get("localStorage", []):
            if _it.get("name") == "enterpriseId":
                eid = _it["value"]
                break
    page = ctx.new_page()
    page.set_default_timeout(30000)
    page.goto(f"https://security.cisco.com/dashboard?enterpriseId={eid}"
              if eid else "https://security.cisco.com/dashboard",
              wait_until="domcontentloaded", timeout=60000)
    page.wait_for_timeout(2000)
    return ctx, page, eid


def _host_scc_integrate(pod_id: str, otp_token: str, session_path: str, log_fn) -> tuple:
    """Run SCC Platform Integrations on the HOST (not Docker).
    Docker routes all traffic through OpenConnect VPN which breaks Okta silent-renew.
    The session comes from _host_scc_open() — a fresh iDAC login by preference.
    Called by /api/ise/scc-complete which the Docker ISE container POSTs to.
    """
    import time as _time
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            scc_ctx, page, _eid = _host_scc_open(browser, pod_id, log_fn, session_path)

            # Intercept SCC API responses so we can detect OTP rejection (400)
            # without relying on page-content heuristics. Attached after the
            # session is open; the /v1/ise POST happens later in this function.
            _scc_api_resp: dict = {}
            def _on_scc_response(resp) -> None:
                if "/v1/ise" in resp.url and resp.request.method == "POST":
                    _scc_api_resp["status"] = resp.status
                    try:
                        _scc_api_resp["body"] = resp.text()
                    except Exception:
                        pass
            page.on("response", _on_scc_response)
            log_fn("[scc-nav] SCC session ready")

            # /login/callback is the OAuth2 callback URL — the SPA is processing a
            # silent token renewal, not a login failure. Wait up to 20s for it to
            # complete and land on the actual dashboard.
            _wait = 0
            while _wait < 20 and "login/callback" in page.url.lower():
                page.wait_for_timeout(2000)
                _wait += 2
                log_fn(f"[scc-nav] Waiting for OAuth callback to complete ({_wait}s)... {page.url[:60]}")

            # Only fail if still stuck on Okta sign-on (truly expired session)
            if "sign-on" in page.url.lower() and "security.cisco.com" not in page.url.lower():
                return False, f"SCC session could not be established — check that this POD's org has an idac_url set in Org Credentials (URL: {page.url})"
            if "login" in page.url.lower() and "/login/callback" not in page.url.lower():
                return False, f"SCC session could not be established — check that this POD's org has an idac_url set in Org Credentials (URL: {page.url})"
            log_fn(f"[scc-nav] On dashboard: {page.url[:70]}")

            # Wait for SPA to fully render (sidebar needs time after OAuth callback)
            try:
                page.wait_for_load_state("networkidle", timeout=15000)
            except Exception:
                pass
            page.wait_for_timeout(3000)

            # Dump ALL nav links (including those below fold) for debugging
            try:
                _nav_links = page.evaluate("""() => {
                    return Array.from(document.querySelectorAll('a, [role="link"]'))
                        .map(a => ({href: a.href || '', text: (a.textContent || '').trim().slice(0, 60)}))
                        .filter(a => a.href || a.text)
                        .slice(0, 50);
                }""")
                log_fn("[scc-nav] ALL links: " +
                       " | ".join(f"{l['text']!r}" for l in _nav_links if l['text'])[:300])
                page.screenshot(path=str(DATA_DIR / "data" / f"scc_dashboard_{pod_id}.png"))
            except Exception as _de:
                log_fn(f"[scc-nav] link dump failed: {_de}")

            # Dismiss org picker
            try:
                cont = page.locator('button:has-text("Continue")').first
                cont.wait_for(state="visible", timeout=6000)
                cont.click()
                log_fn("[scc-nav] Dismissed org picker")
                page.wait_for_load_state("domcontentloaded", timeout=15000)
                page.wait_for_timeout(2000)
            except Exception:
                pass

            # ── Navigate via Platform Management → Integrations in sidebar ─────────
            # The direct /ise-integration URL renders a blank SPA page (content area
            # never mounts). Navigate through the sidebar instead:
            # Platform Management → Integrations → My Integrations → ISE form
            _nav_clicked = False

            # Wait for the sidebar to actually PAINT before looking in it.
            #
            # This used to click roughly 6s after landing on /dashboard, and the
            # SCC shell renders its nav well after that: the failure screenshot
            # showed the sidebar as grey skeleton placeholders, with the whole
            # page holding exactly one link ("Security Cloud Control"). The step
            # then reported "Could not find Platform Management in SCC sidebar",
            # which reads like a renamed or missing menu item rather than a page
            # that had not drawn yet. Same trap as the cdFMC Platform Settings
            # control, and the same fix: poll for the real thing.
            _HAS_PM = """() => Array.from(document.querySelectorAll(
                    'a,button,[role="link"],[role="button"],li'))
                .some(e => e.getClientRects().length &&
                           (e.textContent || '').trim().includes('Platform Management'))"""
            if not wait_for(page, "Platform Management",
                            lambda: page.evaluate(_HAS_PM),
                            timeout=120, log=lambda m: log_fn(f"[scc-nav] {m}")):
                try:
                    page.screenshot(path=str(DATA_DIR / "data" / f"scc_pm_fail_{pod_id}.png"))
                except Exception:
                    pass
                _msg = absent_message("Platform Management", page,
                                      extra=f"see scc_pm_fail_{pod_id}.png")
                log_fn(f"[scc-nav] WARN: {_msg}")
                return False, _msg

            # Step 1: Click Platform Management in sidebar to expand it
            log_fn("[scc-nav] Clicking Platform Management in sidebar")
            _pm_clicked = False
            for _pm_sel in [
                'a:has-text("Platform Management")',
                'button:has-text("Platform Management")',
                'li:has-text("Platform Management") a',
                'li:has-text("Platform Management") button',
            ]:
                try:
                    el = page.locator(_pm_sel).first
                    if el.is_visible(timeout=5000):
                        el.click()
                        page.wait_for_timeout(2000)
                        log_fn(f"[scc-nav] Clicked Platform Management via {_pm_sel!r}")
                        _pm_clicked = True
                        break
                except Exception:
                    continue

            if not _pm_clicked:
                try:
                    page.screenshot(path=str(DATA_DIR / "data" / f"scc_pm_fail_{pod_id}.png"))
                    log_fn("[scc-nav] WARN: Platform Management is on the page but no "
                           "selector could click it — saved scc_pm_fail screenshot")
                except Exception:
                    pass
                return False, ("Platform Management rendered but none of the "
                               "selectors could click it — check scc_pm_fail screenshot")

            # Step 2: Click Integrations in the expanded submenu
            page.wait_for_timeout(1000)
            _int_clicked = False
            for _int_sel in [
                'a:has-text("Integrations"):not(:has-text("Platform"))',
                'li:has-text("Integrations") > a',
                'a[href*="integrations"]',
                'a:has-text("Integrations")',
            ]:
                try:
                    el = page.locator(_int_sel).first
                    if el.is_visible(timeout=5000):
                        el.click()
                        page.wait_for_load_state("domcontentloaded", timeout=20000)
                        page.wait_for_timeout(3000)
                        log_fn(f"[scc-nav] Clicked Integrations via {_int_sel!r} → {page.url[:80]}")
                        _int_clicked = True
                        break
                except Exception:
                    continue

            if not _int_clicked:
                try:
                    page.screenshot(path=str(DATA_DIR / "data" / f"scc_int_fail_{pod_id}.png"))
                    log_fn("[scc-nav] WARN: Integrations link not found — saved scc_int_fail screenshot")
                except Exception:
                    pass
                return False, "Could not navigate to Integrations under Platform Management — check scc_int_fail screenshot"

            log_fn(f"[scc-nav] Integrations page URL: {page.url[:80]}")
            try:
                page.screenshot(path=str(DATA_DIR / "data" / f"scc_int_page_{pod_id}.png"))
            except Exception:
                pass

            # Step 3: Click My Integrations tab if present
            page.wait_for_timeout(1000)
            for _tab_sel in [
                'button:has-text("My Integrations")',
                'a:has-text("My Integrations")',
                '[role="tab"]:has-text("My Integrations")',
            ]:
                try:
                    tab = page.locator(_tab_sel).first
                    if tab.is_visible(timeout=3000):
                        tab.click()
                        page.wait_for_timeout(2000)
                        log_fn("[scc-nav] Clicked My Integrations tab")
                        break
                except Exception:
                    continue

            # Dump page state for diagnostics
            try:
                _btns_on_page = page.evaluate("""() => Array.from(document.querySelectorAll(
                    'button, a[role="button"], [role="button"]'))
                    .map(b => b.textContent.trim().slice(0,40)).filter(t => t).slice(0,20)""")
                log_fn("[scc-nav] Buttons on integrations page: " + " | ".join(_btns_on_page))
            except Exception:
                pass

            # Step 4: Find ISE integration card or Add Integration button
            page.wait_for_timeout(1000)
            _page_text = page.inner_text("body").lower()
            _ise_opened = False

            # If THIS POD's ISE entry already exists and is active/connected → done.
            # If it exists but is Deactivated/Failed → delete it and create fresh with new OTP.
            #
            # This used to be `"ise" in _page_text`, which matches "Enterprise",
            # "Promise" and every other word containing those letters. On the
            # Cloud Control layout (2026-10-26) that is always true, so POD-3
            # logged "already active — done" off a stale ISE-POD-POD-1-3908 row
            # left in its reused org, never entered its OTP, and step 3 timed
            # out with "ISE instance pending". Only our own row counts.
            #
            # An org allows ONE ISE integration, and orgs are reused across lab
            # events, so a leftover row from another POD (ISE-POD-POD-1-3908
            # Connected on 537, ISE-POD-POD-17-3901 Failed on 515, ISE-POD10
            # Failed on 524) blocks ours: the Integration Hub tile reads
            # "Connected" and offers no Connect. Any ISE row that is not ours
            # is therefore treated as bad — deleted, then ours created
            # (operator-approved 2026-10-26).
            _own_row = _scc_has_own_ise_row(_page_text, pod_id)
            _any_ise_row = _own_row or _scc_ise_row_count(page) > 0
            if _any_ise_row:
                _is_bad = (not _own_row) or any(
                    kw in _page_text for kw in ("deactivated", "failed", "error"))
                if not _own_row:
                    log_fn("[scc-nav] org holds an ISE integration that is not "
                           f"{pod_id}'s — deleting it so ours can be created")
                if not _is_bad:
                    try:
                        page.screenshot(path=str(DATA_DIR / "data" / f"scc_after_save_{pod_id}.png"))
                    except Exception:
                        pass
                    log_fn("[scc-nav] ISE integration already active in SCC — done")
                    return True, "ISE integration already active in SCC"
                else:
                    log_fn("[scc-nav] ISE integration present but Deactivated/Failed — deleting and recreating with new OTP")
                    _deleted = False
                    try:
                        page.screenshot(path=str(DATA_DIR / "data" / f"scc_delete_fail_{pod_id}.png"))
                    except Exception:
                        pass
                    # Row has a "..." kebab as the last button — no text content, target by position
                    # NOTE: tr.is_visible() returns False in Playwright even for visible rows;
                    #       check the button directly instead.
                    # The row's Module Name is NOT reliably "ISE-POD-*" — a pre-existing
                    # or differently-created integration can be named anything (seen live
                    # on 2026-09-27: "PseudoCo-510-SCC"), which made this locator match
                    # zero rows and silently fall through to Add Integration instead of
                    # deleting. Match on the Integration TYPE column instead, which this
                    # code already confirmed says ISE via `_is_bad` / the "ise" in
                    # _page_text check above — that text is stable regardless of naming.
                    try:
                        _row = page.locator('tr').filter(
                            has_text='Identity Service Engine')
                        if _row.count() == 0:
                            _row = page.locator('tr').filter(has_text='ISE')
                        _kebab = _row.first.locator('button').last
                        if not _kebab.is_visible(timeout=3000):
                            raise Exception("kebab button not visible")
                        _kebab.click(timeout=5000)
                        page.wait_for_timeout(1000)
                        log_fn("[scc-nav] Clicked kebab (last button in ISE row)")
                    except Exception as _ke:
                        log_fn(f"[scc-nav] Row kebab failed ({_ke}) — trying aria-label fallbacks")
                        for _del_sel in [
                            'button[aria-label*="action" i]',
                            'button[aria-label*="option" i]',
                            '.pf-v5-c-menu-toggle',
                            'button.pf-v5-c-menu-toggle',
                        ]:
                            try:
                                btn = page.locator(_del_sel).first
                                if btn.is_visible(timeout=2000):
                                    btn.click()
                                    page.wait_for_timeout(1000)
                                    log_fn(f"[scc-nav] Opened actions menu via {_del_sel!r}")
                                    break
                            except Exception:
                                continue
                    # Click Delete / Remove from the dropdown
                    for _del_opt in [
                        'button:has-text("Delete")',
                        'li:has-text("Delete")',
                        '[role="menuitem"]:has-text("Delete")',
                        'a:has-text("Delete")',
                        'button:has-text("Remove")',
                        '[role="menuitem"]:has-text("Remove")',
                    ]:
                        try:
                            opt = page.locator(_del_opt).first
                            if opt.is_visible(timeout=3000):
                                opt.click()
                                page.wait_for_timeout(1500)
                                log_fn(f"[scc-nav] Clicked delete option via {_del_opt!r}")
                                _deleted = True
                                break
                        except Exception:
                            continue
                    # Confirm delete dialog if present
                    if _deleted:
                        for _confirm_sel in [
                            'button:has-text("Delete")',
                            'button:has-text("Confirm")',
                            'button:has-text("Yes")',
                            'button:has-text("OK")',
                        ]:
                            try:
                                cb = page.locator(_confirm_sel).first
                                if cb.is_visible(timeout=3000):
                                    cb.click()
                                    page.wait_for_timeout(2000)
                                    log_fn(f"[scc-nav] Confirmed delete via {_confirm_sel!r}")
                                    break
                            except Exception:
                                continue
                        log_fn("[scc-nav] Existing ISE integration deleted — proceeding to add fresh integration")
                    else:
                        log_fn("[scc-nav] WARN: Could not delete deactivated integration — proceeding to Add Integration anyway")
                    # Fall through to Add Integration path with _ise_opened = False

            if not _ise_opened:
                log_fn("[scc-nav] No ISE card found — clicking Add Integration")
                for _add_lbl in ["Add Integration", "Add", "New Integration"]:
                    try:
                        btn = page.locator(
                            f'button:has-text("{_add_lbl}"), a:has-text("{_add_lbl}")'
                        ).first
                        if btn.is_visible(timeout=5000):
                            btn.click()
                            page.wait_for_timeout(2000)
                            log_fn(f"[scc-nav] Clicked '{_add_lbl}'")
                            _ise_opened = True
                            break
                    except Exception:
                        continue

            if not _ise_opened:
                # Before calling it absent, give the Integrations panel the time
                # it actually needs and then retry the same selectors once. The
                # panel is a lazily-mounted React view, so a single pass right
                # after navigation reliably reports "no Add Integration button"
                # on a page that grows one seconds later.
                _HAS_ADD = """() => Array.from(document.querySelectorAll(
                        'a,button,[role="button"],div[class*="card" i]'))
                    .some(e => e.getClientRects().length &&
                               /add integration|\\bISE\\b/i.test(
                                   (e.textContent || '').trim()))"""
                if wait_for(page, "Add Integration / ISE card",
                            lambda: page.evaluate(_HAS_ADD),
                            log=lambda m: log_fn(f"[scc-nav] {m}")):
                    for _add_lbl2 in ("Add Integration", "ISE", "Add integration"):
                        try:
                            _el2 = page.locator(
                                f'button:has-text("{_add_lbl2}"), '
                                f'a:has-text("{_add_lbl2}")').first
                            if _el2.is_visible(timeout=4000):
                                _el2.click()
                                page.wait_for_timeout(2000)
                                log_fn(f"[scc-nav] Clicked '{_add_lbl2}' on retry")
                                _ise_opened = True
                                break
                        except Exception:
                            continue
            if not _ise_opened:
                try:
                    page.screenshot(path=str(DATA_DIR / "data" / f"scc_add_fail_{pod_id}.png"))
                except Exception:
                    pass
                _msg = absent_message("Add Integration button / ISE card", page,
                                      extra=f"on Platform Management → Integrations; "
                                            f"see scc_add_fail_{pod_id}.png")
                log_fn(f"[scc-nav] WARN: {_msg}")
                return False, _msg

            # After Add Integration, we may need to select ISE from a type list
            page.wait_for_timeout(1500)
            _page_text2 = page.inner_text("body").lower()
            if "ise" in _page_text2 and "token" not in _page_text2 and "otp" not in _page_text2:
                for _ise_type_sel in [
                    'button:has-text("ISE")',
                    'a:has-text("ISE")',
                    '[class*="card"]:has-text("ISE") button',
                    '[class*="tile"]:has-text("ISE") button',
                    'td:has-text("ISE")',
                ]:
                    try:
                        el = page.locator(_ise_type_sel).first
                        if el.is_visible(timeout=3000):
                            el.click()
                            page.wait_for_timeout(2000)
                            log_fn(f"[scc-nav] Selected ISE type via {_ise_type_sel!r}")
                            break
                    except Exception:
                        continue

            # If we landed on an ISE detail/info page (instructions + Connect button),
            # we need to click "Connect" in the page content to open the actual form.
            # On this page the sidebar has NO "Connect" nav item (we're in Platform
            # Management context, not Secure Access), so the selector is unambiguous.
            page.wait_for_timeout(2000)
            _connect_clicked = False
            try:
                _pre_inputs = page.evaluate("""() =>
                    Array.from(document.querySelectorAll('input, textarea'))
                    .filter(i => i.placeholder !== "Type 'Ctrl' + '/' to search"
                               && i.type !== 'hidden')
                    .map(i => i.placeholder || i.type)""")
                if not _pre_inputs:
                    log_fn("[scc-nav] No form inputs yet — on ISE detail page, clicking Connect")
                    # Cisco has renamed this control before (the iDAC card's SCC
                    # opener went through "View"/"Login" churn too — see
                    # IDAC_SCC_SECTIONS) — try a broad set of labels rather than
                    # betting on one, and never silently fall through to filling
                    # a form that was never opened.
                    for _conn_sel in [
                        'button:has-text("Connect")',
                        'button:has-text("Integrate")',
                        'button:has-text("Get Started")',
                        'button:has-text("Set Up")',
                        'button:has-text("Setup")',
                        'button:has-text("Configure")',
                        'button:has-text("Add")',
                        'a:has-text("Connect")',
                        'a:has-text("Integrate")',
                        'a:has-text("Get Started")',
                        'a:has-text("Set Up")',
                        'a:has-text("Configure")',
                    ]:
                        try:
                            btn = page.locator(_conn_sel).first
                            if btn.is_visible(timeout=5000):
                                btn.click()
                                page.wait_for_load_state("domcontentloaded", timeout=10000)
                                page.wait_for_timeout(3000)
                                log_fn(f"[scc-nav] Clicked Connect on detail page via {_conn_sel!r}")
                                _connect_clicked = True
                                try:
                                    page.screenshot(path=str(DATA_DIR / "data" / f"scc_after_integrate_{pod_id}.png"))
                                except Exception:
                                    pass
                                # Check if integration connected immediately (no form needed)
                                _post_conn_text = page.inner_text("body").lower()
                                if "connected" in _post_conn_text:
                                    try:
                                        page.screenshot(path=str(DATA_DIR / "data" / f"scc_after_save_{pod_id}.png"))
                                    except Exception:
                                        pass
                                    log_fn("[scc-nav] Integration connected after Connect click — done")
                                    return True, "ISE integration connected in SCC"
                                break
                        except Exception:
                            continue

                    # Re-check for the real form now — a click that didn't
                    # match one of the labels above must not be mistaken for
                    # one that did. Proceeding to fill on a page that still has
                    # no form fields produced a misleading "could not click
                    # Save" failure instead of the real "no form ever opened"
                    # cause (2026-09-27, POD-4).
                    _post_inputs = page.evaluate("""() =>
                        Array.from(document.querySelectorAll('input, textarea'))
                        .filter(i => i.placeholder !== "Type 'Ctrl' + '/' to search"
                                   && i.type !== 'hidden')
                        .map(i => i.placeholder || i.type)""")
                    if not _post_inputs:
                        _diag = page.evaluate("""() =>
                            Array.from(document.querySelectorAll('button, a'))
                            .filter(x => x.getClientRects().length)
                            .map(x => (x.innerText || '').trim())
                            .filter(Boolean).slice(0, 20)""")
                        try:
                            page.screenshot(path=str(DATA_DIR / "data" / f"scc_no_connect_{pod_id}.png"))
                        except Exception:
                            pass
                        return False, (
                            "ISE -> SCC integration: no integration form ever opened "
                            f"(connect button clicked: {_connect_clicked}) — check "
                            f"scc_no_connect_{pod_id}.png; controls seen on the "
                            f"detail page: {_diag}")
            except Exception as _pie:
                log_fn(f"[scc-nav] pre-input check error: {_pie}")

            log_fn("[scc-nav] Filling integration name and OTP token")

            # Screenshot + button/input dump so we know what the form looks like
            try:
                page.screenshot(path=str(DATA_DIR / "data" / f"scc_connect_form_{pod_id}.png"))
                _form_info = page.evaluate("""() => {
                    const btns = Array.from(document.querySelectorAll('button, [role="button"], input[type="submit"], a[class*="btn"]'))
                        .map(b => (b.textContent || b.value || '').trim().slice(0, 40))
                        .filter(t => t).slice(0, 15);
                    const inputs = Array.from(document.querySelectorAll('input, textarea'))
                        .map(i => ({type: i.type, id: i.id, name: i.name, ph: i.placeholder, dt: (i.dataset && i.dataset.testid) || ''}))
                        .slice(0, 10);
                    return {btns, inputs};
                }""")
                log_fn(f"[scc-nav] Form buttons: " + " | ".join(_form_info.get('btns', [])))
                log_fn(f"[scc-nav] Form inputs: " + str(_form_info.get('inputs', [])))
            except Exception as _fe:
                log_fn(f"[scc-nav] form dump error: {_fe}")

            _name = f"ISE-POD-{pod_id}-{int(_time.time()) % 10000}"

            # Fill the form using Playwright's locator.fill(), which correctly
            # triggers React's onChange and enables the Save button.
            # IMPORTANT: do NOT click the "Show" button between fill and Save —
            # that re-renders the OTP field and resets React state.
            # The data-testid attributes on the fields make targeting precise.
            log_fn(f"[scc-nav] Filling form: name={_name!r}, otp len={len(otp_token)}")
            # Strategy A: press_sequentially — fires real keydown/keyup/input/change
            # events per character, the most reliable trigger for React controlled inputs.
            # NOTE: page.keyboard.press() only affects the main frame.
            #       If the form is in a child iframe, use locator.evaluate() for blur.
            _fill_ok = False
            try:
                _name_loc = page.locator('[data-testid*="integrationName"]').first
                _otp_loc  = page.locator('[data-testid*="-otp"]').first
                _name_loc.click(timeout=5000)
                _name_loc.select_text(timeout=3000)     # select-all via locator (works in iframes)
                _name_loc.press_sequentially(_name, delay=30)
                page.wait_for_timeout(300)
                _otp_loc.click(timeout=5000)            # blurs name → name.touched=True
                _otp_loc.select_text(timeout=3000)
                _otp_loc.press_sequentially(otp_token, delay=8)
                page.wait_for_timeout(300)
                _otp_loc.evaluate("el => el.blur()")    # blur OTP directly (works in iframes)
                page.wait_for_timeout(600)              # allow React validation to run
                log_fn(f"[scc-nav] Typed via press_sequentially (name={len(_name)} otp={len(otp_token)} chars) + blur")
                _fill_ok = True
            except Exception as _fe:
                log_fn(f"[scc-nav] press_sequentially failed ({_fe})")

            # Strategy B: React-native-setter via locator.evaluate() — runs in the
            # element's own frame (works for iframes). Fires input/change/blur events.
            if not _fill_ok:
                try:
                    _name_loc.evaluate("""
                        (el, v) => {
                            const setter = Object.getOwnPropertyDescriptor(
                                HTMLInputElement.prototype, 'value').set;
                            setter.call(el, v);
                            el.dispatchEvent(new Event('input',  {bubbles:true}));
                            el.dispatchEvent(new Event('change', {bubbles:true}));
                            el.dispatchEvent(new Event('blur',   {bubbles:true}));
                        }
                    """, _name)
                    _otp_loc.evaluate("""
                        (el, v) => {
                            const setter = Object.getOwnPropertyDescriptor(
                                HTMLInputElement.prototype, 'value').set;
                            setter.call(el, v);
                            el.dispatchEvent(new Event('input',  {bubbles:true}));
                            el.dispatchEvent(new Event('change', {bubbles:true}));
                            el.dispatchEvent(new Event('blur',   {bubbles:true}));
                        }
                    """, otp_token)
                    page.wait_for_timeout(600)
                    log_fn("[scc-nav] Filled via React-native-setter locator.evaluate()")
                    _fill_ok = True
                except Exception as _fe2:
                    log_fn(f"[scc-nav] React-native-setter failed ({_fe2})")

            # Strategy C: plain fill() + blur as last resort
            if not _fill_ok:
                try:
                    _name_loc.fill(_name, timeout=5000)
                    _otp_loc.fill(otp_token, timeout=5000)
                    _name_loc.evaluate("el => el.blur()")
                    _otp_loc.evaluate("el => el.blur()")
                    page.wait_for_timeout(600)
                    log_fn("[scc-nav] Filled via fill() + blur last-resort")
                except Exception as _fe3:
                    log_fn(f"[scc-nav] All fill strategies failed: {_fe3}")

            # Wait for Save to enable — React enables Save after both fields are filled
            # AND both have been blurred (touched). Tab press above triggers onBlur for OTP.
            log_fn("[scc-nav] Waiting up to 10s for Save button to enable...")
            try:
                page.wait_for_function(
                    """() => {
                        const allBtns = Array.from(document.querySelectorAll('button'));
                        const saveBtn = allBtns.find(b => b.textContent.trim() === 'Save');
                        return saveBtn && !saveBtn.disabled;
                    }""",
                    timeout=10000
                )
                log_fn("[scc-nav] Save button is enabled!")
            except Exception as _we:
                log_fn(f"[scc-nav] Save enable-wait timed out — checking field state...")
                try:
                    _dbg = page.evaluate("""() => {
                        const nameEl = document.querySelector('[data-testid*="integrationName"]')
                                    || Array.from(document.querySelectorAll('input[type="text"]'))
                                       .find(i => !i.placeholder.toLowerCase().includes('search'));
                        const otpEl  = document.querySelector('[data-testid*="-otp"]')
                                    || document.querySelector('input[type="password"]');
                        const saveBtn = Array.from(document.querySelectorAll('button'))
                            .find(b => b.textContent.trim() === 'Save');
                        return {
                            nameLen: nameEl ? nameEl.value.length : -1,
                            otpLen:  otpEl  ? otpEl.value.length  : -1,
                            saveDisabled: saveBtn ? saveBtn.disabled : null
                         };
                    }""")
                    log_fn(f"[scc-nav] Fields at timeout: nameLen={_dbg.get('nameLen')} "
                           f"otpLen={_dbg.get('otpLen')} saveDisabled={_dbg.get('saveDisabled')}")
                except Exception:
                    pass

                # React fiber diagnostic — inspect what React "thinks" the OTP value is
                try:
                    _react_dbg = _otp_loc.evaluate("""el => {
                        const k = Object.keys(el).find(k =>
                            k.startsWith('__reactFiber') || k.startsWith('__reactInternals'));
                        if (!k) return {found: false};
                        let fiber = el[k];
                        let depth = 0;
                        while (fiber && depth < 30) {
                            const p = fiber.pendingProps || fiber.memoizedProps;
                            if (p && (p.onChange || p.value !== undefined)) {
                                return {found: true, value: p.value, hasOnChange: !!p.onChange,
                                        depth, tag: fiber.tag};
                            }
                            fiber = fiber.return;
                            depth++;
                        }
                        return {found: true, noProps: true};
                    }""")
                    log_fn(f"[scc-nav] React fiber OTP: {_react_dbg}")
                except Exception as _rf_e:
                    log_fn(f"[scc-nav] React fiber check failed: {_rf_e}")

            # Show OTP for debug screenshot (AFTER the wait, so it doesn't interfere)
            try:
                _show_btn = page.locator('button:has-text("Show")').first
                if _show_btn.is_visible(timeout=1500):
                    _show_btn.click()
                    page.wait_for_timeout(400)
                    # Target the OTP field specifically. This used to take the
                    # first text input on the page, which is the integration NAME
                    # field -- so it reported len=19 'ISE-POD-POD-17-5892' for a
                    # field actually holding a 64-character token, and sent the
                    # reader chasing a token/name mix-up that did not exist.
                    _fields = page.evaluate("""() => Array.from(
                        document.querySelectorAll('input'))
                        .filter(i => i.type === 'text' || i.type === 'password')
                        .filter(i => !/search|ctrl/i.test(i.getAttribute('placeholder') || ''))
                        .map(i => ({testid: i.getAttribute('data-testid') || '',
                                    id: i.id || '', len: (i.value || '').length}))""")
                    log_fn(f"[scc-nav] form field lengths after fill: {_fields}")
                    _otp_len = max((f["len"] for f in _fields), default=0)
                    if _otp_len < 32:
                        log_fn(f"[scc-nav] WARNING: no field holds a token-length value "
                               f"(longest={_otp_len}); the OTP may not have been entered")
            except Exception as _show_e:
                log_fn(f"[scc-nav] post-wait Show debug: {_show_e}")

            # Take a pre-save screenshot so we can see the form state
            try:
                page.screenshot(path=str(DATA_DIR / "data" / f"scc_presave_{pod_id}.png"))
            except Exception:
                pass

            # ── Early-exit: the integration may already be live, in which case the
            # OTP was consumed and no Save is needed. ──
            #
            # This used to decide that from two substrings anywhere in the page
            # body: "connected" AND "identity services engine". On an Integration
            # Hub page "Identity Services Engine" is the name of the AVAILABLE
            # catalog card, and "connected" comes from any other integration's
            # row, a legend or help text — so the test passed while nothing had
            # been submitted. POD-5 returned "complete (Connected)" on
            # 2026-09-01 with no ISE integration in SCC at all, and the chain
            # then ran deactivate/reactivate against something that did not
            # exist.
            #
            # A pass here now requires the SAME evidence the post-save path
            # demands: the integration present in the Active Integrations table.
            # And a negative only skips the shortcut — it falls through to Save
            # rather than failing, so this can save time but never invent a pass.
            # Check in a SEPARATE TAB. Navigating `page` would abandon the form
            # this function has just filled with a single-use OTP, and the Save
            # path below still needs it — the fall-through has to leave the form
            # exactly as it was.
            _early_ok = False
            _chk = None
            try:
                _chk = page.context.new_page()
                _chk.goto(
                    "https://security.cisco.com/integrations/main/my-integrations"
                    f"?enterpriseId={_eid}",
                    wait_until="domcontentloaded", timeout=60000)
                _chk.wait_for_timeout(6000)
                # Scope to the ROW that names ISE and read THAT row's status,
                # rather than asking whether the words occur on the page at all.
                _early_ok = bool(_chk.evaluate("""() => Array.from(
                    document.querySelectorAll('tr,li,[class*="row" i],[class*="card" i]'))
                    .filter(r => /identity services engine/i.test(r.innerText || ''))
                    .some(r => /\\bconnected\\b|\\bactive\\b/i.test(r.innerText || ''))"""))
                log_fn(f"[scc-nav] Active Integrations shows ISE live: {_early_ok}")
            except Exception as _ee:
                log_fn(f"[scc-nav] could not check Active Integrations "
                       f"({type(_ee).__name__}: {_ee}) — continuing to Save")
            finally:
                try:
                    if _chk:
                        _chk.close()
                except Exception:
                    pass
            if _early_ok:
                log_fn("[scc-nav] ISE already listed as live in Active Integrations "
                       "— integration is up, no Save needed")
                return True, ("ISE → SCC integration already live — confirmed in the "
                              "Active Integrations table")
            log_fn("[scc-nav] ISE not confirmed live — proceeding with Save")

            log_fn("[scc-nav] Clicking Save button")
            _saved = False

            # Strategy 1: target by data-testid (specific to this CDS form)
            try:
                btn = page.locator('[data-testid*="save-btn"]').last
                btn.wait_for(state="visible", timeout=5000)
                btn.click(timeout=10000)
                log_fn("[scc-nav] Clicked Save via data-testid")
                _saved = True
            except Exception as _se0:
                log_fn(f"[scc-nav] Save data-testid attempt failed: {_se0}")

            # Strategy 2: filter-based — finds the button whose trimmed text is "Save"
            if not _saved:
                try:
                    btn = page.locator("button").filter(has_text="Save").last
                    btn.wait_for(state="visible", timeout=5000)
                    btn.click(timeout=10000)
                    log_fn("[scc-nav] Clicked Save via filter")
                    _saved = True
                except Exception as _se2:
                    log_fn(f"[scc-nav] Save filter attempt failed: {_se2}")

            # Strategy 3: has-text last/first
            if not _saved:
                for _try_last in [True, False]:
                    try:
                        _loc = page.locator('button:has-text("Save")')
                        btn = _loc.last if _try_last else _loc.first
                        btn.wait_for(state="visible", timeout=5000)
                        btn.click(timeout=10000)
                        log_fn(f"[scc-nav] Clicked Save ({'last' if _try_last else 'first'})")
                        _saved = True
                        break
                    except Exception as _se:
                        log_fn(f"[scc-nav] Save attempt ({'last' if _try_last else 'first'}) failed: {_se}")

            # Strategy 4: force-click — remove disabled attribute via JS then click
            # This bypasses Playwright's enabled check entirely.
            if not _saved:
                log_fn("[scc-nav] Force-clicking Save (removing disabled attribute)")
                try:
                    _fc_result = page.evaluate("""
                        () => {
                            const btn = document.querySelector('[data-testid*="save-btn"]')
                                     || Array.from(document.querySelectorAll('button'))
                                            .find(b => b.textContent.trim() === 'Save');
                            if (!btn) return 'no-button';
                            btn.removeAttribute('disabled');
                            btn.click();
                            return 'clicked';
                        }
                    """)
                    log_fn(f"[scc-nav] Force-click result: {_fc_result}")
                    if _fc_result == 'clicked':
                        # Wait up to 5s to see if React's onClick fires the API call.
                        # If _scc_api_resp stays empty the DOM click bypassed React
                        # entirely — treat as failure so a new OTP can be generated.
                        _fc_deadline = _time.time() + 5
                        while _time.time() < _fc_deadline and "status" not in _scc_api_resp:
                            page.wait_for_timeout(500)
                        if "status" in _scc_api_resp:
                            log_fn(f"[scc-nav] Force-click triggered API (status {_scc_api_resp['status']})")
                            _saved = True
                        else:
                            log_fn("[scc-nav] Force-click fired but no API call detected — React onClick not triggered")
                            # _saved stays False; fall through to Enter-key strategy
                except Exception as _fee:
                    log_fn(f"[scc-nav] Force-click failed: {_fee}")

            # Strategy 5: press Enter on the password field to submit the form
            if not _saved:
                log_fn("[scc-nav] Trying Enter key to submit form")
                try:
                    _pw = page.locator('input[type="password"]').first
                    _pw.click()
                    page.keyboard.press("Enter")
                    page.wait_for_timeout(2000)
                    _saved = True
                    log_fn("[scc-nav] Submitted via Enter key")
                except Exception as _ee:
                    log_fn(f"[scc-nav] Enter key attempt failed: {_ee}")

            if not _saved:
                try:
                    page.screenshot(path=str(DATA_DIR / "data" / f"scc_nosave_{pod_id}.png"))
                except Exception:
                    pass
                return False, ("ISE \u2192 SCC integration FAILED: could not click Save "
                               f"(check scc_nosave_{pod_id}.png) — "
                               + absent_message("a usable Save control", page))

            page.wait_for_timeout(4000)

            # Check the intercepted SCC API response — this is the authoritative
            # signal. The form stays open (no navigation) on failure, so page-text
            # alone is not sufficient to detect OTP rejection.
            _api_status = _scc_api_resp.get("status")
            _api_body   = _scc_api_resp.get("body", "")[:300]
            if _api_status == 400:
                log_fn(f"[scc-nav] SCC API returned 400: {_api_body}")
                # Name conflict is handled by the block below; OTP rejection must
                # be propagated back so the ISE container can generate a new OTP.
                _name_err = any(k in _api_body.lower() for k in ("name", "already", "unique"))
                if not _name_err:
                    return False, f"invalid_otp: SCC API rejected OTP (400): {_api_body}"
                log_fn("[scc-nav] 400 is name conflict — proceeding to name-conflict retry")
            elif _api_status and _api_status not in (200, 201):
                log_fn(f"[scc-nav] SCC API returned {_api_status}: {_api_body}")
                return False, f"SCC API returned {_api_status}: {_api_body}"
            elif _api_status in (200, 201):
                log_fn(f"[scc-nav] SCC API returned {_api_status} — OTP accepted")

            _txt = page.inner_text("body").lower()
            if "unique" in _txt or "already exists" in _txt or "name is already" in _txt:
                log_fn("[scc-nav] Name conflict — retrying with alternate name")
                _name = f"ISE-POD-{pod_id}-{int(_time.time()) % 10000}x"
                for _sel in ['input[placeholder*="name" i]', 'input[id*="name"]',
                             'input[type="text"]:not([placeholder*="search" i]):not([placeholder*="Ctrl" i])']:
                    try:
                        inp = page.locator(_sel).first
                        if inp.is_visible(timeout=3000):
                            inp.click()
                            page.keyboard.press("Control+a")
                            inp.press_sequentially(_name, delay=30)
                            break
                    except Exception:
                        continue
                # Retry Save with the same robust approach
                for _try_last2 in [True, False]:
                    try:
                        _loc2 = page.locator('button:has-text("Save")')
                        b2 = _loc2.last if _try_last2 else _loc2.first
                        b2.wait_for(state="visible", timeout=5000)
                        b2.click(timeout=8000)
                        break
                    except Exception:
                        continue
                page.wait_for_timeout(5000)
            else:
                page.wait_for_timeout(2000)

            # Take an "after-save" screenshot for verification
            try:
                page.screenshot(path=str(DATA_DIR / "data" / f"scc_after_save_{pod_id}.png"))
                log_fn("[scc-nav] After-save screenshot saved")
            except Exception:
                pass
            # Assert the module actually exists rather than inferring from the
            # page text. The previous version had three routes to True: a phrase
            # match that included "my integrations" (merely the page's own name),
            # a "Save was clicked, go look at the screenshot" branch, and -- worst
            # -- a final `return True` reached when no Save button was found at
            # all. All three reported success without ever confirming a module.
            if not _saved:
                return False, ("ISE \u2192 SCC integration: no Save button was found, "
                               f"nothing submitted — see scc_after_save_{pod_id}.png")

            _listed = False
            for _try in range(6):
                try:
                    page.goto(
                        "https://security.cisco.com/integrations/main/my-integrations"
                        f"?enterpriseId={_eid}",
                        wait_until="domcontentloaded", timeout=60000)
                    page.wait_for_timeout(6000)
                    _listed = page.evaluate("""(name) => Array.from(
                        document.querySelectorAll('tr,li,div'))
                        .some(r => (r.innerText || '').includes(name))""", _name)
                except Exception as _ve:
                    log_fn(f"[scc-nav] verification attempt {_try + 1} failed: {_ve}")
                if _listed:
                    break
                log_fn(f"[scc-nav] {_name} not listed yet ({_try + 1}/6)")
                page.wait_for_timeout(5000)

            try:
                page.screenshot(path=str(DATA_DIR / "data" / f"scc_after_save_{pod_id}.png"))
            except Exception:
                pass

            if _listed:
                return True, (f"ISE \u2192 SCC integration '{_name}' created and listed "
                              f"in Active Integrations")
            return False, (f"ISE \u2192 SCC integration '{_name}' was submitted but does not "
                           f"appear in Active Integrations — see scc_after_save_{pod_id}.png")

        except Exception as e:
            return False, f"ISE \u2192 Secure Access integration error: {e}"
        finally:
            browser.close()


def _ippool_delete_control(row):
    """The delete control on one Secure Access IP pool row, or None."""
    for sel in ('button[aria-label*="delete" i]', 'button[aria-label*="remove" i]',
                '[title*="delete" i]', 'button[data-testid*="delete" i]'):
        try:
            t = row.locator(sel).first
            if t.is_visible(timeout=500):
                return t
        except Exception:
            continue
    # No labelled control: the right-most small button on the row is the trash.
    best, best_x = None, -1
    try:
        for b in row.locator('button').all():
            try:
                bb = b.bounding_box()
                if bb and bb['width'] < 60 and b.is_visible(timeout=300) and bb['x'] > best_x:
                    best, best_x = b, bb['x']
            except Exception:
                continue
    except Exception:
        pass
    return best


def _ippool_control_disabled(el) -> bool:
    """Whether a pool row's delete control is disabled — the built-in pool's is."""
    try:
        if el.is_disabled(timeout=500):
            return True
    except Exception:
        pass
    try:
        return bool(el.evaluate(
            "e => e.getAttribute('aria-disabled') === 'true' || "
            "/disabled/i.test(String(e.getAttribute('class') || ''))"))
    except Exception:
        return False


def _scc_auto_reset_manual(pod_id: str, log_fn) -> tuple:
    """
    Automate all 7 manual SCC checklist items via Playwright using the saved SCC session.
    Each item: not_found → completed (already clean); exception → failed (red).
    Screenshots saved per item for debugging.
    """
    from playwright.sync_api import sync_playwright
    import sqlite3 as _sq

    db_path = str(DATA_DIR / "data" / "pod_state.db")
    # Session comes from _host_scc_open(): a fresh iDAC login by preference, with
    # the stored file only as a fallback. This used to refuse outright unless
    # scc_session_<POD>.json existed, which made the reset depend on someone
    # having remembered to run "Refresh SCC Sessions" (a HEADED Chrome on the
    # Mac, ~12h expiry) beforehand.
    scc_session = DATA_DIR / "data" / f"scc_session_{pod_id}.json"

    def _persist(item_key, status, detail=""):
        try:
            with contextlib.closing(_sq.connect(db_path)) as _c, _c:
                _c.execute(
                    "INSERT OR REPLACE INTO scc_checklist (pod_id, item_key, status, detail) "
                    "VALUES (?,?,?,?)", (pod_id, item_key, status, str(detail)[:500])
                )
                _c.commit()
        except Exception as _e:
            log_fn(f"[scc-reset] DB write error: {_e}")

    # enterpriseId used to be dug out of the stored session file's localStorage,
    # which meant this could not run without one. _host_scc_open() returns it
    # from whichever session it established, so _base is rebuilt below once the
    # browser is open.
    _eid = ""
    _base = "https://security.cisco.com/dashboard"

    # Look up sa_org_id and derive org name from DB so _sa_url() / _enter_secure_access()
    # can build direct SA URLs and interact with the org-picker modal.
    _sa_org_id_db = ""
    _scc_org_name = ""   # e.g. "PseudoCo-535" — used to select org in the picker modal
    _pod_eid       = _eid  # enterprise UUID for POD org — with a correctly refreshed
                           # session _eid IS the POD org UUID; picker may update it
    try:
        import re as _re_org
        with contextlib.closing(_sq.connect(db_path)) as _c_org, _c_org:
            _row_org = _c_org.execute(
                "SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)
            ).fetchone()
            if _row_org and _row_org[0]:
                _m_org = _re_org.search(r"pseudoco-(\d+)", _row_org[0])
                if _m_org:
                    _scc_org_name = f"PseudoCo-{_m_org.group(1)}"
                    _oc_row = _c_org.execute(
                        "SELECT sa_org_id FROM org_credentials WHERE org_number=?",
                        (_m_org.group(1),)
                    ).fetchone()
                    if _oc_row and _oc_row[0]:
                        _sa_org_id_db = _oc_row[0].strip()
    except Exception:
        pass

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            ctx, page, _eid = _host_scc_open(browser, pod_id, log_fn, str(scc_session))
            page.set_default_timeout(20000)
            if _eid:
                _base = f"https://security.cisco.com/dashboard?enterpriseId={_eid}"

            # ── Load SCC and verify session ───────────────────────────────────
            page.goto(_base, wait_until="domcontentloaded", timeout=60000)
            page.wait_for_timeout(2000)
            _w = 0
            while _w < 20 and "login/callback" in page.url.lower():
                page.wait_for_timeout(2000); _w += 2
            if ("sign-on" in page.url.lower() and "security.cisco.com" not in page.url.lower()) or \
               ("login" in page.url.lower() and "/login/callback" not in page.url.lower()):
                return False, "SCC session could not be established — check that this POD's org has an idac_url set in Org Credentials"
            try:
                page.wait_for_load_state("networkidle", timeout=12000)
            except Exception:
                pass
            page.wait_for_timeout(2000)
            log_fn(f"[scc-reset] Session OK: {page.url[:60]}")

            # ── Switch to POD org via root navigation + org-picker ────────────
            # Navigate to https://security.cisco.com (no enterpriseId param) to
            # trigger the org-picker modal, select the POD org, click Continue,
            # and capture the POD org's enterpriseId from localStorage.
            # This MUST happen before any SA navigation — otherwise the SPA
            # silently sets SA-looking URLs but renders manager-org content.
            if _scc_org_name:
                import re as _re_init
                _m_init = _re_init.search(r"(\d+)", _scc_org_name)
                _org_num_init = _m_init.group(1) if _m_init else ""
                _try_labels_init = [
                    _scc_org_name,                          # "PseudoCo-535"
                    f"pseudoco{_org_num_init}",             # "pseudoco535"
                    f"pseudoco-{_org_num_init}",            # "pseudoco-535"
                ]
                try:
                    page.goto("https://security.cisco.com",
                              wait_until="domcontentloaded", timeout=30000)
                    page.wait_for_timeout(2500)

                    _switched_init = False
                    # Option A: native <select>
                    for _lbl in _try_labels_init:
                        try:
                            page.select_option("select", label=_lbl, timeout=1500)
                            _switched_init = True
                            log_fn(f"[scc-reset] org-picker init: <select> '{_lbl}'")
                            break
                        except Exception:
                            pass

                    # Option B: React combobox
                    if not _switched_init:
                        for _csel in ['[role="combobox"]', '[aria-haspopup="listbox"]',
                                      '[aria-haspopup="true"][aria-expanded]']:
                            try:
                                _cb = page.locator(_csel).first
                                if _cb.is_visible(timeout=1500):
                                    _cb.click(); page.wait_for_timeout(600)
                                    for _lbl in _try_labels_init:
                                        for _osel in [
                                            f'[role="option"]:has-text("{_lbl}")',
                                            f'li[role="option"]:has-text("{_lbl}")',
                                            f'li:has-text("{_lbl}")',
                                        ]:
                                            try:
                                                _oel = page.locator(_osel).first
                                                if _oel.is_visible(timeout=800):
                                                    _oel.click(); page.wait_for_timeout(500)
                                                    _switched_init = True
                                                    log_fn(f"[scc-reset] org-picker init: combobox '{_lbl}'")
                                                    break
                                            except Exception:
                                                pass
                                        if _switched_init:
                                            break
                                    break
                            except Exception:
                                continue

                    # Option C: JS scan
                    if not _switched_init and _org_num_init:
                        for _lbl in [l.lower() for l in _try_labels_init]:
                            try:
                                _ok = page.evaluate(f"""() => {{
                                    const els = Array.from(document.querySelectorAll(
                                        '[role="option"], li, option'));
                                    const el = els.find(e =>
                                        (e.textContent || '').toLowerCase().includes('{_lbl}'));
                                    if (el && el.getBoundingClientRect().width > 0) {{
                                        el.click(); return true;
                                    }}
                                    return false;
                                }}""")
                                if _ok:
                                    page.wait_for_timeout(500)
                                    _switched_init = True
                                    log_fn(f"[scc-reset] org-picker init: JS '{_lbl}'")
                                    break
                            except Exception:
                                pass

                    log_fn(f"[scc-reset] org-picker init: switched={_switched_init}, clicking Continue...")
                    for _csel in ['button:has-text("Continue")',
                                  'button[type="submit"]:has-text("Continue")']:
                        try:
                            _cont = page.locator(_csel).first
                            if _cont.is_visible(timeout=5000):
                                _cont.click(); page.wait_for_timeout(3000)
                                log_fn(f"[scc-reset] org-picker init: dismissed → {page.url[:60]}")
                                break
                        except Exception:
                            pass

                    # Capture POD org enterprise UUID from localStorage
                    try:
                        _new_eid = page.evaluate(
                            "() => localStorage.getItem('enterpriseId') || ''")
                        if _new_eid and _new_eid != _eid:
                            _pod_eid = _new_eid
                            log_fn(f"[scc-reset] POD enterpriseId: {_pod_eid[:12]}...")
                        else:
                            log_fn(f"[scc-reset] org-picker init: enterpriseId unchanged ({_new_eid[:8] if _new_eid else 'empty'})")
                    except Exception:
                        pass
                except Exception as _ep_init:
                    log_fn(f"[scc-reset] org-picker init error: {_ep_init}")
            else:
                # No org name — just dismiss any picker that appears
                try:
                    _cont = page.locator('button:has-text("Continue")').first
                    if _cont.is_visible(timeout=3000):
                        _cont.click(); page.wait_for_timeout(1500)
                except Exception:
                    pass

            # ── Helpers ───────────────────────────────────────────────────────
            def _nav(label: str, timeout: int = 7000) -> bool:
                for _s in [
                    f'a:has-text("{label}")', f'button:has-text("{label}")',
                    f'li:has-text("{label}") > a', f'li:has-text("{label}") > button',
                    f'[role="menuitem"]:has-text("{label}")',
                ]:
                    try:
                        el = page.locator(_s).first
                        if el.is_visible(timeout=timeout):
                            el.click(); page.wait_for_timeout(1200)
                            return True
                    except Exception:
                        continue
                return False

            def _go(label_chain: list) -> bool:
                """Navigate via a chain of sidebar labels; returns True if last click succeeded."""
                page.goto(_base, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(2000)
                for _lbl in label_chain:
                    _nav(_lbl)
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=15000)
                except Exception:
                    pass
                page.wait_for_timeout(2500)
                return True

            def _on_home() -> bool:
                """True if we are still on the SCC platform-level page (not inside SA).
                SA pages have /secure-access/ in the URL (legacy: /sase/).
                Platform Management pages have /platform-management in the URL."""
                _u = page.url.lower()
                return ("/sase/" not in _u
                        and "/secure-access/" not in _u
                        and "/platform-management" not in _u)

            def _sa_url(path: str) -> str:
                """Build a full SA URL for the POD org.
                Appends ?enterpriseId={_pod_eid} when the enterprise UUID has been
                discovered via the org-picker so the SCC SPA lands in the POD org
                context rather than being redirected to the manager org home."""
                import re as _re
                _sep = "&" if "?" in path else "?"
                _eid_param = f"{_sep}enterpriseId={_pod_eid}" if _pod_eid else ""
                _m = _re.search(r'/secure-access/org/(\d+)', page.url)
                if _m:
                    return f"https://security.cisco.com/secure-access/org/{_m.group(1)}{path}{_eid_param}"
                if _sa_org_id_db:
                    return f"https://security.cisco.com/secure-access/org/{_sa_org_id_db}{path}{_eid_param}"
                return ""

            def _enter_secure_access() -> bool:
                """Navigate into the POD's Secure Access org.

                Strategy (in order):
                1. Direct URL with ?enterpriseId= if _pod_eid already discovered → fast.
                2. Direct URL without ?enterpriseId= (may still work if session context
                   already matches the POD org from a previous call).
                3. Org-picker: navigate to root, select POD org from the dropdown,
                   click Continue, capture the new enterpriseId from localStorage,
                   then retry direct URL with the discovered UUID.
                4. Legacy click-through: click "Secure Access" link from platform home.
                """
                nonlocal _pod_eid

                def _try_sa_direct(with_eid: bool) -> bool:
                    if not _sa_org_id_db:
                        return False
                    _eid_p = f"?enterpriseId={_pod_eid}" if (with_eid and _pod_eid) else ""
                    _url = f"https://security.cisco.com/secure-access/org/{_sa_org_id_db}/{_eid_p}"
                    try:
                        page.goto(_url, wait_until="domcontentloaded", timeout=30000)
                        page.wait_for_timeout(2000)
                        try:
                            page.wait_for_load_state("networkidle", timeout=8000)
                        except Exception:
                            pass
                        # Check URL AND content — the SCC SPA can set a SA-looking URL
                        # while rendering manager-org home (session context mismatch).
                        # Manager home is identified by "Managed Organizations" in the body.
                        if "/secure-access/org/" in page.url:
                            try:
                                _b = page.inner_text("body").lower()
                                if "managed organizations" not in _b:
                                    return True
                            except Exception:
                                return True  # assume ok if body check fails
                        return False
                    except Exception:
                        return False

                # Step 1 — direct URL with known enterprise UUID
                if _pod_eid and _try_sa_direct(with_eid=True):
                    return True

                # Step 2 — direct URL without enterprise UUID (session may already match)
                if _try_sa_direct(with_eid=False):
                    return True

                # Step 3 — org-picker modal: switch context from manager org → POD org
                if _scc_org_name:
                    import re as _re_ep
                    _m_ep = _re_ep.search(r"(\d+)", _scc_org_name)
                    _org_num = _m_ep.group(1) if _m_ep else ""
                    try:
                        page.goto("https://security.cisco.com",
                                  wait_until="domcontentloaded", timeout=30000)
                        page.wait_for_timeout(2500)

                        # ── Try to select the correct org in the picker dropdown ──────
                        _switched = False
                        _try_labels = [
                            _scc_org_name,                    # "PseudoCo-535"
                            f"pseudoco{_org_num}",            # "pseudoco535"
                            f"pseudoco-{_org_num}",           # "pseudoco-535"
                        ]

                        # Option A: native <select>
                        if not _switched:
                            for _lbl in _try_labels:
                                try:
                                    page.select_option("select", label=_lbl, timeout=1500)
                                    _switched = True
                                    log_fn(f"[scc-reset] org-picker: <select> label='{_lbl}'")
                                    break
                                except Exception:
                                    pass

                        # Option B: React combobox / listbox — open it then pick option
                        if not _switched:
                            for _csel in [
                                '[role="combobox"]',
                                '[aria-haspopup="listbox"]',
                                '[aria-haspopup="true"][aria-expanded]',
                            ]:
                                try:
                                    _cb = page.locator(_csel).first
                                    if _cb.is_visible(timeout=1500):
                                        _cb.click()
                                        page.wait_for_timeout(600)
                                        for _lbl in _try_labels:
                                            for _osel in [
                                                f'[role="option"]:has-text("{_lbl}")',
                                                f'li[role="option"]:has-text("{_lbl}")',
                                                f'li:has-text("{_lbl}")',
                                                f'div[role="option"]:has-text("{_lbl}")',
                                            ]:
                                                try:
                                                    _oel = page.locator(_osel).first
                                                    if _oel.is_visible(timeout=800):
                                                        _oel.click()
                                                        page.wait_for_timeout(500)
                                                        _switched = True
                                                        log_fn(f"[scc-reset] org-picker: combobox '{_lbl}'")
                                                        break
                                                except Exception:
                                                    pass
                                            if _switched:
                                                break
                                        break
                                except Exception:
                                    continue

                        # Option C: JS scan over all option-like elements
                        if not _switched and _org_num:
                            for _lbl in [l.lower() for l in _try_labels]:
                                try:
                                    _ok = page.evaluate(f"""() => {{
                                        const els = Array.from(document.querySelectorAll(
                                            '[role="option"], li, option'));
                                        const el = els.find(e =>
                                            (e.textContent || '').toLowerCase().includes('{_lbl}'));
                                        if (el && el.getBoundingClientRect().width > 0) {{
                                            el.click(); return true;
                                        }}
                                        return false;
                                    }}""")
                                    if _ok:
                                        page.wait_for_timeout(500)
                                        _switched = True
                                        log_fn(f"[scc-reset] org-picker: JS click '{_lbl}'")
                                        break
                                except Exception:
                                    pass

                        log_fn(f"[scc-reset] org-picker: switched={_switched}, clicking Continue...")

                        # Click Continue (dismisses org picker and navigates to selected org)
                        for _csel in [
                            'button:has-text("Continue")',
                            'button[type="submit"]:has-text("Continue")',
                        ]:
                            try:
                                _cont = page.locator(_csel).first
                                if _cont.is_visible(timeout=5000):
                                    _cont.click()
                                    page.wait_for_timeout(3000)
                                    log_fn(f"[scc-reset] org-picker: dismissed → {page.url[:60]}")
                                    break
                            except Exception:
                                pass

                        # Capture enterpriseId from localStorage — may have changed
                        try:
                            _new_eid = page.evaluate(
                                "() => localStorage.getItem('enterpriseId') || ''")
                            if _new_eid and _new_eid != _eid:
                                _pod_eid = _new_eid
                                log_fn(f"[scc-reset] POD enterpriseId discovered: {_pod_eid[:12]}...")
                        except Exception:
                            pass

                        # Retry SA with discovered enterprise UUID
                        if _try_sa_direct(with_eid=True):
                            return True

                    except Exception as _ep_err:
                        log_fn(f"[scc-reset] org-picker error: {_ep_err}")

                # Step 4 — legacy: navigate to platform home and click "Secure Access" link
                page.goto(_base, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(1500)
                try:
                    page.keyboard.press("Escape"); page.wait_for_timeout(400)
                except Exception:
                    pass
                try:
                    page.evaluate("""() => {
                        const btns = Array.from(document.querySelectorAll('button'));
                        const b = btns.find(b => {
                            const t = (b.textContent || '').trim();
                            const a = (b.getAttribute('aria-label') || '').toLowerCase();
                            const rect = b.getBoundingClientRect();
                            return (t === '\u00d7' || t === '\u2715' || a.includes('close'))
                                   && rect.width > 0 && rect.height > 0;
                        });
                        if (b) b.click();
                    }""")
                    page.wait_for_timeout(400)
                except Exception:
                    pass
                page.wait_for_timeout(500)
                for _sel in [
                    'a:has-text("Secure Access")', 'button:has-text("Secure Access")',
                    'li:has-text("Secure Access") > a',
                    '[role="menuitem"]:has-text("Secure Access")',
                ]:
                    try:
                        el = page.locator(_sel).first
                        if el.is_visible(timeout=3000):
                            el.click()
                            page.wait_for_timeout(3000)
                            try:
                                page.wait_for_load_state("networkidle", timeout=8000)
                            except Exception:
                                pass
                            page.wait_for_timeout(1500)
                            return True
                    except Exception:
                        continue
                return False

            def _sase_nav(flyout_label: str, item_label: str, shot_prefix: str = "") -> bool:
                """Within Secure Access: click the sidebar toggle button (which expands the
                flyout panel), then click the sub-item link inside the panel.
                SA sidebar expandable items are <button>, NOT <a> — so button:has-text
                must come BEFORE a:has-text to avoid matching the breadcrumb link.

                Two-click pattern: first click collapses whatever flyout is currently
                open; second click opens the target flyout. A JS close is attempted first
                to handle the sticky Resources panel whose × button has no standard
                aria-label or PatternFly class."""
                # Step 1: close any currently-open flyout panel
                # JS approach: find any visible × / ✕ / Close button in the panel header
                try:
                    page.evaluate("""() => {
                        const btns = Array.from(document.querySelectorAll('button'));
                        const b = btns.find(b => {
                            const t = (b.textContent || '').trim();
                            const a = (b.getAttribute('aria-label') || '').toLowerCase();
                            const rect = b.getBoundingClientRect();
                            return (t === '\u00d7' || t === '\u2715' || t === '\u2716'
                                    || t === 'Close' || a.includes('close'))
                                   && rect.width > 0 && rect.height > 0;
                        });
                        if (b) b.click();
                    }""")
                    page.wait_for_timeout(500)
                except Exception:
                    pass
                # Selector-based fallback close
                for _close_sel in [
                    'button[aria-label*="close" i]',
                    '[aria-label="Close"]',
                    '[aria-label="Close panel"]',
                    'button:has-text("×")',
                    'button:has-text("✕")',
                    'button[class*="close"]',
                ]:
                    try:
                        cb = page.locator(_close_sel).first
                        if cb.is_visible(timeout=600):
                            cb.click(); page.wait_for_timeout(400); break
                    except Exception:
                        continue
                # Escape as final close attempt
                try:
                    page.keyboard.press("Escape"); page.wait_for_timeout(400)
                except Exception:
                    pass

                # Debug: log all matching buttons to identify wrong match
                try:
                    _all_matches = page.locator(f'button:has-text("{flyout_label}")').all()
                    _debug_texts = []
                    for _mx in _all_matches[:8]:
                        try:
                            _t = _mx.inner_text()[:40].replace('\n', ' ')
                            _bb = _mx.bounding_box()
                            _pos = f"x={int(_bb['x'])},y={int(_bb['y'])}" if _bb else "?"
                            _debug_texts.append(f"'{_t}'@{_pos}")
                        except Exception:
                            _debug_texts.append("?")
                    log_fn(f"[scc-nav-debug] button:has-text('{flyout_label}') → {_debug_texts}")
                except Exception as _de:
                    log_fn(f"[scc-nav-debug] debug error: {_de}")

                # Step 2: two-click pattern on sidebar toggle
                # Click 1 — may close a currently-open flyout (side effect on some panels)
                # Click 2 — reliably opens the target flyout
                _fsel_list = [
                    f'button:has-text("{flyout_label}")',        # SA sidebar toggle (button) ← first
                    f'nav button:has-text("{flyout_label}")',    # scoped to nav
                    f'li:has-text("{flyout_label}") > button',
                    f'[role="button"]:has-text("{flyout_label}")',
                    f'a:has-text("{flyout_label}")',             # fallback (avoid breadcrumb)
                ]
                for _attempt in range(2):
                    for _fsel in _fsel_list:
                        try:
                            el = page.locator(_fsel).first
                            if el.is_visible(timeout=2000):
                                el.hover()
                                page.wait_for_timeout(400)
                                el.click()
                                page.wait_for_timeout(1200 if _attempt == 0 else 1800)
                                break
                        except Exception:
                            continue
                    # After click 1: check if a flyout sub-item is already visible
                    if _attempt == 0:
                        try:
                            if page.locator(f'a:has-text("{item_label}")').is_visible(timeout=800):
                                break  # already open — skip click 2
                        except Exception:
                            pass

                # Debug: log URL after clicks
                try:
                    log_fn(f"[scc-nav-debug] after clicks → url={page.url[:80]}")
                except Exception:
                    pass

                # Screenshot of flyout state for diagnosis
                if shot_prefix:
                    try:
                        page.screenshot(path=str(DATA_DIR / "data" / f"scc_flyout_{shot_prefix}_{pod_id}.png"))
                    except Exception:
                        pass

                # Step 3: click the sub-item in the now-open flyout panel
                for _sel in [
                    f'a:has-text("{item_label}")',
                    f'button:has-text("{item_label}")',
                    f'[role="menuitem"]:has-text("{item_label}")',
                    f'[role="option"]:has-text("{item_label}")',
                    f'span:has-text("{item_label}")',
                ]:
                    try:
                        el = page.locator(_sel).first
                        if el.is_visible(timeout=2500):
                            el.click()
                            page.wait_for_timeout(2500)
                            return True
                    except Exception:
                        continue
                return False

            def _sase_goto(nav_chains: list, content_checks: list = None,
                           shot_prefix: str = "") -> bool:
                """Enter Secure Access from platform Home, then try each (flyout, item) nav
                chain until we land on a page with expected content (or just off-home).
                nav_chains  = [(flyout_label, item_label), ...]
                content_checks = list of lowercase strings; any must be in page body.
                Returns True on success."""
                for (_flyout, _item) in nav_chains:
                    if not _enter_secure_access():
                        return False
                    page.wait_for_timeout(800)
                    _sase_nav(_flyout, _item, shot_prefix=shot_prefix)
                    page.wait_for_timeout(2000)
                    if _on_home():
                        continue  # nav didn't leave home — try next chain
                    if content_checks:
                        _b = page.inner_text("body").lower()
                        if any(c.lower() in _b for c in content_checks):
                            return True
                        # Left home but content not found — try next chain
                        continue
                    return True  # off-home and no content check required
                return False

            def _goto_sase(path: str) -> bool:
                """Navigate directly to a Secure Access sub-page by URL path.
                Returns True only if we left the Home/Dashboard page."""
                _eid_param = f"?enterpriseId={_eid}" if _eid else ""
                _url = f"https://security.cisco.com{path}{_eid_param}"
                page.goto(_url, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(3000)
                try:
                    page.wait_for_load_state("networkidle", timeout=10000)
                except Exception:
                    pass
                page.wait_for_timeout(1500)
                return not _on_home()

            def _shot(name: str):
                try:
                    page.screenshot(path=str(DATA_DIR / "data" / f"scc_reset_{name}_{pod_id}.png"))
                except Exception:
                    pass

            def _sase_delete_row(nav_chains: list, row_hint: str, shot_name: str,
                                 content_checks: list = None,
                                 direct_url: str = "") -> str:
                """Navigate to a Secure Access sub-page, find a row by hint,
                click the three-dot popup menu, then click Delete.
                direct_url: if provided, navigate there instead of using nav_chains.
                nav_chains     = [(flyout_label, item_label), ...]
                content_checks = strings that must appear in page body to confirm nav.
                Returns 'deleted', 'not_found', or 'no_delete_option'."""
                if direct_url:
                    try:
                        page.goto(direct_url, wait_until="domcontentloaded", timeout=30000)
                        page.wait_for_timeout(2500)
                        try:
                            page.wait_for_load_state("networkidle", timeout=8000)
                        except Exception:
                            pass
                        page.wait_for_timeout(1000)
                        log_fn(f"[scc-reset] {shot_name}: navigated to {direct_url[:60]}")
                    except Exception as _ne:
                        log_fn(f"[scc-reset] {shot_name}: direct nav failed: {_ne}")
                        return "not_found"
                elif not _sase_goto(nav_chains, content_checks=content_checks,
                                    shot_prefix=shot_name):
                    log_fn(f"[scc-reset] {shot_name}: could not navigate to target page")
                    return "not_found"
                _shot(shot_name)
                # Use textContent (not inner_text) — captures collapsed/hidden rows
                # that inner_text skips due to display:none on accordion items.
                _body = page.evaluate("() => document.body.textContent") or ""
                if row_hint.lower() not in _body.lower():
                    return "not_found"

                # Find the row
                _row = None
                for _rs in [f'tr:has-text("{row_hint}")',
                            f'[role="row"]:has-text("{row_hint}")',
                            f'li:has-text("{row_hint}")',
                            f'div[class*="row"]:has-text("{row_hint}")']:
                    try:
                        _r = page.locator(_rs).first
                        if _r.is_visible(timeout=2000):
                            _row = _r; break
                    except Exception:
                        continue
                if not _row:
                    return "not_found"

                # Click the three-dot (⋮) button — opens popup menu
                _opened = False
                for _ks in [
                    'button[aria-label*="action" i]', 'button[aria-label*="kebab" i]',
                    'button[aria-label*="more" i]',   'button[aria-label*="option" i]',
                    'button:has-text("⋮")',            'button:has-text("...")',
                    'button:has-text("…")',
                    '.pf-v5-c-menu-toggle',            'button.pf-v5-c-menu-toggle',
                    'button.pf-c-dropdown__toggle',
                ]:
                    try:
                        kb = _row.locator(_ks).first
                        if kb.is_visible(timeout=800):
                            kb.click(); page.wait_for_timeout(2000); _opened = True; break
                    except Exception:
                        continue
                if not _opened:
                    # Fallback: find the rightmost small (icon-sized) button in the row
                    try:
                        _btns = _row.locator('button').all()
                        _best = None
                        _best_x = -1
                        for _b in _btns:
                            try:
                                _bb = _b.bounding_box()
                                if (_bb and _bb['width'] < 60 and _bb['height'] < 60
                                        and _b.is_visible(timeout=300)
                                        and _bb['x'] > _best_x):
                                    _best = _b; _best_x = _bb['x']
                            except Exception:
                                continue
                        if _best:
                            _best.click(force=True)
                            page.wait_for_timeout(2000); _opened = True
                    except Exception:
                        pass
                _shot(f"{shot_name}_menu")

                # Click the delete menu item using JS dispatchEvent so React's
                # synthetic event system actually fires.  Plain Playwright .click()
                # on <li> items does NOT trigger React handlers — confirmed by repeated
                # false-positive "deleted" reports while the rule stayed on the page.
                _del_texts = ["Delete Rule", "Delete", "Remove"]
                _del_clicked = False
                # Primary: Playwright force-click — trusted event, pierces Shadow DOM.
                # JS dispatchEvent creates isTrusted=false which React may reject.
                for _dt in _del_texts:
                    try:
                        _dm = page.get_by_text(_dt, exact=True).first
                        _dm.click(force=True)
                        log_fn(f"[scc-reset] {shot_name}: PW-force-clicked '{_dt}'")
                        _del_clicked = True
                        page.wait_for_timeout(1500)
                        break
                    except Exception:
                        pass
                if not _del_clicked:
                    # Fallback: JS dispatchEvent (may be blocked if component checks isTrusted)
                    for _dt in _del_texts:
                        _clicked = page.evaluate(f"""
                            () => {{
                                for (const el of document.querySelectorAll('*')) {{
                                    if (el.children.length === 0
                                            && el.textContent.trim() === '{_dt}') {{
                                        const r = el.getBoundingClientRect();
                                        if (r.width > 0 && r.height > 0) {{
                                            el.dispatchEvent(new MouseEvent('click',
                                                {{bubbles: true, cancelable: true}}));
                                            return el.tagName + ':leaf';
                                        }}
                                    }}
                                }}
                                return false;
                            }}
                        """)
                        if _clicked:
                            log_fn(f"[scc-reset] {shot_name}: JS-clicked '{_dt}' on {_clicked}")
                            _del_clicked = True
                            page.wait_for_timeout(1500)
                            break

                if not _del_clicked:
                    return "no_delete_option"

                # ── Check mandatory checkbox in confirmation dialog ──
                # Some dialogs require checking a checkbox BEFORE the Delete button is enabled
                # (e.g. DLP "Delete rule 'AI Guardrails'." checkbox).  Try common dialog containers
                # first, then fall back to any visible checkbox.
                page.wait_for_timeout(600)
                try:
                    for _cb_sel in [
                        'dialog input[type="checkbox"]',
                        '[role="dialog"] input[type="checkbox"]',
                        '[class*="modal"] input[type="checkbox"]',
                        'input[type="checkbox"]',
                    ]:
                        _dlg_cb = page.locator(_cb_sel).first
                        if _dlg_cb.count() > 0 and _dlg_cb.is_visible(timeout=1000):
                            if not _dlg_cb.is_checked():
                                _dlg_cb.click(force=True)
                                page.wait_for_timeout(1500)  # wait for React to enable confirm btn
                                log_fn(f"[scc-reset] {shot_name}: checked mandatory"
                                       f" confirm-dialog checkbox ({_cb_sel})")
                            break
                except Exception:
                    pass

                # Handle confirmation dialog — try all button types including Carbon cds-button
                # (cds-button is a web component; button:has-text won't match it without explicit selector)
                _conf_clicked = False
                for _cs in [
                    'cds-button:has-text("Delete")',    # Carbon web component
                    '[label="Delete"]',                  # Carbon attribute
                    'button:has-text("Delete")',
                    'button:has-text("Yes")',
                    'button:has-text("Confirm")',
                    'button:has-text("OK")',
                    'cds-button:has-text("Confirm")',
                    '[label="Confirm"]',
                ]:
                    try:
                        cb = page.locator(_cs).first
                        if cb.count() > 0 and cb.is_visible(timeout=1500):
                            cb.click(force=True); page.wait_for_timeout(2000)
                            _conf_clicked = True; break
                    except Exception:
                        continue
                if not _conf_clicked:
                    # get_by_role pierces Shadow DOM — most reliable for cds-button
                    for _name in ["Delete", "Confirm", "Yes"]:
                        try:
                            _rb = page.get_by_role("button", name=_name)
                            if _rb.count() > 0:
                                _rb.first.click(force=True)
                                page.wait_for_timeout(2000); _conf_clicked = True; break
                        except Exception:
                            continue
                if not _conf_clicked:
                    # JS fallback: dispatchEvent on visible confirm button (bypasses Carbon overlay)
                    _cf = page.evaluate("""
                        () => {
                            for (const btn of document.querySelectorAll('button')) {
                                const t = btn.textContent.trim();
                                if ((t === 'Delete' || t === 'Confirm' || t === 'Yes' || t === 'OK')
                                        && btn.offsetParent !== null) {
                                    btn.dispatchEvent(new MouseEvent('click',
                                        {bubbles: true, cancelable: true}));
                                    return t;
                                }
                            }
                            return false;
                        }
                    """)
                    if _cf:
                        page.wait_for_timeout(2000)
                        log_fn(f"[scc-reset] {shot_name}: JS-confirm clicked '{_cf}'")

                # ── POST-DELETE VERIFICATION ────────────────────────────────
                # Reload the page and confirm the row is actually gone.
                # Never return "deleted" unless we can verify it.
                page.wait_for_timeout(1500)
                _shot(f"{shot_name}_after")
                # Reload to get fresh DOM state, then use textContent for hidden rows
                try:
                    page.reload(wait_until="domcontentloaded", timeout=15000)
                    page.wait_for_timeout(2000)
                except Exception:
                    pass
                _body_after = (page.evaluate("() => document.body.textContent") or "").lower()
                if row_hint.lower() in _body_after:
                    log_fn(f"[scc-reset] {shot_name}: row still present after delete attempt")
                    return "no_delete_option"
                return "deleted"

            def _delete_named_row(name_hint: str) -> str:
                """Find a row containing name_hint and delete it via kebab menu.
                Returns 'deleted', 'not_found', or 'no_delete_option'."""
                _body = page.inner_text("body")
                if name_hint.lower() not in _body.lower():
                    return "not_found"
                # Locate the row
                for _rs in [
                    f'tr:has-text("{name_hint}")',
                    f'[role="row"]:has-text("{name_hint}")',
                    f'li:has-text("{name_hint}")',
                ]:
                    try:
                        row = page.locator(_rs).first
                        if not row.is_visible(timeout=2000):
                            continue
                        # Open action menu — kebab or action button
                        _opened = False
                        for _ks in [
                            'button[aria-label*="action" i]', 'button[aria-label*="more" i]',
                            'button[aria-label*="option" i]', '.pf-v5-c-menu-toggle',
                            'button.pf-v5-c-menu-toggle',
                        ]:
                            try:
                                kb = row.locator(_ks).first
                                if kb.is_visible(timeout=800):
                                    kb.click(); page.wait_for_timeout(1500)
                                    _opened = True; break
                            except Exception:
                                continue
                        if not _opened:
                            # Fallback: last button in row
                            try:
                                row.locator('button').last.click(force=True)
                                page.wait_for_timeout(1500); _opened = True
                            except Exception:
                                pass
                        # Pick Delete / Remove from dropdown or inline
                        for _ds in [
                            '[role="menuitem"]:has-text("Delete")', 'button:has-text("Delete")',
                            'li:has-text("Delete") > a', 'a:has-text("Delete")',
                            '[role="menuitem"]:has-text("Remove")', 'button:has-text("Remove")',
                        ]:
                            try:
                                d = page.locator(_ds).first
                                if d.is_visible(timeout=1500):
                                    d.click(); page.wait_for_timeout(800)
                                    # Confirm dialog
                                    for _cs in [
                                        'button:has-text("Delete")', 'button:has-text("Yes")',
                                        'button:has-text("Confirm")', 'button:has-text("OK")',
                                    ]:
                                        try:
                                            cb = page.locator(_cs).first
                                            if cb.is_visible(timeout=2000):
                                                cb.click(); page.wait_for_timeout(1500); break
                                        except Exception:
                                            continue
                                    return "deleted"
                            except Exception:
                                continue
                        return "no_delete_option"
                    except Exception:
                        continue
                return "not_found"

            # ── 0. zta_profiles (browser — Phase 1 API misses UI profiles) ──────
            log_fn("[scc-reset] zta_profiles: browser-based check")
            try:
                _enter_secure_access()
                _zta_url = _sa_url("/connect/user-connectivity/vpn")
                if not _zta_url:
                    _enter_secure_access()
                    _zta_url = _sa_url("/connect/user-connectivity/vpn")
                if not _zta_url:
                    _persist("zta_profiles", "failed", "Could not resolve SA org URL")
                    log_fn("[scc-reset] zta_profiles: could not resolve SA URL")
                else:
                    page.goto(_zta_url, wait_until="domcontentloaded", timeout=30000)
                    page.wait_for_timeout(2000)
                    try:
                        page.wait_for_load_state("networkidle", timeout=8000)
                    except Exception:
                        pass
                    page.wait_for_timeout(1000)
                    try:
                        page.keyboard.press("Escape"); page.wait_for_timeout(400)
                    except Exception:
                        pass
                    # Click "Zero Trust Access" tab
                    _zta_tab = False
                    for _ts in ['button:has-text("Zero Trust Access")',
                                'a:has-text("Zero Trust Access")',
                                '[role="tab"]:has-text("Zero Trust Access")']:
                        try:
                            _t = page.locator(_ts).first
                            if _t.is_visible(timeout=2000):
                                _t.click(); _zta_tab = True; break
                        except Exception:
                            continue
                    if not _zta_tab:
                        _zta_tab = page.evaluate("""
                            () => {
                                for (const el of document.querySelectorAll('*')) {
                                    if (el.children.length === 0
                                            && el.textContent.trim() === 'Zero Trust Access') {
                                        const r = el.getBoundingClientRect();
                                        if (r.width > 0 && r.height > 0) {
                                            el.dispatchEvent(new MouseEvent('click',
                                                {bubbles: true, cancelable: true}));
                                            return true;
                                        }
                                    }
                                }
                                return false;
                            }
                        """)
                    page.wait_for_timeout(2000)
                    _shot("0_zta_tab")
                    _zta_del = 0
                    _zta_errs = []
                    for _att in range(5):
                        _body_zta = page.inner_text("body").lower()
                        if "pseudoco" not in _body_zta:
                            break
                        _zta_row = None
                        for _rs in ['tr:has-text("PseudoCo")',
                                    '[role="row"]:has-text("PseudoCo")']:
                            try:
                                _r = page.locator(_rs).first
                                if _r.is_visible(timeout=1500):
                                    _zta_row = _r; break
                            except Exception:
                                continue
                        if not _zta_row:
                            break
                        # Find delete icon in the row
                        _del_btn = None
                        for _ds in ['button[aria-label*="delete" i]',
                                    'button[aria-label*="remove" i]',
                                    '[title*="delete" i]',
                                    'button[data-testid*="delete" i]']:
                            try:
                                _d = _zta_row.locator(_ds).first
                                if _d.is_visible(timeout=500):
                                    _del_btn = _d; break
                            except Exception:
                                continue
                        if not _del_btn:
                            # Fallback: rightmost small button in the row
                            try:
                                _btns = _zta_row.locator('button').all()
                                _best = None; _best_x = -1
                                for _b in _btns:
                                    try:
                                        _bb = _b.bounding_box()
                                        if (_bb and _bb['width'] < 60
                                                and _b.is_visible(timeout=300)
                                                and _bb['x'] > _best_x):
                                            _best = _b; _best_x = _bb['x']
                                    except Exception:
                                        continue
                                if _best:
                                    _del_btn = _best
                            except Exception:
                                pass
                        if not _del_btn:
                            _zta_errs.append("delete icon not found in ZTA row")
                            break
                        _del_btn.click(force=True)
                        page.wait_for_timeout(1500)
                        _shot("0_zta_confirm")
                        # Dropdown is now open. Carbon cds-menu-item renders its label in
                        # shadow DOM so JS leaf scan won't find it. Use Playwright force-click
                        # which pierces Shadow DOM and creates a trusted event.
                        _del_item = False
                        try:
                            page.get_by_text("Delete", exact=True).first.click(force=True)
                            _del_item = "pw:force:Delete"
                            page.wait_for_timeout(1000)
                        except Exception:
                            pass
                        if not _del_item:
                            # JS fallback — will work if label IS a leaf node
                            _del_item = page.evaluate("""
                                () => {
                                    for (const el of document.querySelectorAll('*')) {
                                        if (el.children.length === 0
                                                && el.textContent.trim() === 'Delete') {
                                            const r = el.getBoundingClientRect();
                                            if (r.width > 0 && r.height > 0) {
                                                el.dispatchEvent(new MouseEvent('click',
                                                    {bubbles: true, cancelable: true}));
                                                return el.tagName + ':leaf';
                                            }
                                        }
                                    }
                                    return false;
                                }
                            """)
                        page.wait_for_timeout(1500)
                        _conf = bool(_del_item)
                        if _conf:
                            # Handle any confirmation dialog (Playwright then JS)
                            _conf2 = False
                            for _cs in ['button:has-text("Delete")',
                                        'button:has-text("Confirm")',
                                        'button:has-text("Yes")']:
                                try:
                                    cb = page.locator(_cs).first
                                    if cb.is_visible(timeout=2000):
                                        cb.click(); page.wait_for_timeout(2000)
                                        _conf2 = True; break
                                except Exception:
                                    continue
                            if not _conf2:
                                page.evaluate("""
                                    () => {
                                        for (const btn of document.querySelectorAll('button')) {
                                            const t = btn.textContent.trim();
                                            if ((t==='Delete'||t==='Confirm'||t==='Yes')
                                                    && btn.offsetParent !== null) {
                                                btn.dispatchEvent(new MouseEvent('click',
                                                    {bubbles: true, cancelable: true}));
                                                return true;
                                            }
                                        }
                                        return false;
                                    }
                                """)
                                page.wait_for_timeout(2000)
                            _zta_del += 1
                        else:
                            _zta_errs.append("Delete menu item not found in dropdown")
                            break
                    if _zta_del:
                        _persist("zta_profiles", "completed",
                                 f"Deleted {_zta_del} ZTA profile(s) ✓")
                        log_fn(f"[scc-reset] zta_profiles: deleted {_zta_del} ✓")
                    elif _zta_errs:
                        _persist("zta_profiles", "failed",
                                 f"Browser: {'; '.join(_zta_errs)}")
                        log_fn(f"[scc-reset] zta_profiles errors: {_zta_errs}")
                    else:
                        _persist("zta_profiles", "completed",
                                 "No custom ZTA profiles found (browser confirmed clean)")
                        log_fn("[scc-reset] zta_profiles: already clean (browser)")
            except Exception as _e:
                _persist("zta_profiles", "failed", f"Browser error: {str(_e)[:120]}")
                log_fn(f"[scc-reset] zta_profiles browser error: {_e}")

            # ── 1. ravpn_profiles ─────────────────────────────────────────────
            log_fn("[scc-reset] 1/6 ravpn_profiles")
            try:
                # Enter SA first so _sa_url() can extract the org number from the URL
                _enter_secure_access()
                _ravpn_direct = _sa_url("/connect/user-connectivity/vpn")
                _res = _sase_delete_row(
                    [("Connect", "Remote Access"),
                     ("Connect", "Remote Access VPN"),
                     ("Connect", "VPN"),
                     ("Connect", "Network Access")],
                    "PseudoCo_RA_VPN", "2_ravpn",
                    content_checks=["remote access", "vpn profile", "vpn", "profile"],
                    direct_url=_ravpn_direct,
                )
                _detail = {
                    "deleted":          "Deleted PseudoCo_RA_VPN_Profile ✓",
                    "not_found":        "No RAVPN profile found (already clean)",
                    "no_delete_option": "No deletable RAVPN profile (already clean)",
                }.get(_res, _res)
                _persist("ravpn_profiles", "completed", _detail)
                log_fn(f"[scc-reset] ravpn_profiles: {_detail}")
            except Exception as _e:
                _persist("ravpn_profiles", "failed", f"Error: {str(_e)[:120]}")
                log_fn(f"[scc-reset] ravpn_profiles error: {_e}")

            # ── 2. dlp_rules ──────────────────────────────────────────────────
            log_fn("[scc-reset] 2/6 dlp_rules")
            try:
                # DLP page is at /secure/dlppolicy/ within Secure Access.
                # Row is named "AI Guardrails". Three-dot menu → "Delete Rule".
                _enter_secure_access()
                _dlp_url = _sa_url("/secure/dlppolicy/")
                _res = _sase_delete_row(
                    [("Secure", "Data Loss Prevention Policy"),
                     ("Secure", "Data Loss Prevention"),
                     ("Secure", "DLP")],
                    "AI Guardrails", "3_dlp",
                    content_checks=["data loss", "dlp", "guardrail", "rule"],
                    direct_url=_dlp_url,
                )
                _detail = {
                    "deleted":          "Deleted DLP rule (AI Guardrails) ✓",
                    "not_found":        "No DLP rule found (already clean)",
                    "no_delete_option": "DLP rule found but no delete option in menu",
                }.get(_res, _res)
                _persist("dlp_rules",
                         "failed" if _res == "no_delete_option" else "completed",
                         _detail)
                log_fn(f"[scc-reset] dlp_rules: {_detail}")
            except Exception as _e:
                _persist("dlp_rules", "failed", f"Error: {str(_e)[:120]}")
                log_fn(f"[scc-reset] dlp_rules error: {_e}")

            # ── 3. ravpn_ip_pool ──────────────────────────────────────────────
            log_fn("[scc-reset] 3/6 ravpn_ip_pool")
            try:
                # URL: /connect/user-connectivity/vpn → shows "Regions and IP Pools" card
                # with a "Manage" link.  The "Manage servers" button at top-right ALSO
                # contains "Manage", so we must NOT use a selector — instead extract the
                # href of the exact <a>Manage</a> link via JS and navigate directly.
                _enter_secure_access()
                _vpn_url = _sa_url("/connect/user-connectivity/vpn")
                if not _vpn_url:
                    _enter_secure_access()
                    _vpn_url = _sa_url("/connect/user-connectivity/vpn")
                if not _vpn_url:
                    _persist("ravpn_ip_pool", "failed", "Could not resolve SA org URL")
                    log_fn("[scc-reset] ravpn_ip_pool: could not resolve SA org URL")
                else:
                    page.goto(_vpn_url, wait_until="domcontentloaded", timeout=30000)
                    page.wait_for_timeout(3000)
                    try:
                        page.wait_for_load_state("networkidle", timeout=8000)
                    except Exception:
                        pass
                    page.wait_for_timeout(1000)
                    # Close Resources flyout if it opened
                    try:
                        page.keyboard.press("Escape"); page.wait_for_timeout(400)
                    except Exception:
                        pass
                    _shot("4_ippool")
                    # "Manage" is a React Router link — no href, needs dispatchEvent.
                    # Try both exact "Manage" and any <a> containing "Manage" but not "servers".
                    _manage_clicked = page.evaluate("""
                        () => {
                            // STRICT: exact 'Manage' text only — 'Platform Management' (19 chars)
                            // would pass the old length<20 check and gets clicked first (sidebar).
                            // Leaf-node scan first (children.length===0), then non-leaf a/button.
                            for (const el of document.querySelectorAll('*')) {
                                if (el.children.length === 0
                                        && el.textContent.trim() === 'Manage') {
                                    const r = el.getBoundingClientRect();
                                    if (r.width > 0 && r.height > 0) {
                                        el.dispatchEvent(new MouseEvent('click',
                                            {bubbles: true, cancelable: true}));
                                        return el.tagName + ':leaf-manage';
                                    }
                                }
                            }
                            for (const el of document.querySelectorAll('a, button')) {
                                if (el.textContent.trim() === 'Manage') {
                                    const r = el.getBoundingClientRect();
                                    if (r.width > 0 && r.height > 0) {
                                        el.dispatchEvent(new MouseEvent('click',
                                            {bubbles: true, cancelable: true}));
                                        return el.tagName + ':exact-manage';
                                    }
                                }
                            }
                            return false;
                        }
                    """)
                    log_fn(f"[scc-reset] ravpn_ip_pool: Manage click={_manage_clicked}")
                    if not _manage_clicked:
                        # Can't reach the pools sub-page — log all <a> texts for debug
                        _link_texts = page.evaluate("""
                            () => [...document.querySelectorAll('a')]
                                    .map(l => l.textContent.trim())
                                    .filter(t => t.length > 0 && t.length < 40)
                        """)
                        log_fn(f"[scc-reset] ravpn_ip_pool: page links = {_link_texts[:15]}")
                        # No "Manage" link = no custom IP pools configured — already clean.
                        _persist("ravpn_ip_pool", "completed",
                                 "No IP Pools page (Manage link absent) — already clean")
                    else:
                        page.wait_for_timeout(3000)
                        try:
                            page.wait_for_load_state("networkidle", timeout=6000)
                        except Exception:
                            pass
                        _shot("4_ippool_pools")
                        _ip_deleted = 0
                        _ip_builtin = 0
                        for _attempt in range(5):
                            _body = page.inner_text("body").lower()
                            if "system pool" not in _body and "user pool" not in _body:
                                break
                            # Look at EVERY pool row and take the first whose delete
                            # control is enabled. Taking the first matching row made the
                            # loop land on the built-in pool once the lab pool was gone,
                            # and its control never becomes clickable: 3 x 8s timeouts
                            # logged as failures on every POD (2026-10-11).
                            _trash, _skipped = None, 0
                            for _rs in [
                                'tr:has-text("System Pool")', '[role="row"]:has-text("System Pool")',
                                'tr:has-text("User Pool")',   '[role="row"]:has-text("User Pool")',
                                'tr:has-text("PseudoCo")',    '[role="row"]:has-text("PseudoCo")',
                            ]:
                                try:
                                    _rows = [r for r in page.locator(_rs).all()
                                             if r.is_visible(timeout=1500)]
                                except Exception:
                                    continue
                                for _pool_row in _rows:
                                    _t = _ippool_delete_control(_pool_row)
                                    if _t is None:
                                        continue
                                    if _ippool_control_disabled(_t):
                                        _skipped += 1
                                        continue
                                    _trash = _t
                                    break
                                if _trash:
                                    break
                            if not _trash:
                                if _skipped:
                                    _ip_builtin = _skipped
                                    log_fn(f"[scc-reset] ravpn_ip_pool: {_skipped} pool row(s) "
                                           "have a disabled delete control (built-in) — leaving them")
                                else:
                                    log_fn("[scc-reset] ravpn_ip_pool: trash can not found on row")
                                break
                            # A stray overlay (leftover modal, tour tip, etc.) can sit on
                            # top of this button and block the click for the full default
                            # timeout — one such block used to propagate past this loop
                            # and abort the whole item via the outer except. Dismiss any
                            # visible overlay and retry a few times with a shorter timeout
                            # instead.
                            _clicked = False
                            for _click_try in range(3):
                                try:
                                    if page.locator('.cds-modal-overlay').first.is_visible(timeout=500):
                                        page.keyboard.press("Escape")
                                        page.wait_for_timeout(500)
                                except Exception:
                                    pass
                                try:
                                    _trash.click(timeout=8000)
                                    _clicked = True
                                    break
                                except Exception as _click_e:
                                    log_fn(f"[scc-reset] ravpn_ip_pool: click attempt "
                                           f"{_click_try + 1}/3 failed: "
                                           f"{str(_click_e).splitlines()[0][:100]}")
                            if not _clicked:
                                log_fn("[scc-reset] ravpn_ip_pool: could not click actions "
                                       "menu after 3 tries — moving on")
                                break
                            page.wait_for_timeout(1500)
                            _shot("4_ippool_confirm")
                            _confirmed = False
                            for _cs in ['button:has-text("Delete")', 'button:has-text("Confirm")',
                                        'button:has-text("Yes")']:
                                try:
                                    cb = page.locator(_cs).first
                                    if cb.is_visible(timeout=3000):
                                        cb.click(); page.wait_for_timeout(2500)
                                        _ip_deleted += 1; _confirmed = True; break
                                except Exception:
                                    continue
                            if not _confirmed:
                                log_fn("[scc-reset] ravpn_ip_pool: confirm dialog not found")
                                break
                        if _ip_deleted:
                            _persist("ravpn_ip_pool", "completed",
                                     f"Deleted {_ip_deleted} IP pool(s) ✓")
                        else:
                            _body_final = page.inner_text("body").lower()
                            if _ip_builtin:
                                _persist("ravpn_ip_pool", "completed",
                                         f"Only built-in IP pool(s) left ({_ip_builtin}, not deletable)")
                            elif "system pool" in _body_final or "user pool" in _body_final:
                                _persist("ravpn_ip_pool", "failed",
                                         "IP pool rows found but could not delete — check screenshots")
                            else:
                                _persist("ravpn_ip_pool", "completed",
                                         "No IP pool found (already clean)")
                        log_fn(f"[scc-reset] ravpn_ip_pool: "
                               + (f"Deleted {_ip_deleted} IP pool(s) ✓" if _ip_deleted
                                  else "No IP pool found (already clean)"))
            except Exception as _e:
                _persist("ravpn_ip_pool", "failed", f"Error: {str(_e)[:120]}")
                log_fn(f"[scc-reset] ravpn_ip_pool error: {_e}")

            # ── 4. duo_saml ───────────────────────────────────────────────────
            log_fn("[scc-reset] 4/6 duo_saml")
            try:
                # Page: Configuration Management → Directories section has "Duo [Duo]" accordion;
                # SSO authentication section has "DuoSSO [SAML]" accordion.
                # PROBLEM: Playwright .click() doesn't trigger React accordion — use JS evaluate.
                # Flow per profile: JS-click accordion header → wait for expansion →
                # JS-click "Edit" link → scroll bottom → click Delete button.
                _enter_secure_access()
                _saml_url = _sa_url("/connect/users-and-groups/samlmanagement")
                if not _saml_url:
                    _enter_secure_access()
                    _saml_url = _sa_url("/connect/users-and-groups/samlmanagement")
                if not _saml_url:
                    _persist("duo_saml", "failed", "Could not resolve SA org URL")
                    log_fn("[scc-reset] duo_saml: could not resolve SA org URL")
                else:
                    _deleted_saml = []
                    _failed_saml  = []
                    for _profile in ["Duo"]:   # DuoSSO cascades when Duo is deleted
                        page.goto(_saml_url, wait_until="domcontentloaded", timeout=30000)
                        page.wait_for_timeout(3000)
                        try:
                            page.wait_for_load_state("networkidle", timeout=8000)
                        except Exception:
                            pass
                        page.wait_for_timeout(1000)
                        try:
                            page.keyboard.press("Escape"); page.wait_for_timeout(400)
                        except Exception:
                            pass
                        _shot(f"5_{_profile.lower()}_nav")
                        # Poll up to ~15s for React content to render the Directories section.
                        # domcontentloaded fires early; the accordion items load via API calls
                        # and may take several seconds to appear in the DOM.
                        # IMPORTANT: check the Directories SECTION text only, not the full body.
                        # The left nav always contains "Duo Security" which causes a false match
                        # on the full body even when the Directories section is completely empty.
                        _body = ""
                        _dirs_text = ""
                        for _pi in range(5):  # 5 × 3s = 15s max
                            _body = page.evaluate("() => document.body.textContent") or ""
                            # Scoped check: walk up 5 levels from the "Directories" heading
                            try:
                                _dirs_el = page.locator('text="Directories"').first
                                if _dirs_el.is_visible(timeout=1000):
                                    _dirs_text = (_dirs_el.evaluate(
                                        "el => { let p=el; for(let i=0;i<5;i++){p=p.parentElement;} return p.textContent||''; }"
                                    ) or "").lower()
                            except Exception:
                                _dirs_text = ""
                            # Use scoped text if available, fall back to full body
                            _search_text = _dirs_text if _dirs_text else _body.lower()
                            if _profile.lower() in _search_text:
                                break
                            if _pi < 4:
                                log_fn(f"[scc-reset] {_profile}: waiting for content"
                                       f" (attempt {_pi+1}/5, {len(_body)} chars so far)...")
                                page.wait_for_timeout(3000)
                        _search_text = _dirs_text if _dirs_text else _body.lower()
                        if _profile.lower() not in _search_text:
                            # Not found after 15s — distinguish truly-clean vs page-not-rendered
                            _page_loaded = len(_body) > 500
                            if _page_loaded:
                                log_fn(f"[scc-reset] {_profile}: not found in Directories section"
                                       f" after 15s ({len(_body)} chars body) — already clean")
                                continue  # truly not there
                            else:
                                log_fn(f"[scc-reset] {_profile}: page did not render"
                                        f" (only {len(_body)} chars) — marking failed")
                                _failed_saml.append(_profile)
                                continue
                        # Use JS to find the accordion toggle by its DIRECT text node.
                        # React Router accordions don't respond to Playwright .click() —
                        # use dispatchEvent(MouseEvent) which propagates through React's
                        # synthetic event system properly.
                        # Direct text node scan avoids matching nested child text.
                        # ── Accordion toggle: try Playwright click first, JS row-walk fallback ──
                        # Root cause of previous failures: single 'click' dispatchEvent on a
                        # leaf text node doesn't expand the accordion.  Fix:
                        # 1. Playwright .click() on aria-expanded/role="button" selectors (trusted event).
                        # 2. JS fallback: walk UP from leaf node to the full-width row container
                        #    (width>600, height 40-100px) and fire the complete event sequence
                        #    pointerdown→mousedown→pointerup→mouseup→click so React sees a real interaction.
                        _toggled = None
                        # ── Accordion expand: click the chevron at the RIGHT of the row ──
                        # The SAML page accordion toggle is a chevron at the FAR RIGHT of
                        # the row — NOT the row center.  Strategy:
                        #   1. Find Y coord of "Duo" text node
                        #   2. Scan all interactive elements at that row Y (±40px)
                        #   3. Take the rightmost one (chevron) → page.mouse.click() (trusted)
                        #   4. Fallback: click right edge of the wide row div
                        _excl_acc = "DuoSSO" if _profile == "Duo" else ""
                        # Exclude nav sidebar entries: "Duo Security" appears as a nav link
                        # and matches t.startsWith('Duo '), causing the Y-coord lookup to land
                        # on the left nav (~x=140) instead of the Directories accordion row.
                        _excl_js  = (
                            f"if (t.startsWith('{_excl_acc}') || t === 'Duo Security'"
                            f" || t.startsWith('Duo Security ')) continue;"
                            if _excl_acc else
                            "if (t === 'Duo Security' || t.startsWith('Duo Security ')) continue;"
                        )
                        _btn_info = page.evaluate(f"""
                            () => {{
                                // Step 1: Y coord of the profile text node
                                const walker = document.createTreeWalker(
                                    document.body, NodeFilter.SHOW_TEXT);
                                let profileY = null;
                                while (walker.nextNode()) {{
                                    const node = walker.currentNode;
                                    const t = node.textContent.trim();
                                    if (t !== '{_profile}' && !t.startsWith('{_profile} ')) continue;
                                    {_excl_js}
                                    const par = node.parentElement;
                                    if (!par) continue;
                                    const r = par.getBoundingClientRect();
                                    if (r.width > 0 && r.height > 0) {{
                                        profileY = r.top + r.height / 2; break;
                                    }}
                                }}
                                if (profileY === null) return {{err: 'no-text-found'}};
                                // Step 2: rightmost interactive element within ±40px of profileY
                                let best = null, bestX = -1;
                                const sels = 'button,[role="button"],a,'
                                    + '[class*="chevron"],[class*="arrow"],'
                                    + '[class*="toggle"],[class*="expand"]';
                                for (const el of document.querySelectorAll(sels)) {{
                                    const r = el.getBoundingClientRect();
                                    if (r.width <= 0 || r.height <= 0) continue;
                                    if (Math.abs((r.top + r.height/2) - profileY) > 40) continue;
                                    const cx = r.left + r.width/2;
                                    if (cx > bestX) {{ best = r; bestX = cx; }}
                                }}
                                if (best) return {{x: best.left + best.width/2,
                                                  y: best.top + best.height/2,
                                                  src: 'rightmost-btn'}};
                                // Step 3: fallback — right edge of the wide row div
                                const walker2 = document.createTreeWalker(
                                    document.body, NodeFilter.SHOW_TEXT);
                                while (walker2.nextNode()) {{
                                    const node = walker2.currentNode;
                                    const t = node.textContent.trim();
                                    if (t !== '{_profile}' && !t.startsWith('{_profile} ')) continue;
                                    {_excl_js}
                                    let el = node.parentElement;
                                    while (el && el !== document.body) {{
                                        const r = el.getBoundingClientRect();
                                        if (r.width > 600 && r.height >= 30 && r.height < 110) {{
                                            return {{x: r.right - 25, y: r.top + r.height/2,
                                                     src: 'row-right-edge'}};
                                        }}
                                        el = el.parentElement;
                                    }}
                                }}
                                return {{err: 'no-clickable-found'}};
                            }}
                        """)
                        if _btn_info and _btn_info.get('x') and _btn_info.get('y'):
                            page.mouse.click(_btn_info['x'], _btn_info['y'])
                            _toggled = f"mouse:{_btn_info.get('src','?')}:{_profile}"
                            log_fn(f"[scc-reset] {_profile}: mouse.click"
                                   f" src={_btn_info.get('src','?')}"
                                   f" x={_btn_info['x']:.0f} y={_btn_info['y']:.0f}")
                        else:
                            log_fn(f"[scc-reset] {_profile}: btn_info={_btn_info}")
                        if not _toggled:
                            # Fallback: Playwright locator for accordion-related buttons
                            _excl_fa = "DuoSSO" if _profile == "Duo" else ""
                            for _acc_sel in [
                                f'button[class*="accordion"]:has-text("{_profile}")',
                                f'[class*="accordion"] button',
                                f'li:has-text("{_profile}") button',
                            ]:
                                try:
                                    _cands = page.locator(_acc_sel).all()
                                    for _cand in _cands:
                                        _ctxt = (_cand.text_content() or "").strip()
                                        if _excl_fa and _excl_fa in _ctxt:
                                            continue
                                        _bb = _cand.bounding_box()
                                        if _bb and _bb['width'] > 0:
                                            page.mouse.click(
                                                _bb['x'] + _bb['width'] / 2,
                                                _bb['y'] + _bb['height'] / 2)
                                            _toggled = f"mouse:locator-bb:{_profile}"
                                            log_fn(f"[scc-reset] {_profile}: mouse.click"
                                                   f" locator-bb {_acc_sel[:30]}")
                                            break
                                    if _toggled:
                                        break
                                except Exception as _te:
                                    log_fn(f"[scc-reset] {_profile}: locator-bb"
                                           f" {_acc_sel[:30]}: {_te}")
                                    continue
                        page.wait_for_timeout(3000)
                        _shot(f"5_{_profile.lower()}_expanded")
                        # Gate on actual expansion — only proceed if Edit link is visible.
                        # A set _toggled does NOT mean the accordion expanded; the edit link
                        # appearing is the only reliable confirmation.
                        _edit_visible = False
                        try:
                            _edit_visible = page.locator(
                                'a:has-text("Edit"), button:has-text("Edit")'
                            ).first.is_visible(timeout=2000)
                        except Exception:
                            pass
                        log_fn(f"[scc-reset] {_profile}: toggled={_toggled!r}"
                               f" edit_visible={_edit_visible}")
                        if not _edit_visible:
                            log_fn(f"[scc-reset] {_profile}: accordion did not expand — mark failed")
                            _failed_saml.append(_profile)
                            continue
                        log_fn(f"[scc-reset] {_profile}: toggled={_toggled!r}"
                               f" edit_visible={_edit_visible}")
                        # ── Click "Edit" link (text may be "✎ Edit" — use has-text not exact) ──
                        _edited = False
                        try:
                            for _edit_sel in [
                                'a:has-text("Edit")',
                                'button:has-text("Edit")',
                                '[class*="edit"]:visible',
                            ]:
                                _el = page.locator(_edit_sel).first
                                if _el.count() > 0 and _el.is_visible(timeout=1500):
                                    _el.click(force=True); _edited = True; break
                        except Exception:
                            pass
                        if not _edited:
                            _edited = page.evaluate("""
                                () => {
                                    const els = [...document.querySelectorAll('a, button')];
                                    const e = els.find(el =>
                                        el.textContent.includes('Edit')
                                        && el.offsetParent !== null);
                                    if (e) {
                                        e.dispatchEvent(new MouseEvent('click',
                                            {bubbles: true, cancelable: true}));
                                        return true;
                                    }
                                    return false;
                                }
                            """)
                        page.wait_for_timeout(2500)
                        _shot(f"5_{_profile.lower()}_edit")
                        # Scroll to bottom to reveal Cancel / Delete / Save buttons
                        page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                        page.wait_for_timeout(800)
                        try:
                            page.wait_for_selector(
                                'button:has-text("Cancel"), button:has-text("Delete")',
                                timeout=4000)
                        except Exception:
                            pass
                        # Click Delete button
                        _del_clicked = False
                        for _ds in ['button:has-text("Delete")',
                                    'button[class*="danger"]:has-text("Delete")']:
                            try:
                                _d = page.locator(_ds).first
                                if _d.is_visible(timeout=2000):
                                    _d.click(); page.wait_for_timeout(1500)
                                    _del_clicked = True; break
                            except Exception:
                                continue
                        if not _del_clicked:
                            # JS fallback for Delete button
                            _del_clicked = page.evaluate("""
                                () => {
                                    const btns = [...document.querySelectorAll('button')];
                                    const b = btns.find(el => el.textContent.trim() === 'Delete'
                                                              && el.offsetParent !== null);
                                    if (b) { b.click(); return true; }
                                    return false;
                                }
                            """)
                            page.wait_for_timeout(1500)
                        if not _del_clicked:
                            log_fn(f"[scc-reset] {_profile}: Delete button not found — mark failed")
                            _failed_saml.append(_profile)
                            continue
                        _shot(f"5_{_profile.lower()}_confirm")
                        # ── Confirmation dialog: check mandatory checkbox, then click
                        # the dialog's own Delete button (NOT the form's Delete button).
                        # The form also has a Delete button behind the overlay — using
                        # .first picks whichever appears first in DOM which may be wrong.
                        # Fix: check checkbox → wait 1.5s for React to enable button →
                        # find the TOPMOST visible Delete button by Y coord (dialog is
                        # centered higher on page than the form's bottom button).
                        try:
                            for _cb_sel in [
                                'dialog input[type="checkbox"]',
                                '[role="dialog"] input[type="checkbox"]',
                                'input[type="checkbox"]',
                            ]:
                                _dlg_cb = page.locator(_cb_sel).first
                                if _dlg_cb.count() > 0 and _dlg_cb.is_visible(timeout=1500):
                                    if not _dlg_cb.is_checked():
                                        _dlg_cb.click(force=True)
                                        page.wait_for_timeout(1500)  # wait for React to enable btn
                                        log_fn(f"[scc-reset] {_profile}: checked 'I understand' checkbox")
                                    break
                        except Exception:
                            pass
                        # Click the dialog's Delete button — find it by lowest Y (topmost on page)
                        _conf_clicked = False
                        try:
                            _all_del = page.locator('button:has-text("Delete")').all()
                            _best_btn = None
                            _best_y   = 99999
                            # NOT _db: that is the module-level DB helper, and binding
                            # it here makes it a local of this whole function, so the
                            # _db() call in the ise_pxgrid invalidation below raised
                            # UnboundLocalError whenever this loop had not run. The
                            # pxGrid integration was deleted, the invalidation that
                            # should have followed it never happened, and the item
                            # reported as needing attention.
                            for _delbtn in _all_del:
                                try:
                                    _dbb = _delbtn.bounding_box()
                                    if _dbb and _dbb['y'] < _best_y and _dbb['width'] > 0:
                                        _best_btn = _delbtn
                                        _best_y   = _dbb['y']
                                except Exception:
                                    pass
                            if _best_btn:
                                _bbx = _best_btn.bounding_box()
                                page.mouse.click(
                                    _bbx['x'] + _bbx['width'] / 2,
                                    _bbx['y'] + _bbx['height'] / 2)
                                _conf_clicked = True
                                log_fn(f"[scc-reset] {_profile}: clicked dialog Delete"
                                       f" at x={_bbx['x']:.0f} y={_best_y:.0f}")
                        except Exception as _ce:
                            log_fn(f"[scc-reset] {_profile}: dialog-delete error: {_ce}")
                        if not _conf_clicked:
                            for _cs in ['button:has-text("Delete")', 'button:has-text("Confirm")',
                                        'button:has-text("Yes")']:
                                try:
                                    cb = page.locator(_cs).first
                                    if cb.is_visible(timeout=1500):
                                        cb.click(force=True); _conf_clicked = True; break
                                except Exception:
                                    continue
                        page.wait_for_timeout(4000)
                        # ── Post-delete verification: reload and confirm Duo row is gone ──
                        page.goto(_saml_url, wait_until="domcontentloaded", timeout=30000)
                        page.wait_for_timeout(3000)
                        try:
                            page.wait_for_load_state("networkidle", timeout=6000)
                        except Exception:
                            pass
                        _verify_body = (page.evaluate("() => document.body.textContent") or "").lower()
                        _profile_gone = _profile.lower() not in _verify_body
                        # Refined: check just the Directories section text via parent-walk
                        _dirs_section = ""
                        try:
                            _dirs_el = page.locator('text="Directories"').first
                            if _dirs_el.is_visible(timeout=2000):
                                _dirs_section = (_dirs_el.evaluate(
                                    "el => { let p=el; for(let i=0;i<5;i++){p=p.parentElement;} return p.textContent||''; }"
                                ) or "").lower()
                        except Exception:
                            pass
                        _duo_gone_verified = (
                            _profile.lower() not in _dirs_section
                            if _dirs_section
                            else _profile_gone
                        )
                        _shot(f"5_{_profile.lower()}_verify")
                        log_fn(f"[scc-reset] {_profile}: post-delete verify gone={_duo_gone_verified}"
                               f" conf_clicked={_conf_clicked}")
                        if not _duo_gone_verified:
                            log_fn(f"[scc-reset] {_profile}: still present after delete — mark failed")
                            _failed_saml.append(_profile)
                            continue
                        _deleted_saml.append(_profile)
                        log_fn(f"[scc-reset] {_profile}: deleted and verified ✓")
                    # DuoSSO deletes itself automatically when Duo directory is removed —
                    # no separate check needed.
                    if _failed_saml:
                        _persist("duo_saml", "failed",
                                 f"Could not delete: {', '.join(_failed_saml)} — check screenshots")
                    elif _deleted_saml:
                        _persist("duo_saml", "completed",
                                 f"Deleted Duo directory ✓ (DuoSSO removes itself automatically)")
                    else:
                        _persist("duo_saml", "completed",
                                 "No Duo directory found (already clean)")
                    log_fn(f"[scc-reset] duo_saml: deleted={_deleted_saml} failed={_failed_saml}")
            except Exception as _e:
                _persist("duo_saml", "failed", f"Error: {str(_e)[:120]}")
                log_fn(f"[scc-reset] duo_saml error: {_e}")

            # ── 5. ise_pxgrid ─────────────────────────────────────────────────
            log_fn("[scc-reset] 5/6 ise_pxgrid")
            try:
                # Go straight to the Active Integrations table. Clicking
                # "Platform Management" -> "Integrations" then hunting for a
                # "My Integrations" tab lands on a view whose table is empty, so
                # this reported "No ISE integration found (already clean)" while
                # SCC still held ISE-POD-POD-17-5892 — verified right after a reset
                # on 2026-08-30. A reset that reports clean while leaving the object
                # behind hands the next lab a dirty org: worse than failing outright.
                page.goto(
                    "https://security.cisco.com/integrations/main/my-integrations"
                    + (f"?enterpriseId={_eid}" if _eid else ""),
                    wait_until="domcontentloaded", timeout=60000)
                page.wait_for_timeout(6000)
                _shot("6_ise")
                
                # Absence only means anything once the table has rendered.
                _rendered = False
                for _try in range(8):
                    _body = page.inner_text("body").lower()
                    if "integration" in _body and len(_body.strip()) > 200:
                        _rendered = True
                        break
                    page.wait_for_timeout(4000)
                if not _rendered:
                    raise RuntimeError("Integrations table never rendered — cannot tell "
                                       "whether an ISE integration exists")
                
                _body = page.inner_text("body").lower()
                _deleted = False
                if "ise" in _body:
                    try:
                        _row = page.locator('tr').filter(has_text="ISE").first
                        _row.locator('button').last.click(force=True, timeout=4000)
                        page.wait_for_timeout(600)
                        for _ds in ['[role="menuitem"]:has-text("Delete")', 'button:has-text("Delete")',
                                    '[role="menuitem"]:has-text("Remove")', 'a:has-text("Delete")']:
                            try:
                                d = page.locator(_ds).first
                                if d.is_visible(timeout=1500):
                                    d.click(); page.wait_for_timeout(800)
                                    for _cs in ['button:has-text("Delete")', 'button:has-text("Yes")', 'button:has-text("Confirm")']:
                                        try:
                                            cb = page.locator(_cs).first
                                            if cb.is_visible(timeout=2000):
                                                cb.click(); page.wait_for_timeout(1500); break
                                        except Exception: continue
                                    _deleted = True; break
                            except Exception: continue
                    except Exception as _ie:
                        log_fn(f"[scc-reset] ise row error: {_ie}")
                # Re-read before claiming clean: "clean" must mean the table shows no
                # ISE row, not merely that we found none to click.
                page.goto(
                    "https://security.cisco.com/integrations/main/my-integrations"
                    + (f"?enterpriseId={_eid}" if _eid else ""),
                    wait_until="domcontentloaded", timeout=60000)
                page.wait_for_timeout(6000)
                _remaining = page.evaluate(
                    """() => Array.from(document.querySelectorAll('tr'))
                           .filter(r => /\\bISE\\b|pxgrid/i.test(r.innerText || '')).length""")
                if _remaining:
                    _detail = f"FAIL: {_remaining} ISE integration(s) still present after reset"
                else:
                    _detail = "Deleted ISE/pxGrid integration ✓" if _deleted else "No ISE integration found (already clean)"
                # Status must follow the finding: persisting "completed" alongside a
                # FAIL detail is how a dirty org reads as a clean one on the card.
                _persist("ise_pxgrid", "failed" if _remaining else "completed", _detail)
                log_fn(f"[scc-reset] ise_pxgrid: {_detail}")

                # Invalidate the ISE card steps this deletion just falsified.
                #
                # Deleting the SCC-side integration leaves ise_steps still saying
                # "completed", and the card treats completed/skipped as done and
                # skips them — ?from_step= does not override that either. So the
                # DB kept describing integrations the reset had removed and there
                # was NO path back except editing rows by hand. On 2026-09-01
                # POD-24 ended with nothing in its ISE Integration Catalog while
                # every step read green, and its "rebuild" exited in about a
                # second having skipped all five.
                #
                # pxGrid Cloud registration is ISE-side and survives this (both
                # PODs read Connected/Active immediately afterwards), so
                # ise_pxgrid_register is deliberately NOT reset — only the SCC
                # integration and what depends on it.
                if _deleted:
                    _INVALIDATED = ("ise_scc_integrate", "ise_scc_deactivate_reactivate",
                                    "ise_cdfmc_integrate", "ise_sgt_verify")
                    try:
                        _ic = _db()
                        _ic.execute(
                            "UPDATE ise_steps SET status='pending', result='', "
                            "started_at=NULL, completed_at=NULL WHERE pod_id=? AND "
                            f"step_name IN ({','.join('?' * len(_INVALIDATED))})",
                            (pod_id, *_INVALIDATED))
                        _n = _ic.total_changes
                        _ic.commit(); _ic.close()
                        log_fn(f"[scc-reset] reset {_n} ISE card step(s) to pending — "
                               f"the integration they recorded no longer exists")
                    except sqlite3.Error as _re_e:
                        # Loud, because silently leaving them green is the bug.
                        log_fn(f"[scc-reset] WARNING: could not reset ISE card steps "
                               f"({_re_e}) — they still claim integrations that were "
                               f"just deleted; reset them before re-running the card")
            except Exception as _e:
                _persist("ise_pxgrid", "failed", f"Error: {str(_e)[:120]}")
                log_fn(f"[scc-reset] ise_pxgrid error: {_e}")

            # ── 6. te_integration ─────────────────────────────────────────────
            log_fn("[scc-reset] 6/6 te_integration")
            try:
                _go(["Experience and Insights", "Account Management"])
                if "account management" not in page.inner_text("body").lower():
                    _go(["Experience", "Account Management"])
                _shot("7_te")
                _body = page.inner_text("body").lower()
                _deleted = False
                if "thousandeyes" in _body or "thousand eyes" in _body:
                    _r = _delete_named_row("ThousandEyes")
                    if _r != "deleted":
                        # ThousandEyes may use Disconnect/Unlink instead of Delete
                        for _btn in ["Disconnect", "Unlink", "Remove"]:
                            try:
                                b = page.locator(f'button:has-text("{_btn}")').first
                                if b.is_visible(timeout=1500):
                                    b.click(); page.wait_for_timeout(1000)
                                    for _cs in ['button:has-text("Confirm")', 'button:has-text("Yes")', 'button:has-text("Delete")']:
                                        try:
                                            cb = page.locator(_cs).first
                                            if cb.is_visible(timeout=2000):
                                                cb.click(); page.wait_for_timeout(1500); break
                                        except Exception: continue
                                    _deleted = True; break
                            except Exception: continue
                    else:
                        _deleted = True
                _detail = "Deleted ThousandEyes integration ✓" if _deleted else "No ThousandEyes integration found (already clean)"
                _persist("te_integration", "completed", _detail)
                log_fn(f"[scc-reset] te_integration: {_detail}")
            except Exception as _e:
                _persist("te_integration", "failed", f"Error: {str(_e)[:120]}")
                log_fn(f"[scc-reset] te_integration error: {_e}")

        finally:
            browser.close()

    return True, "SCC manual reset automation complete — all 7 items processed"


@app.route("/api/ise/scc-complete", methods=["POST"])
def api_ise_scc_complete():
    """Called by the Docker ISE container after getting the OTP from ISE.
    Runs SCC Platform Integrations Playwright navigation on the HOST (not Docker)
    because Docker's VPN routing breaks Okta silent-renew in headless Chromium.
    Returns {ok, message} — DB status is updated by the calling container.
    """
    data = request.get_json(silent=True) or {}
    pod_id = data.get("pod_id", "")
    otp_token = data.get("otp_token", "")
    if not pod_id or not otp_token:
        return jsonify({"ok": False, "message": "pod_id and otp_token required"}), 400

    # A missing session file is no longer fatal — _host_scc_open mints one from
    # the org's iDAC URL and treats this file only as a fallback.
    session_path = DATA_DIR / "data" / f"scc_session_{pod_id}.json"

    log(pod_id, f"[scc-nav] Host SCC nav starting for {pod_id} (OTP: {otp_token[:12]}...)")

    def _lf(msg):
        log(pod_id, msg)

    ok, message = _host_scc_integrate(pod_id, otp_token, str(session_path), _lf)
    log(pod_id, f"[scc-nav] {'OK' if ok else 'FAIL'}: {message}")
    return jsonify({"ok": ok, "message": message})


_scc_refresh_thread = [None]  # track running refresh thread
_scc_reset_all_state = {        # track global SCC reset-all progress
    "running": False, "current": "", "done": 0, "total": 0, "errors": []
}


def _dispatch_host_job(slots, pod_id, name, job, queued_logged, log_prefix, what,
                       inflight):
    """Start job() in its own thread when a worker slot is free.

    Returns True if started (caller then removes the trigger file), False if
    every worker is busy or this POD already has a job in flight — the trigger
    file stays on disk, so the request stays queued and is picked up on a later
    pass, still subject to its age limit. Each watcher used to run its host
    half inline, one POD at a time, so every POD behind the first waited in
    line (2026-09-28: POD-5 waited 12 min for step 5; step 2 queues risked the
    5-min drop). One job per POD at a time, so a re-run cannot race itself.
    """
    with _host_jobs_lock:
        if pod_id in inflight:
            return False
        if not slots.acquire(blocking=False):
            if pod_id not in queued_logged:
                queued_logged.add(pod_id)
                log(pod_id, f"{log_prefix} queued — all {what} workers busy")
            return False
        inflight.add(pod_id)
        queued_logged.discard(pod_id)

    def _run():
        try:
            job()
        except Exception as _e:
            try:
                log(pod_id, f"{log_prefix} worker error: {_e}")
            except Exception:
                pass
        finally:
            with _host_jobs_lock:
                inflight.discard(pod_id)
            slots.release()

    threading.Thread(target=_run, daemon=True, name=f"{name}-{pod_id}").start()
    return True


_host_jobs_lock = threading.Lock()


# ISE step 2 host half: ~1.5-2 min per POD (2026-09-28). The card waits 600s
# for our result, so a request may queue up to SCC_OTP_MAX_AGE_S; it used to be
# dropped silently at 300s — earlier than the card itself gives up.
SCC_NAV_WORKERS = 2
SCC_OTP_MAX_AGE_S = 540
_scc_nav_slots = threading.Semaphore(SCC_NAV_WORKERS)
_scc_nav_inflight = set()


def _scc_nav_job(_pod_id, _otp):
    log(_pod_id, f"[scc-nav] Watcher picked up OTP for {_pod_id} — running host SCC nav")
    # No longer gated on the session file existing: _host_scc_open
    # mints a fresh session from the org's iDAC URL and only falls
    # back to this file. Refusing here was what turned a missing
    # 12-hour session into "No SCC session file for POD-xx" on
    # three of the five ISE steps.
    _session_path = DATA_DIR / "data" / f"scc_session_{_pod_id}.json"
    _ok, _msg = _host_scc_integrate(_pod_id, _otp, str(_session_path),
                                    lambda m: log(_pod_id, m))
    _res = {"ok": _ok, "message": _msg}
    log(_pod_id, f"[scc-nav] {'OK' if _res['ok'] else 'FAIL'}: {_res['message']}")
    # Write result for container to pick up
    _result_path = DATA_DIR / "data" / f"ise_scc_result_{_pod_id}.json"
    _result_path.write_text(json.dumps(_res))


def _scc_otp_watcher():
    """Background thread: watch for ise_scc_otp_*.json files written by Docker container.
    When found, run SCC Playwright nav on host (outside VPN), write result file.
    Uses shared volume /pipeline/host-data/ = data/ on host.
    Up to SCC_NAV_WORKERS PODs are handled at once.
    """
    import glob as _glob
    _queued = set()
    while True:
        try:
            for _otp_file in _glob.glob(str(DATA_DIR / "data" / "ise_scc_otp_*.json")):
                try:
                    _data = json.loads(Path(_otp_file).read_text())
                    _pod_id = _data.get("pod_id", "")
                    _otp = _data.get("otp_token", "")
                    _ts = _data.get("ts", 0)
                    if not _pod_id or not _otp:
                        continue
                    _age = time.time() - _ts
                    if _age > SCC_OTP_MAX_AGE_S:
                        Path(_otp_file).unlink(missing_ok=True)
                        _queued.discard(_pod_id)
                        log(_pod_id, f"[scc-nav] dropped an OTP request that waited "
                                     f"{int(_age)}s (limit {SCC_OTP_MAX_AGE_S}s) — "
                                     f"re-run ISE step 2")
                        continue
                    if _dispatch_host_job(_scc_nav_slots, _pod_id, "scc-nav",
                                          lambda p=_pod_id, o=_otp: _scc_nav_job(p, o),
                                          _queued, "[scc-nav]", "SCC nav",
                                          _scc_nav_inflight):
                        # Remove signal file so we don't process twice
                        Path(_otp_file).unlink(missing_ok=True)
                except Exception as _e:
                    try:
                        log("SCC_WATCHER", f"[scc-nav] watcher error processing {_otp_file}: {_e}")
                    except Exception:
                        pass
        except Exception:
            pass
        time.sleep(2)


threading.Thread(target=_scc_otp_watcher, daemon=True, name="scc-otp-watcher").start()

# `kill -USR1 <dashboard pid>` writes every thread's stack to stderr
# (dashboard.log). 2026-10-26: two SCC-nav workers hung before logging a line
# and held both slots, so six PODs' ISE step 2 timed out behind them — and
# py-spy needs root on macOS, so there was no way to see where they were.
import faulthandler as _faulthandler
import signal as _signal
_faulthandler.register(_signal.SIGUSR1, all_threads=True)


# ── SCC Manual Reset Automation endpoint ──────────────────────────────────────

@app.route("/api/scc/manual-reset/<pod_id>", methods=["POST"])
def api_scc_manual_reset(pod_id):
    """Run API-based SCC reset (6 items) then Playwright automation (7 items) in a background thread."""

    def _run():
        # ── Phase 1: API-based checks (access policy, NTGs, ZTA, private resources, DNS, EPP) ──
        try:
            import sys, os as _os, importlib
            log(pod_id, "[scc-reset] Phase 1: running API-based checks (6 items)...")
            sys.path.insert(0, str(Path(__file__).parent))
            _db_path = str(Path(__file__).parent / "data" / "pod_state.db")
            _os.environ["POD_ID"] = pod_id
            _os.environ["DB_PATH"] = _db_path
            _os.environ["SCC_KEYS_DIR"] = str(Path(__file__).parent / "data" / "scc_keys")
            import onboard_router
            importlib.reload(onboard_router)
            # Pass explicitly — this Flask process is multi-threaded and
            # os.environ is shared across concurrent requests for other PODs.
            ok, result = onboard_router.phase_scc_reset_check(
                pod_id=pod_id, db_path=_db_path)
            log(pod_id, f"[scc-reset] API checks done: {result}")
        except Exception as _e:
            log(pod_id, f"[scc-reset] API checks error: {_e}")

        # ── Phase 2: Playwright automation (logging, RAVPN, DLP, IP pool, Duo, ISE, TE) ──
        try:
            ok, msg = _scc_auto_reset_manual(pod_id, lambda m: log(pod_id, m))
            log(pod_id, f"[scc-reset] Done: {msg}")
        except Exception as _e:
            log(pod_id, f"[scc-reset] Uncaught error: {_e}")

        # ── Sync pipeline_steps so the main pipeline badge goes green ─────────
        # api_scc_manual_reset runs outside the Docker pipeline container so
        # report_step() in onboard.py is never called.  After both phases finish,
        # check scc_checklist: if no failed items, mark the pipeline step completed.
        try:
            import sqlite3 as _sq_ps
            _db_path = str(Path(__file__).parent / "data" / "pod_state.db")
            with contextlib.closing(_sq_ps.connect(_db_path)) as _c_ps, _c_ps:
                _failed = _c_ps.execute(
                    "SELECT COUNT(*) FROM scc_checklist WHERE pod_id=? AND status='failed'",
                    (pod_id,)
                ).fetchone()[0]
                _step_status = "completed" if _failed == 0 else "skipped"
                _step_result = ("all 13 items OK" if _failed == 0
                                else f"WARN: {_failed} item(s) failed")
                _c_ps.execute(
                    "INSERT OR REPLACE INTO pipeline_steps "
                    "(pod_id, step_name, status, started_at, completed_at, result) "
                    "VALUES (?, 'scc_reset_check', ?, "
                    "COALESCE((SELECT started_at FROM pipeline_steps WHERE pod_id=? AND step_name='scc_reset_check'), datetime('now')), "
                    "datetime('now'), ?)",
                    (pod_id, _step_status, pod_id, _step_result)
                )
                _c_ps.execute(
                    "UPDATE pods SET updated_at=datetime('now') WHERE pod_id=?", (pod_id,)
                )
            log(pod_id, f"[scc-reset] pipeline_steps.scc_reset_check → {_step_status} ({_step_result})")
        except Exception as _e:
            log(pod_id, f"[scc-reset] pipeline_steps update error: {_e}")

    threading.Thread(target=_run, daemon=True, name=f"scc-manual-reset-{pod_id}").start()
    return jsonify({"status": "started", "pod_id": pod_id})


@app.route("/api/scc/reset-all", methods=["POST"])
def api_scc_reset_all():
    """Run the full SCC reset (Phase 1 API + Phase 2 browser) for every active POD
    that has scc_org configured.  Runs sequentially in a background thread so the
    browser is never used by two PODs at once.  Progress tracked in _scc_reset_all_state."""
    global _scc_reset_all_state

    if _scc_reset_all_state["running"]:
        return jsonify({"status": "already_running",
                        "message": "Reset-all already in progress — check Live Logs"}), 409

    db_path = str(Path(__file__).parent / "data" / "pod_state.db")
    try:
        import sqlite3 as _sq_ra
        with contextlib.closing(_sq_ra.connect(db_path)) as _c_ra, _c_ra:
            _c_ra.row_factory = _sq_ra.Row
            pod_rows = _c_ra.execute(
                "SELECT pod_id FROM pods WHERE scc_org IS NOT NULL AND scc_org != '' "
                "ORDER BY pod_id"
            ).fetchall()
        pod_ids = [r["pod_id"] for r in pod_rows]
    except Exception as e:
        return jsonify({"status": "error", "message": f"DB error: {e}"}), 500

    if not pod_ids:
        return jsonify({"status": "error",
                        "message": "No PODs with scc_org configured — run pipeline first"}), 400

    def _run_all():
        global _scc_reset_all_state
        import sys, os as _os, importlib, sqlite3 as _sq2
        _scc_reset_all_state.update(
            running=True, done=0, total=len(pod_ids), errors=[], current=""
        )
        sys.path.insert(0, str(Path(__file__).parent))
        _os.environ["SCC_KEYS_DIR"] = str(Path(__file__).parent / "data" / "scc_keys")

        # Clear scc_checklist to pending for every POD about to be reset so the
        # dashboard shows live progress instead of stale results from a prior run.
        try:
            with contextlib.closing(_sq2.connect(db_path)) as _c_clear, _c_clear:
                for _pid in pod_ids:
                    _c_clear.execute("DELETE FROM scc_checklist WHERE pod_id=?", (_pid,))
        except Exception as _ce:
            pass  # non-fatal — worst case we show stale rows until new ones land

        for pod_id in pod_ids:
            _scc_reset_all_state["current"] = pod_id
            log(pod_id, f"[scc-reset-all] Starting SCC reset for {pod_id} "
                        f"({_scc_reset_all_state['done'] + 1}/{len(pod_ids)})...")

            # ── Phase 1: API items ────────────────────────────────────────────
            try:
                _os.environ["POD_ID"] = pod_id
                _os.environ["DB_PATH"] = db_path
                import onboard_router
                importlib.reload(onboard_router)
                # Pass explicitly — even though this loop itself is
                # sequential, os.environ is shared with any OTHER concurrent
                # request (e.g. the pipeline's own scc_reset_check step)
                # touching a different POD at the same time.
                ok1, res1 = onboard_router.phase_scc_reset_check(
                    pod_id=pod_id, db_path=db_path)
                log(pod_id, f"[scc-reset-all] {pod_id} Phase 1: {res1}")
            except Exception as _e1:
                log(pod_id, f"[scc-reset-all] {pod_id} Phase 1 error: {_e1}")

            # ── Phase 2: browser items ────────────────────────────────────────
            try:
                ok2, res2 = _scc_auto_reset_manual(pod_id, lambda m: log(pod_id, m))
                log(pod_id, f"[scc-reset-all] {pod_id} Phase 2: {res2}")
            except Exception as _e2:
                log(pod_id, f"[scc-reset-all] {pod_id} Phase 2 error: {_e2}")

            # ── Sync pipeline_steps ───────────────────────────────────────────
            try:
                with contextlib.closing(_sq2.connect(db_path)) as _c2, _c2:
                    _failed = _c2.execute(
                        "SELECT COUNT(*) FROM scc_checklist WHERE pod_id=? AND status='failed'",
                        (pod_id,)
                    ).fetchone()[0]
                    _step_status = "completed" if _failed == 0 else "skipped"
                    _step_result = ("all 13 items OK" if _failed == 0
                                    else f"WARN: {_failed} item(s) failed")
                    _c2.execute(
                        "INSERT OR REPLACE INTO pipeline_steps "
                        "(pod_id, step_name, status, started_at, completed_at, result) "
                        "VALUES (?, 'scc_reset_check', ?, "
                        "COALESCE((SELECT started_at FROM pipeline_steps "
                        "          WHERE pod_id=? AND step_name='scc_reset_check'), datetime('now')), "
                        "datetime('now'), ?)",
                        (pod_id, _step_status, pod_id, _step_result)
                    )
                    _c2.execute(
                        "UPDATE pods SET updated_at=datetime('now') WHERE pod_id=?", (pod_id,)
                    )
                log(pod_id, f"[scc-reset-all] {pod_id} pipeline_steps → {_step_status}")
                if _failed > 0:
                    _scc_reset_all_state["errors"].append(pod_id)
            except Exception as _e3:
                log(pod_id, f"[scc-reset-all] {pod_id} pipeline_steps update error: {_e3}")
                _scc_reset_all_state["errors"].append(pod_id)

            _scc_reset_all_state["done"] += 1

        errs = _scc_reset_all_state["errors"]
        summary = (f"Reset-all complete: {len(pod_ids)} POD(s) processed"
                   + (f", {len(errs)} with warnings: {errs}" if errs else " — all clean"))
        log(pod_ids[0] if pod_ids else "SCC_RESET", f"[scc-reset-all] {summary}")
        _scc_reset_all_state.update(running=False, current="", done=len(pod_ids))

    threading.Thread(target=_run_all, daemon=True, name="scc-reset-all").start()
    return jsonify({"status": "started", "total": len(pod_ids), "pod_ids": pod_ids})


@app.route("/api/scc/reset-all-status", methods=["GET"])
def api_scc_reset_all_status():
    """Return current progress of the reset-all background thread."""
    return jsonify({
        "running": _scc_reset_all_state["running"],
        "current": _scc_reset_all_state["current"],
        "done":    _scc_reset_all_state["done"],
        "total":   _scc_reset_all_state["total"],
        "errors":  _scc_reset_all_state["errors"],
    })



# ── Host-side cdFMC pxGrid integration (step 4) ──────────────────────────────

# What one Application Instances row says about being active, as raw signals.
# The `icon-success` inside the row's `-active-icon` was seen reporting active
# for a "Not Activated" row (2026-09-23). cdFMC disables the delete control on
# the active row only, which is why ours must be activated before a stale
# active one can go, so that decides here; every row's signals are logged.
# Not the cause of the POD-18 "api key is invalid" failure (2026-10-09): there
# the stale POD-4 row really was active (delete disabled), and both tests agree.
# _cdfmc_row_is_active() decides from these signals.
_CDFMC_ROW_SIGNALS_JS = """(r) => {
    const del = r.querySelector('[data-testid$="-delete-icon"]')
             || (r.querySelector('[data-testid="icon-trash"]') || {closest: () => null}).closest('button');
    const b = r.querySelector('[data-testid$="-active-icon"]');
    const dis = (e) => !!e && (e.disabled === true
        || e.getAttribute('aria-disabled') === 'true'
        || /disabled/i.test(String(e.getAttribute('class') || '')));
    return {
        name: (r.innerText || '').split(String.fromCharCode(10))[0].trim(),
        text: (r.innerText || '').slice(0, 200),
        has_delete: !!del,
        delete_disabled: dis(del),
        icon_success: !!(b && b.querySelector('[data-testid="icon-success"]')),
        icon_html: b ? b.outerHTML.slice(0, 300) : '',
    };
}"""


def _cdfmc_row_is_active(sig: dict) -> bool:
    """Whether a cdFMC Application Instances row is the ACTIVE one.

    The delete control is authoritative when present: cdFMC disables it on the
    active row only. "Not Activated" in the row text is a definite no. The
    success icon is used only when the row has no delete control at all, since
    it alone has produced false positives.
    """
    if "not activated" in (sig.get("text") or "").lower():
        return False
    if sig.get("has_delete"):
        return bool(sig.get("delete_disabled"))
    return bool(sig.get("icon_success"))


def _host_cdfmc_integrate(pod_id: str, otp_token: str, instance_name: str,
                          session_path: str, log_fn) -> tuple:
    """Run cdFMC pxGrid integration on the HOST (not Docker).

    Navigation path (confirmed by diag22-25):
    1. SCC /firewalls/applications/FMC/?enterpriseId=... (15s wait for HBR-BUTTON drawer)
    2. expect_popup() + JS shadow-DOM click on HBR-BUTTON 'Platform Settings'
       → authenticated cdFMC tab at /ddd/#PFSettingsPolicyList
    3. Navigate tab directly to /ui/identity-sources/pxgrid
    4. Click 'Create pxGrid Application Instance'
    5. Fill input[name='name'] and input[name='otp'], click Create → Save
    """
    from playwright.sync_api import sync_playwright, Error as PlaywrightError

    _JS_CLICK_HBR = """(label) => {
        function deepQueryAll(root) {
            const found = [];
            const all = root.querySelectorAll('*');
            for (const el of all) {
                if ((el.textContent||'').trim() === label) found.push(el);
                if (el.shadowRoot) found.push(...deepQueryAll(el.shadowRoot));
            }
            return found;
        }
        const hbr = deepQueryAll(document).filter(e => e.tagName === 'HBR-BUTTON');
        if (hbr.length > 0) { hbr[0].click(); return 'HBR-BUTTON clicked'; }
        const any = deepQueryAll(document);
        if (any.length > 0) { any[0].click(); return any[0].tagName + ' clicked'; }
        return 'NOT_FOUND';
    }"""

    # Same lookup, but it only LOOKS. Clicking blind after a fixed wait sent the
    # step into a 40s wait for a popup that could never open, because the page
    # was still painting skeleton placeholders and there was nothing to click —
    # then it blamed the popup timeout instead of the NOT_FOUND it already had.
    _JS_FIND_HBR = """(label) => {
        function deepQueryAll(root) {
            const found = [];
            const all = root.querySelectorAll('*');
            for (const el of all) {
                if ((el.textContent||'').trim() === label) found.push(el);
                if (el.shadowRoot) found.push(...deepQueryAll(el.shadowRoot));
            }
            return found;
        }
        return deepQueryAll(document).filter(e => e.tagName === 'HBR-BUTTON').length > 0;
    }"""

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True,
            args=["--disable-popup-blocking", "--no-sandbox", "--disable-dev-shm-usage"])
        try:
            # ── 1. Authenticated SCC session + enterprise id ─────────────────
            # A fresh iDAC login by preference; the stored session file is only
            # a fallback. See _host_scc_open.
            ctx, page, _eid = _host_scc_open(browser, pod_id, log_fn, session_path)

            # ── 2. Navigate to SCC FMC app page (draws HBR-BUTTON drawer) ────
            _fmc_url = (f"https://security.cisco.com/firewalls/applications/FMC/?enterpriseId={_eid}"
                        if _eid else "https://security.cisco.com/firewalls/applications/FMC/")
            log_fn(f"[cdfmc-nav] Loading FMC app page (EID={_eid or 'none'}, 15s wait)...")
            for _nav_try in range(3):
                if _nav_try > 0:
                    log_fn(f"[cdfmc-nav] chrome-error on attempt {_nav_try} — retrying in 8s...")
                    page.wait_for_timeout(8000)
                try:
                    page.goto(_fmc_url, wait_until="domcontentloaded", timeout=60000)
                except Exception as _ge:
                    log_fn(f"[cdfmc-nav] goto exception (attempt {_nav_try}): {_ge}")
                try:
                    page.wait_for_load_state("networkidle", timeout=20000)
                except Exception:
                    pass
                page.wait_for_timeout(15000)
                if "chrome-error" not in page.url:
                    break
                page.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_chrome_error_{pod_id}_t{_nav_try}.png"))
                log_fn(f"[cdfmc-nav] Attempt {_nav_try}: URL={page.url[:60]}")

            if "sign-on" in page.url.lower():
                return False, "SCC session could not be established — check that this POD's org has an idac_url set in Org Credentials"
            log_fn(f"[cdfmc-nav] On SCC FMC app page: {page.url[:70]}")
            page.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_fmc_app_{pod_id}.png"))

            # ── 3. Open authenticated cdFMC tab via Platform Settings HBR-BUTTON ──
            # Wait for the control to actually exist. The 15s above is a fixed
            # wait, and this SPA can still be rendering skeletons well past it.
            #
            # Re-polling one render is not enough: on POD-10 and POD-7
            # (2026-09-28, several PODs' cards running at once) the page sat on
            # its grey skeleton for the whole 90s this used to wait, while a
            # plain re-run moments later rendered at once. A fresh navigation
            # gets past a render that never completes — the same finding as
            # _sa_config_page's one-reload retry — so poll, reload, poll again.
            #
            # And a reload is not always enough either: POD-14 (org 530,
            # 2026-09-29) stayed on the skeleton through two reloads in the SAME
            # browser/sign-in, then a re-run minutes later — new browser, new
            # iDAC sign-in — rendered and finished in ~2 min. The stuck state
            # follows the session, so the last round starts a fresh one.
            # Rounds: poll | reload + poll | new browser + sign-in + poll.
            # ~3.5-4 min worst case, inside the card's 10-min wait for us.
            _btn_seen = False
            _waited = 0
            for _round in range(3):
                if _round == 1:
                    log_fn(f"[cdfmc-nav] Platform Settings not rendered after ~{_waited}s — "
                           f"reloading the FMC app page (round 2/3)")
                    try:
                        page.goto(_fmc_url, wait_until="domcontentloaded", timeout=60000)
                    except Exception as _re:
                        log_fn(f"[cdfmc-nav] reload exception: {_re}")
                    page.wait_for_timeout(10000)
                    _waited += 10
                elif _round == 2:
                    log_fn(f"[cdfmc-nav] Platform Settings not rendered after ~{_waited}s "
                           f"and a reload — starting a fresh browser and SCC sign-in "
                           f"(round 3/3)")
                    try:
                        page.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_stuck_session_{pod_id}.png"))
                    except Exception:
                        pass
                    _t_fresh = time.time()
                    try:
                        browser.close()
                    except Exception:
                        pass
                    # Reassigned, so the finally below closes the NEW browser.
                    browser = p.chromium.launch(headless=True,
                        args=["--disable-popup-blocking", "--no-sandbox", "--disable-dev-shm-usage"])
                    ctx, page, _eid = _host_scc_open(browser, pod_id, log_fn, session_path)
                    _fmc_url = (f"https://security.cisco.com/firewalls/applications/FMC/?enterpriseId={_eid}"
                                if _eid else "https://security.cisco.com/firewalls/applications/FMC/")
                    try:
                        page.goto(_fmc_url, wait_until="domcontentloaded", timeout=60000)
                    except Exception as _re:
                        log_fn(f"[cdfmc-nav] fresh-session goto exception: {_re}")
                    page.wait_for_timeout(15000)
                    _waited += int(time.time() - _t_fresh)
                for _probe in range(9):       # ~45s per round
                    try:
                        if page.evaluate(_JS_FIND_HBR, "Platform Settings"):
                            _btn_seen = True
                            break
                    except Exception:
                        pass
                    page.wait_for_timeout(5000)
                    _waited += 5
                if _btn_seen:
                    break
            if not _btn_seen:
                page.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_no_button_{pod_id}.png"))
                return False, ("Platform Settings control never rendered on the SCC FMC "
                               f"app page after ~{_waited}s, a reload and a fresh browser "
                               "sign-in — the page was still loading, so there was "
                               "nothing to click")
            log_fn(f"[cdfmc-nav] Platform Settings control present after ~{_waited}s")

            log_fn("[cdfmc-nav] Opening cdFMC tab via Platform Settings (expect_popup)...")
            try:
                with page.expect_popup(timeout=40000) as _popup_info:
                    _r = page.evaluate(_JS_CLICK_HBR, "Platform Settings")
                    log_fn(f"[cdfmc-nav] JS shadow-DOM click: {_r}")
                _fmc_tab = _popup_info.value
                # Capturing the host from _fmc_tab.url THE INSTANT the popup
                # object exists can catch it before Chrome has replaced its
                # transient "chrome-error://chromewebdata/" placeholder with
                # the real cdFMC URL — split("/")[2] then reads the literal
                # string "chromewebdata" as the host, and the identity-sources
                # navigation below resolves against that nonexistent domain
                # and fails with net::ERR_NAME_NOT_RESOLVED (POD-3/POD-10,
                # 2026-09-21). The main page already retries on this same
                # "chrome-error" transient a few lines up — apply the same
                # idea here: poll briefly for a real https:// URL before
                # capturing, deliberately short so this still finishes BEFORE
                # the longer domcontentloaded wait below, which the original
                # capture-early design was for — waiting too long risks
                # catching a LATER app-level redirect away from cdFMC instead.
                _cdfmc_host = ""
                for _ in range(10):                      # up to ~5s
                    _u = _fmc_tab.url
                    if _u.startswith("https://") and "chromewebdata" not in _u:
                        _cdfmc_host = _u.split("/")[2]
                        break
                    _fmc_tab.wait_for_timeout(500)
                if not _cdfmc_host:
                    log_fn(f"[cdfmc-nav] popup URL never left a transient "
                           f"state: {_fmc_tab.url!r}")
                    _cdfmc_host = _fmc_tab.url.split("/")[2] if "://" in _fmc_tab.url else ""
                log_fn(f"[cdfmc-nav] cdFMC tab opened: {_fmc_tab.url}")
            except Exception as _e:
                page.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_no_popup_{pod_id}.png"))
                return False, f"cdFMC tab did not open (Platform Settings click failed): {_e}"

            try:
                _fmc_tab.wait_for_load_state("domcontentloaded", timeout=30000)
            except Exception:
                pass
            _fmc_tab.wait_for_timeout(5000)

            # ── 4. Navigate directly to pxGrid Identity Sources ───────────────
            # _cdfmc_host captured at popup-open time (before any post-open redirects)
            _pxgrid_url = f"https://{_cdfmc_host}/ui/identity-sources/pxgrid"
            log_fn(f"[cdfmc-nav] Navigating to {_pxgrid_url}...")
            _fmc_tab.goto(_pxgrid_url, wait_until="domcontentloaded", timeout=30000)
            _fmc_tab.wait_for_timeout(6000)
            _fmc_tab.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_pxgrid_page_{pod_id}.png"))

            # Poll rather than reading the body once after a flat 6s wait: this
            # is a freshly-opened cross-domain tab, and "the control is not in
            # the text yet" is indistinguishable from "wrong page" without it.
            if not wait_for(_fmc_tab, "Create pxGrid Application Instance",
                            lambda: "create pxgrid application instance"
                                    in _fmc_tab.inner_text("body").lower(),
                            timeout=60,
                            log=lambda m: log_fn(f"[cdfmc-nav] {m}")):
                _msg = absent_message("cdFMC pxGrid Identity Sources page", _fmc_tab)
                log_fn(f"[cdfmc-nav] {_msg}")
                return False, _msg
            log_fn("[cdfmc-nav] pxGrid Identity Sources page loaded ✓")

            # ── Already integrated? Then we are done. ─────────────────────────
            # cdFMC binds an OTP to the application instance that is currently
            # registered, so a re-run against a WORKING integration can never
            # redeem a new OTP: it fails with "OTP was issued for a different
            # application", and the only way through would be to tear down a
            # healthy integration and rebuild it. The dialog says as much --
            # "You should deactivate the app instance on the Cisco DNA Portal
            # before deleting it here." So make the step idempotent: if this
            # POD's tenant already has an ACTIVE instance, report success.
            _tenant = ""
            try:
                _c = sqlite3.connect(str((DATA_DIR / "data" / "pod_state.db").resolve()))
                _row = _c.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
                _c.close()
                import re as _re2
                _m = _re2.search(r"pseudoco-(\d+)", (_row[0] if _row else "") or "", _re2.I)
                if _m:
                    _tenant = f"PseudoCo-{_m.group(1)}"
            except Exception as _te:
                log_fn(f"[cdfmc-nav] could not derive tenant: {_te}")

            # Defined before the active-instance check below, which needs it to
            # tell OUR instance from one left by an earlier session on this
            # reused org. (It is also used further down by _purge_instances.)
            OURS_PREFIX = "ISE-FMC-POD-"
            # Set when this tenant already has an active instance we did not
            # create. It can only be deleted AFTER ours is created and activated,
            # so it is carried down to the post-save cleanup rather than acted on
            # here. Only ever a row matching this POD's own tenant, so widening
            # the purge by this one name cannot reach another lab's instance.
            _stale_active = None

            if _tenant:
                _existing = None
                try:
                    _sigs = _fmc_tab.evaluate(
                        "() => Array.from(document.querySelectorAll("
                        "'div.ReactVirtualized__Table__row')).map("
                        + _CDFMC_ROW_SIGNALS_JS + ")")
                    for _sig in _sigs:
                        if _tenant not in (_sig.get("text") or ""):
                            continue
                        _act = _cdfmc_row_is_active(_sig)
                        log_fn(f"[cdfmc-nav] row {_sig.get('name')!r}: active={_act} "
                               f"(delete={'disabled' if _sig.get('delete_disabled') else 'enabled' if _sig.get('has_delete') else 'absent'}, "
                               f"icon_success={_sig.get('icon_success')}) icon={_sig.get('icon_html')!r}")
                        if _act and not _existing:
                            _existing = _sig.get("name")
                except PlaywrightError as _ee:
                    log_fn(f"[cdfmc-nav] active-instance check failed: {_ee}")
                    _existing = None
                if _existing:
                    # "This tenant has an active instance" is not the same as
                    # "this POD's ISE is integrated". SCC orgs are reused across
                    # lab sessions, so an org routinely carries an instance from
                    # a previous POD that is still marked active while pointing
                    # at an ISE node that no longer exists.
                    #
                    # On 2026-09-14 that skipped step 4 on three PODs. POD-2
                    # latched onto 'ISE-FMC-POD-POD-18-0741' and POD-6 onto
                    # 'PsuedoCo-520-FMC-20260728' — a July artifact. Both
                    # reported success; both left ISE stuck at "pending" with no
                    # SGTs, and the operator had to find and delete the stale
                    # instances by hand before the PODs would work.
                    #
                    # Only an instance THIS POD created can be confirmed as
                    # ours. Anything else is passed but flagged: the WARN prefix
                    # makes api_pods count it as degraded (see
                    # _result_contradicts_success) so it shows amber rather than
                    # green, instead of being deleted — cdFMC is shared, and
                    # _purge_instances below is deliberate that only instances
                    # we created are ours to remove.
                    _ours = f"{OURS_PREFIX}{pod_id}-"
                    if _existing.startswith(_ours):
                        log_fn(f"[cdfmc-nav] {_tenant} already has OUR active pxGrid "
                               f"instance {_existing!r} — nothing to do")
                        return True, (f"cdFMC pxGrid already integrated: instance "
                                      f"{_existing!r} active for {_tenant}")
                    # A stale active instance is NOT a reason to stop. cdFMC's
                    # order of operations is create -> activate -> save, and only
                    # THEN delete the old one: it refuses to delete an instance
                    # while that instance is the active one (its delete control
                    # renders disabled), so ours has to exist and be activated
                    # before the stale one can go anywhere.
                    #
                    # Returning here instead left the POD pointed at whatever an
                    # earlier session had registered, reported amber forever, and
                    # told the operator to "delete it and re-run" — advice cdFMC
                    # will not let them follow. Fall through and create ours.
                    log_fn(f"[cdfmc-nav] {_tenant} has a stale active pxGrid "
                           f"instance {_existing!r} that this POD did not create "
                           f"— creating ours and activating it (the stale one can "
                           f"only be removed once it is no longer active)")
                    _stale_active = _existing
                log_fn(f"[cdfmc-nav] no active instance for {_tenant} — creating one")

            # Only instances WE created are ours to delete. cdFMC is shared.
            # (OURS_PREFIX is defined above, before the active-instance check.)

            def _purge_instances(keep_name, why, also=None):
                """Delete OUR stale pxGrid Application Instances except `keep_name`.

                Runs BEFORE creating as well as after saving. cdFMC binds an OTP
                to the application instance currently registered: with the
                previous instance still present, redeeming a freshly-issued OTP
                fails with "OTP was issued for a different application and
                cannot be redeemed", the Create dialog never closes, and the
                step fails even though ISE issued a perfectly good OTP. ISE
                shows no Deactivate control on that page (only Push/Activate),
                so clearing the stale instance here is the only lever available.

                SCOPED TO OUR OWN INSTANCES (2026-09-01). This used to delete
                EVERY instance except keep_name, and this cdFMC is shared: it
                destroyed ONE-CISCO-LAB-JL, SEC-NET-CL04 and SEC-NET-CL26-04,
                none of which we created. Only the ACTIVE guard below saved
                SEC-NET-CL26-14 and SEC-NET-POD06, and that guard is an accident
                of state, not a statement of ownership — an idle instance
                belonging to someone else looked exactly like our own litter.
                We name ours ISE-FMC-POD-<pod>-<nnnn> (see ise_integrations.py),
                so anything without that prefix is not ours to touch.
                """
                log_fn(f"[cdfmc-nav] {why}")
                _fmc_tab.wait_for_timeout(2000)
                _inventoried = False
                _confirm_dumped = False
                _any_deleted_overall = False
                # Log each foreign instance once, not once per row per attempt.
                _foreign_logged = {}
                for _ in range(5):
                    _deleted_any = False
                    try:
                        _all_rows = _fmc_tab.locator('div.ReactVirtualized__Table__row').all()
                    except Exception:
                        _all_rows = []
                    for _row in _all_rows:
                        try:
                            _row_txt = _row.inner_text() or ""
                            if keep_name and keep_name in _row_txt:
                                continue
                            if not _row_txt.strip():
                                continue
                            # OWNERSHIP GATE — before anything else, and before
                            # the ACTIVE check, so a foreign instance is never a
                            # deletion candidate regardless of its state.
                            #
                            # `also` widens this by EXACT NAME only, and the sole
                            # caller passes the stale instance that was active for
                            # THIS POD's tenant. That row was matched by tenant, so
                            # it cannot be another lab's — the 2026-09-01 blast
                            # radius (ONE-CISCO-LAB-JL, SEC-NET-CL04,
                            # SEC-NET-CL26-04) stays impossible.
                            _row_name = _row_txt.split("\n")[0].strip()
                            if OURS_PREFIX not in _row_txt and _row_name not in (also or ()):
                                if not _foreign_logged.get(_row_txt[:40]):
                                    _foreign_logged[_row_txt[:40]] = True
                                    log_fn(f"[cdfmc-nav] leaving alone (not ours, "
                                           f"no {OURS_PREFIX!r}): "
                                           f"{_row_txt.strip()[:60]!r}")
                                continue
                            # NEVER try to delete the currently-active instance.
                            # cdFMC will not remove the identity source that is in
                            # use, so the click no-ops. The old loop always picked
                            # the first non-matching row -- which was the ACTIVE
                            # one -- clicked its trash, re-scanned, found it still
                            # there, and burned all 5 attempts on it. The genuinely
                            # stale row (SEC-NET-CL25-POD5) was never reached.
                            try:
                                _is_active = _cdfmc_row_is_active(
                                    _row.evaluate(_CDFMC_ROW_SIGNALS_JS))
                            except PlaywrightError as _ae:
                                log_fn(f"[cdfmc-nav] row state read failed: {_ae}")
                                _is_active = False
                            if _is_active:
                                log_fn(f"[cdfmc-nav] skipping ACTIVE instance: "
                                       f"{_row_txt.strip()[:60]!r}")
                                continue
                            # The trash control often only renders on hover in this
                            # ReactVirtualized table.
                            try:
                                _row.hover(timeout=2000)
                                _fmc_tab.wait_for_timeout(400)
                            except Exception:
                                pass
                            # One-time inventory of what is actually clickable in the
                            # row. The previous selectors matched nothing, so the
                            # fallback clicked the row's LAST <button> -- which
                            # deleted nothing: the same row was retried 5 times with
                            # no "Delete confirmed", and the stale instance survived
                            # to reject the next OTP.
                            if not _inventoried:
                                try:
                                    _inv = _row.evaluate('''(r) => Array.from(
                                        r.querySelectorAll('button,a,svg,[role="button"],[class*="icon"]')
                                    ).map(e => ({tag: e.tagName,
                                                 cls: String(e.getAttribute('class') || '').slice(0, 45),
                                                 aria: e.getAttribute('aria-label') || '',
                                                 title: e.getAttribute('title') || '',
                                                 tid: e.getAttribute('data-testid') || '',
                                                 txt: (e.textContent || '').trim().slice(0, 20)}))''')
                                    log_fn(f"[cdfmc-nav] row controls: {_inv}")
                                except Exception as _ie:
                                    log_fn(f"[cdfmc-nav] row inventory failed: {_ie}")
                                _inventoried = True
                            _del_btn = None
                            for _ds in ['button[aria-label*="delete" i]',
                                        'button[title*="delete" i]',
                                        'button[data-testid*="delete" i]',
                                        'button[class*="delete" i]',
                                        '[role="button"][aria-label*="delete" i]',
                                        '[aria-label*="remove" i]',
                                        '[title*="remove" i]',
                                        '[data-testid*="trash" i]',
                                        '[class*="trash" i]']:
                                try:
                                    _b = _row.locator(_ds).first
                                    if _b.is_visible(timeout=800):
                                        _del_btn = _b
                                        break
                                except Exception:
                                    continue
                            if _del_btn is None:
                                _btns = _row.locator('button').all()
                                if _btns:
                                    _del_btn = _btns[-1]
                            if _del_btn:
                                log_fn(f"[cdfmc-nav] Deleting instance: {_row_txt.strip()[:80]!r}")
                                _del_btn.click(force=True, timeout=5000)
                                # 2.5s was too tight: on POD-24 the first delete
                                # found no dialog and logged "no confirm control
                                # matched", and only the retry pass caught it.
                                # The dialog is worth waiting for — it is the
                                # difference between a real delete and a no-op.
                                _fmc_tab.wait_for_timeout(4000)
                                _deleted_any = True
                                _any_deleted_overall = True
                                # The delete BUTTON was always being clicked correctly
                                # (row-0-delete-icon is the row's last button, which the
                                # fallback picks). What failed was the CONFIRMATION:
                                # Delete/Yes/Confirm matched nothing, the modal stayed
                                # up, and the same row was retried 5 times without ever
                                # logging "Delete confirmed". Dump the dialog once so
                                # the real control is named rather than guessed at.
                                if not _confirm_dumped:
                                    try:
                                        _dlg = _fmc_tab.evaluate('''() => Array.from(
                                            document.querySelectorAll('button,[role="button"]'))
                                            .filter(e => e.getClientRects().length)
                                            .map(e => ({txt: (e.textContent || '').trim().slice(0, 25),
                                                        tid: e.getAttribute('data-testid') || '',
                                                        cls: String(e.getAttribute('class') || '').slice(0, 35)}))
                                            .slice(0, 25)''')
                                        log_fn(f"[cdfmc-nav] visible buttons after delete click: {_dlg}")
                                    except Exception as _de:
                                        log_fn(f"[cdfmc-nav] confirm dump failed: {_de}")
                                    _confirm_dumped = True
                                _confirmed = False
                                # cdFMC raises "Delete pxGrid Application Instance?"
                                # with Cancel / Delete. Scope to the dialog first so we
                                # cannot re-click a row's trash icon by accident.
                                # Poll for the dialog rather than probing once —
                                # cdFMC renders it in a portal and it can lag.
                                for _wait_round in range(3):
                                    if _fmc_tab.locator(
                                        '[role="dialog"], [class*="modal" i]').count():
                                        break
                                    _fmc_tab.wait_for_timeout(1500)
                                for _conf in ['[role="dialog"] button:has-text("Delete")',
                                              '[class*="modal" i] button:has-text("Delete")',
                                              '[data-testid*="confirm" i]',
                                              'button:has-text("Delete")',
                                              'button:has-text("Yes")',
                                              'button:has-text("Confirm")',
                                              'button:has-text("Remove")']:
                                    try:
                                        _cb = _fmc_tab.locator(_conf).last
                                        if _cb.is_visible(timeout=2000):
                                            _cb.click(force=True)
                                            _fmc_tab.wait_for_timeout(2500)
                                            log_fn(f"[cdfmc-nav] Delete confirmed via {_conf!r} ✓")
                                            _confirmed = True
                                            break
                                    except Exception:
                                        pass
                                if not _confirmed:
                                    log_fn("[cdfmc-nav] WARNING: no confirm control matched — "
                                           "the instance will survive and block the next OTP")
                                break
                        except Exception:
                            continue
                    if not _deleted_any:
                        break

                # Persist the deletions. The Identity Sources page is a FORM with
                # Cancel/Save at top right: the trash icon only removes the row from
                # the UI, and nothing is committed until Save is clicked. Every purge
                # before this was discarded on navigation -- including the run that
                # logged "Deleting old instance: 'SEC-NET-CL25-POD5...'" and appeared
                # to succeed, while the row was still there afterwards.
                if _any_deleted_overall:
                    _saved = False
                    for _sv in ['[data-testid*="save" i]',
                                'button:has-text("Save")',
                                '[role="button"]:has-text("Save")']:
                        try:
                            _sb = _fmc_tab.locator(_sv).last
                            if _sb.is_visible(timeout=3000):
                                _sb.click(force=True)
                                _fmc_tab.wait_for_timeout(4000)
                                log_fn(f"[cdfmc-nav] deletions saved via {_sv!r} ✓")
                                _saved = True
                                break
                        except Exception:
                            continue
                    if not _saved:
                        log_fn("[cdfmc-nav] WARNING: could not click Save — deletions "
                               "will be discarded and the stale instance will remain")

            # Clear any previously-bound instance BEFORE creating the new one,
            # otherwise the fresh OTP cannot be redeemed (see _purge_instances).
            # Best-effort. A surviving stale connector is cosmetic: it must never
            # turn a working integration red. Log and carry on.
            try:
                _purge_instances(None, "Clearing existing pxGrid instances before create...")
            except Exception as _pe:
                log_fn(f"[cdfmc-nav] stale-instance cleanup skipped (non-fatal): {_pe}")

            # ── 5. Click Create pxGrid Application Instance ───────────────────
            #
            # Both PODs soft-failed here on 2026-09-01 with "Locator.click:
            # Timeout 10000ms exceeded ... locator resolved to <button ...>".
            # Note it RESOLVED the button and then timed out: the element exists
            # and is not actionable, which Playwright's click waits out rather
            # than reporting. That is the documented SCC behaviour — React
            # synthetic events ignore a plain click, and the working pattern in
            # this file (see the scc-reset chevron/toggle handling) is a JS
            # coordinate lookup followed by page.mouse.click(), which arrives as
            # a trusted event.
            #
            # Try the locator first since it is cheaper and reports better, then
            # fall back to coordinates. Log `disabled`, because a disabled button
            # means a precondition upstream is unmet and no click will ever work.
            def _click_create():
                try:
                    _fmc_tab.locator(
                        'button:has-text("Create pxGrid Application Instance")'
                    ).first.click(timeout=10000)
                    log_fn("[cdfmc-nav] Clicked Create pxGrid Application Instance")
                except Exception as _ce:
                    log_fn(f"[cdfmc-nav] locator click failed ({str(_ce).splitlines()[0][:90]}) "
                           f"— retrying as a trusted coordinate click")
                    _info = _fmc_tab.evaluate("""() => {
                        const b = Array.from(document.querySelectorAll('button,[role="button"]'))
                            .find(x => /create\\s+pxgrid\\s+application\\s+instance/i
                                       .test((x.innerText || '').trim()));
                        if (!b) return null;
                        b.scrollIntoView({block: 'center', behavior: 'instant'});
                        const r = b.getBoundingClientRect();
                        return {x: r.left + r.width / 2, y: r.top + r.height / 2,
                                w: r.width, h: r.height,
                                disabled: !!b.disabled || b.getAttribute('aria-disabled') === 'true'};
                    }""")
                    if not _info:
                        raise RuntimeError("'Create pxGrid Application Instance' button "
                                           "not present on the cdFMC tab")
                    if _info["disabled"]:
                        raise RuntimeError(
                            "'Create pxGrid Application Instance' is DISABLED — a "
                            "precondition is unmet (no click will help); check the "
                            "cdFMC tab state")
                    if _info["w"] <= 0 or _info["h"] <= 0:
                        raise RuntimeError("'Create pxGrid Application Instance' has zero "
                                           "size — it is present but not rendered")
                    _fmc_tab.mouse.click(_info["x"], _info["y"])
                    log_fn(f"[cdfmc-nav] Clicked Create pxGrid Application Instance via "
                           f"mouse.click at ({_info['x']:.0f}, {_info['y']:.0f})")

            # The click is not the outcome — the form opening is. PODs 2, 14 and
            # 19 (2026-10-26): after deleting leftover instances and saving, the
            # button RESOLVED but was not actionable for 10s (an overlay from the
            # save), the coordinate fallback landed on that overlay, and the step
            # then waited 30s on input[name="name"] for a form that never opened.
            # A re-run always worked because it began on a freshly loaded page,
            # so do that here: Escape, reload pxGrid, wait for Create, click again.
            for _try in range(3):
                if _try:
                    log_fn(f"[cdfmc-nav] Create form did not open — reloading the "
                           f"pxGrid page and clicking again ({_try + 1}/3)")
                    try:
                        _fmc_tab.keyboard.press("Escape")
                    except PlaywrightError:
                        pass
                    _fmc_tab.goto(_pxgrid_url, wait_until="domcontentloaded",
                                  timeout=60000)
                    _fmc_tab.locator(
                        'button:has-text("Create pxGrid Application Instance")'
                    ).first.wait_for(state="visible", timeout=30000)
                    _fmc_tab.wait_for_timeout(2000)
                _click_create()
                try:
                    _fmc_tab.locator('input[name="name"]').first.wait_for(
                        state="visible", timeout=10000)
                    break
                except PlaywrightError:
                    continue
            else:
                raise RuntimeError(
                    "'Create pxGrid Application Instance' never opened its form "
                    "(3 clicks, pxGrid page reloaded between them)")
            _fmc_tab.wait_for_timeout(4000)

            # ── 6. Fill name and OTP ──────────────────────────────────────────
            _name_input = _fmc_tab.locator('input[name="name"]').first
            _name_input.click()
            _name_input.press_sequentially(instance_name, delay=0)
            log_fn(f"[cdfmc-nav] Typed name: {instance_name!r}")

            _otp_input = _fmc_tab.locator('input[name="otp"]').first
            _otp_input.click()
            _otp_input.press_sequentially(otp_token, delay=0)
            log_fn(f"[cdfmc-nav] Typed OTP ({len(otp_token)} chars via press_sequentially)")
            _fmc_tab.wait_for_timeout(500)

            # ── 7. Submit Create dialog ───────────────────────────────────────
            def _dialog_closed():
                return _fmc_tab.evaluate("""() => {
                    const portal = document.querySelector('#backdraft-fragments');
                    if (!portal) return true;
                    const hasOtp = !!portal.querySelector('input[name="otp"]');
                    const hasCreate = Array.from(portal.querySelectorAll('button'))
                        .some(b => b.innerText.trim() === 'Create');
                    return !hasOtp && !hasCreate;
                }""")

            def _log_dialog_state(label):
                state = _fmc_tab.evaluate("""() => {
                    const portal = document.querySelector('#backdraft-fragments');
                    const portalText = portal ? portal.innerText.slice(0, 500) : 'no portal';
                    const errors = Array.from(document.querySelectorAll(
                        '[class*="error" i],[class*="invalid" i],[role="alert"],[class*="alert" i]'))
                        .map(e => (e.innerText||'').trim().slice(0,100)).filter(t=>t);
                    const portalErrors = portal ? Array.from(portal.querySelectorAll(
                        '[class*="error" i],[class*="invalid" i],[role="alert"]'))
                        .map(e => (e.innerText||'').trim().slice(0,100)).filter(t=>t) : [];
                    return {portalText, errors, portalErrors};
                }""")
                log_fn(f"[cdfmc-nav] State after {label}: portal={state['portalText'][:200]!r} errors={state['errors']} portalErrors={state['portalErrors']}")

            def _otp_error():
                """Return True if cdFMC is showing an OTP-mismatch / stale-OTP error."""
                txt = (_fmc_tab.evaluate("""() => {
                    const p = document.querySelector('#backdraft-fragments');
                    return p ? p.innerText : '';
                }""") or "").lower()
                return "otp was issued for a different application" in txt or "cannot be redeemed" in txt

            _submitted = False

            # Method 0: regular Playwright click on portal's Create button
            log_fn("[cdfmc-nav] Method 0: Playwright click on portal Create button...")
            try:
                _portal_create = _fmc_tab.locator('#backdraft-fragments button').filter(has_text="Create").first
                _portal_create.click(timeout=5000)
                log_fn("[cdfmc-nav] Portal Create click: dispatched")
                _fmc_tab.wait_for_timeout(4000)
                if _dialog_closed():
                    log_fn("[cdfmc-nav] Dialog closed after portal click ✓")
                    _submitted = True
                else:
                    _log_dialog_state("portal-click")
            except Exception as _ce:
                log_fn(f"[cdfmc-nav] Portal Create click FAILED: {str(_ce)[:200]}")

            # Method A: force=True
            if not _submitted:
                try:
                    _fmc_tab.locator('#backdraft-fragments button').filter(has_text="Create").first.click(timeout=8000, force=True)
                    _fmc_tab.wait_for_timeout(4000)
                    if _dialog_closed():
                        log_fn("[cdfmc-nav] Dialog closed after force click ✓")
                        _submitted = True
                    else:
                        _log_dialog_state("force-click")
                except Exception as _fe:
                    log_fn(f"[cdfmc-nav] force click exception: {str(_fe)[:150]}")

            # Method B: JS click
            if not _submitted:
                _js_result = _fmc_tab.evaluate("""() => {
                    const portal = document.querySelector('#backdraft-fragments');
                    if (!portal) return 'no portal';
                    const btn = Array.from(portal.querySelectorAll('button'))
                        .find(b => b.innerText.trim() === 'Create' && !b.disabled);
                    if (!btn) return 'no Create button in portal';
                    btn.click();
                    return 'clicked: ' + btn.innerText.trim();
                }""")
                log_fn(f"[cdfmc-nav] JS portal click result: {_js_result!r}")
                _fmc_tab.wait_for_timeout(4000)
                if _dialog_closed():
                    log_fn("[cdfmc-nav] Dialog closed after JS click ✓")
                    _submitted = True
                else:
                    _log_dialog_state("js-click")

            # Method C: focus + Enter
            if not _submitted:
                _focus_result = _fmc_tab.evaluate("""() => {
                    const portal = document.querySelector('#backdraft-fragments');
                    if (!portal) return 'no portal';
                    const btn = Array.from(portal.querySelectorAll('button'))
                        .find(b => b.innerText.trim() === 'Create' && !b.disabled);
                    if (!btn) return 'no Create button';
                    btn.focus(); return 'focused';
                }""")
                if _focus_result == 'focused':
                    _fmc_tab.keyboard.press("Enter")
                    _fmc_tab.wait_for_timeout(4000)
                    if _dialog_closed():
                        log_fn("[cdfmc-nav] Dialog closed after Enter ✓")
                        _submitted = True
                    else:
                        _log_dialog_state("Enter")

            if not _submitted:
                log_fn("[cdfmc-nav] Waiting extra 30s for server response...")
                for _w in range(30):
                    _fmc_tab.wait_for_timeout(1000)
                    if _dialog_closed():
                        log_fn(f"[cdfmc-nav] Dialog closed after extra {_w+1}s ✓")
                        _submitted = True
                        break
                    if _w % 10 == 9:
                        _log_dialog_state(f"wait-{_w+1}s")

            if not _submitted:
                _fmc_tab.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_create_stuck_{pod_id}.png"))
                if _otp_error():
                    return False, "cdFMC Create dialog: OTP was issued for a different application — old pxGrid instance still active; delete it manually in cdFMC and re-run"
                return False, "cdFMC Create dialog did not close — check cdfmc_create_stuck screenshot"

            _fmc_tab.wait_for_timeout(2000)
            _fmc_tab.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_after_create_{pod_id}.png"))
            log_fn("[cdfmc-nav] Instance created ✓")

            # ── 8. Select the new instance (click "Selected" column button) ────
            # The Application Instances table is ReactVirtualized — rows are
            # DIV.ReactVirtualized__Table__row (NOT <tr>).
            # First rowColumn child = "Selected" column — has 1 BUTTON, 0 radios.
            # The 4 input[type="radio"] on this page are ALL Service Type radios
            # (None / ISE / pxGrid Cloud / Passive) — never inside an instance row.
            log_fn(f"[cdfmc-nav] Selecting instance {instance_name!r}...")
            _fmc_tab.wait_for_timeout(3000)

            _selected = False
            for _sel_try in range(8):
                _fmc_tab.wait_for_timeout(1000)
                _sel_result = _fmc_tab.evaluate(f"""() => {{
                    // ReactVirtualized rows — DIV not <tr>
                    const rows = Array.from(document.querySelectorAll(
                        'div.ReactVirtualized__Table__row'
                    ));
                    const targetRow = rows.find(r => (r.textContent||'').includes({instance_name!r}));
                    if (!targetRow) return 'no-row:' + rows.length;
                    // First rowColumn = "Selected" column; contains a button (NOT a radio)
                    const firstCol = targetRow.querySelector('div.ReactVirtualized__Table__rowColumn');
                    if (!firstCol) return 'no-col';
                    const btn = firstCol.querySelector('button');
                    if (!btn) return 'no-btn';
                    btn.click();
                    return 'clicked';
                }}""")
                if _sel_result == 'clicked':
                    log_fn(f"[cdfmc-nav] Selected {instance_name!r} via ReactVirtualized row button ✓")
                    _selected = True
                    break
                log_fn(f"[cdfmc-nav] Select try {_sel_try+1}: {_sel_result}")

            if not _selected:
                _fmc_tab.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_select_failed_{pod_id}.png"))
                return False, f"Could not find row button for {instance_name!r} — check cdfmc_select_failed screenshot"
            # ── Handle "Make the pxGrid Cloud application instance active?" popup ──
            # Clicking the radio immediately triggers this confirmation dialog.
            log_fn("[cdfmc-nav] Waiting for 'Make active' confirmation popup...")
            _make_active_clicked = False
            for _ma_sel in [
                'button:has-text("Make active")',
                'button:has-text("Make Active")',
            ]:
                try:
                    _ma_btn = _fmc_tab.locator(_ma_sel).first
                    if _ma_btn.is_visible(timeout=6000):
                        _ma_btn.click(timeout=6000)
                        log_fn("[cdfmc-nav] Clicked 'Make active' in popup ✓")
                        _make_active_clicked = True
                        _fmc_tab.wait_for_timeout(2000)
                        break
                except Exception:
                    continue
            if not _make_active_clicked:
                log_fn("[cdfmc-nav] WARN: 'Make active' popup not seen — proceeding anyway")

            _fmc_tab.wait_for_timeout(2000)
            _fmc_tab.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_after_select_{pod_id}.png"))

            # ── 9. Click Save ─────────────────────────────────────────────────
            log_fn("[cdfmc-nav] Clicking Save...")
            _fmc_tab.locator('button:has-text("Save")').first.click(timeout=10000, force=True)
            _fmc_tab.wait_for_timeout(4000)
            _fmc_tab.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_after_save_{pod_id}.png"))
            log_fn("[cdfmc-nav] Save clicked ✓")

            # ── 10. Delete anything superseded by the instance we just saved ──
            try:
                # Ours is created and active by now, so the stale instance that
                # was active on arrival is finally deletable — cdFMC only frees
                # the delete control once a row stops being the active one.
                _purge_instances(instance_name, "Cleaning up superseded instances...",
                                 also=({_stale_active} if _stale_active else None))
            except Exception as _pe:
                log_fn(f"[cdfmc-nav] superseded-instance cleanup skipped (non-fatal): {_pe}")

            _fmc_tab.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_final_{pod_id}.png"))
            log_fn("[cdfmc-nav] ✓ cdFMC pxGrid Application Instance created, selected, and saved")
            return True, f"cdFMC pxGrid instance '{instance_name}' created and selected"

        except Exception as _e:
            log_fn(f"[cdfmc-nav] Exception: {_e}")
            # The cdFMC tab, not the SCC page: the SCC-page shot hid the
            # Create-form failure for a whole day (2026-10-26).
            try:
                _shot = _fmc_tab
            except NameError:
                _shot = page
            try:
                _shot.screenshot(path=str(DATA_DIR / "data" / f"cdfmc_exception_{pod_id}.png"))
            except Exception:
                pass
            return False, f"cdFMC nav exception: {_e}"
        finally:
            try:
                browser.close()
            except Exception:
                pass


# ISE step 4 host half: ~1.5-3 min per POD (2026-09-28; up to ~2.5 min more if
# the FMC page needs its reloads). The card waits 600s for our result.
CDFMC_NAV_WORKERS = 2
CDFMC_OTP_MAX_AGE_S = 600
_cdfmc_nav_slots = threading.Semaphore(CDFMC_NAV_WORKERS)
_cdfmc_nav_inflight = set()


def _cdfmc_nav_job(_pod_id, _otp, _iname):
    log(_pod_id, f"[cdfmc-nav] Watcher picked up OTP for {_pod_id}")
    # Not gated on the file: _host_scc_open mints a fresh
    # iDAC session and only falls back to it.
    _session_path = DATA_DIR / "data" / f"scc_session_{_pod_id}.json"
    _ok, _msg = _host_cdfmc_integrate(
        _pod_id, _otp, _iname, str(_session_path),
        lambda m: log(_pod_id, m),
    )
    _res = {"ok": _ok, "message": _msg}
    log(_pod_id, f"[cdfmc-nav] {'OK' if _res['ok'] else 'FAIL'}: {_res['message']}")
    # Absolute + atomic. DATA_DIR is Path(__file__).parent, which is
    # RELATIVE when the dashboard is started as `python3 dashboard.py`,
    # so every write here depended on the process CWD. Write via a
    # temp file + os.replace so the container can never observe a
    # half-written file, then confirm it landed -- on 2026-08-31 the
    # nav reported OK at 15:34:48 and the container still timed out at
    # 15:38:15 having never seen a result, with no traceback anywhere.
    _result_path = (DATA_DIR / "data").resolve() / f"ise_cdfmc_result_{_pod_id}.json"
    _tmp = _result_path.with_suffix(".json.tmp")
    _tmp.write_text(json.dumps(_res))
    os.replace(str(_tmp), str(_result_path))
    log(_pod_id, f"[cdfmc-nav] result written to {_result_path} "
                 f"(exists={_result_path.exists()})")


def _cdfmc_otp_watcher():
    """Background thread: watch for ise_cdfmc_otp_*.json written by Docker step 4.
    Runs _host_cdfmc_integrate on the host (outside Docker VPN) and writes result file.
    Up to CDFMC_NAV_WORKERS PODs are handled at once.
    """
    import glob as _glob
    _queued = set()
    while True:
        try:
            for _otp_file in _glob.glob(str(DATA_DIR / "data" / "ise_cdfmc_otp_*.json")):
                try:
                    _data = json.loads(Path(_otp_file).read_text())
                    _pod_id      = _data.get("pod_id", "")
                    _otp         = _data.get("otp_token", "")
                    _iname       = _data.get("instance_name", f"ISE-FMC-POD-{_pod_id}")
                    _ts          = _data.get("ts", 0)
                    if not _pod_id or not _otp:
                        continue
                    _age = time.time() - _ts
                    if _age > CDFMC_OTP_MAX_AGE_S:
                        Path(_otp_file).unlink(missing_ok=True)
                        _queued.discard(_pod_id)
                        log(_pod_id, f"[cdfmc-nav] dropped an OTP request that waited "
                                     f"{int(_age)}s (limit {CDFMC_OTP_MAX_AGE_S}s) — "
                                     f"re-run ISE step 4")
                        continue
                    if _dispatch_host_job(_cdfmc_nav_slots, _pod_id, "cdfmc-nav",
                                          lambda p=_pod_id, o=_otp, n=_iname: _cdfmc_nav_job(p, o, n),
                                          _queued, "[cdfmc-nav]", "cdFMC nav",
                                          _cdfmc_nav_inflight):
                        Path(_otp_file).unlink(missing_ok=True)
                except Exception as _e:
                    try:
                        log("CDFMC_WATCHER", f"[cdfmc-nav] watcher error: {_e}")
                    except Exception:
                        pass
        except Exception:
            pass
        time.sleep(2)


threading.Thread(target=_cdfmc_otp_watcher, daemon=True, name="cdfmc-otp-watcher").start()


# ── SGT Propagation Verify (step 5) — host-side Playwright ───────────────────

# The three SGTs the lab actually depends on (2026-12-07, user): ISE pushes
# ~24 tags, but only these must be in Secure Access. Exact label match —
# "Production_Servers" is a different tag. Earlier rules: "more than zero"
# passed PODs 3, 12 and 14 on 2 tags (2026-10-11); a 16-24 count window was
# replaced the same day it shipped, because a count cannot say WHICH tags.
SGT_MUST_HAVE = ("Production", "Main", "IoT")
SGT_DUP_MARK = "WARN: duplicate SGTs"
# How long _host_sgt_verify keeps checking. ise_integrations._scc_file_ipc_sgt_verify
# waits this long PLUS its queue tolerance — keep the two in step.
SGT_VERIFY_WINDOW_S = 50 * 60
# Self-heal: at this check (15 min), if a must-have tag is still missing, re-run
# ISE→SCC step 3 once. Both 2026-12-07 cases were cured by exactly that by
# hand: POD-30 (ISE never went Active — step 3 clicked Activate on an empty
# dropdown) and POD-25 (the SCC integration went Deactivated by itself after
# a good run). Step 3 reads ISE's state first and re-activates either way.
SGT_HEAL_AT_CHECK = 3
SGT_HEAL_MARK = "self-heal"


def _run_ise_reactivate_blocking(pod_id: str, log_fn) -> tuple:
    """Run ise_integrations.ise_reactivate_scc (step 3 only) in the ISE image,
    on the POD's VPN namespace, and wait. Returns (active, message)."""
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5)
    if r.returncode != 0 or r.stdout.strip() != "running":
        return False, f"VPN container vpn-{pod_id} is not running"
    proc = subprocess.Popen([
        "docker", "run", "--rm",
        "--network", f"container:vpn-{pod_id}",
        "-e", f"POD_ID={pod_id}",
        "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
        "-e", "MERAKI_API_KEY", "-e", "LAB_PASS",
        "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
        "--entrypoint", "python3",
        "pod-automator:latest", "-u", "-c",
        "import sys, json; sys.path.insert(0,'/pipeline'); "
        "from ise_integrations import ise_reactivate_scc; "
        f"ok, m = ise_reactivate_scc('{pod_id}', '/pipeline/host-data/pod_state.db', log=print); "
        "print('HEAL_RESULT ' + json.dumps({'ok': ok, 'msg': m}))",
    ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    result = (False, "self-heal container gave no result")
    for line in proc.stdout:
        line = line.rstrip()
        if line.startswith("HEAL_RESULT "):
            try:
                j = json.loads(line[len("HEAL_RESULT "):])
                result = (bool(j.get("ok")), str(j.get("msg", "")))
            except Exception:
                pass
        elif line:
            log_fn(f"[ise] {line}")
    proc.wait()
    return result


def _sgt_fail_reason(heal) -> str:
    """Which link is down, for the final SGT-verify failure message."""
    if heal is None:
        return "ISE→SCC propagation is incomplete"
    active, hmsg = heal
    if active:
        return ("ISE is Active and the reactivate self-heal ran at 15 min, but the "
                "tags still did not arrive — check the SCC integration (Platform "
                "Management → Integrations) reads Connected")
    return (f"ISE instance is not Active in Cisco Security Cloud, so no tags can "
            f"flow — the reactivate self-heal at 15 min did not fix it ({hmsg[:160]})")



def _sgt_evaluate(labels: list) -> tuple:
    """(ok, message) for one read of the org's SGT labels.

    ok = every must-have tag is present. A must-have that appears more than
    once (a leftover from an earlier session's ISE beside this one's — seen on
    6 PODs 2026-12-07) still passes, but the message carries SGT_DUP_MARK, a
    WARN that _result_contradicts_success turns into 'degraded' on the card.
    Duplicates of other tags are reported for information only.
    """
    from collections import Counter
    counts = Counter((lbl or "").strip().lower() for lbl in labels)
    total = len(labels)
    missing = [n for n in SGT_MUST_HAVE if counts[n.lower()] == 0]
    dup_must = [f"{n} ×{counts[n.lower()]}" for n in SGT_MUST_HAVE
                if counts[n.lower()] > 1]
    must = {n.lower() for n in SGT_MUST_HAVE}
    names = {(lbl or "").strip().lower(): (lbl or "").strip() for lbl in labels}
    dup_other = sorted(f"{names[k]} ×{c}" for k, c in counts.items()
                       if c > 1 and k not in must and k)
    other = (f"; other duplicates (not must-haves): {', '.join(dup_other)}"
             if dup_other else "")
    if missing:
        return False, (f"missing {', '.join(missing)} — {total} SGT(s) in "
                       f"Secure Access{other}")
    if dup_must:
        return True, (f"{SGT_DUP_MARK} — {', '.join(dup_must)} in Secure Access "
                      f"({total} SGTs){other}. Production, Main and IoT must each "
                      f"exist once: report this.")
    return True, (f"SGT verify passed: Production, Main, IoT present "
                  f"({total} SGTs){other}")


def _sgt_fetch_labels(ctx, captured_url: str, auth: str) -> list:
    """Every SGT label, by replaying the SGT page's own API call page by page.

    The page asks management.api.umbrella.com/.../security_group_tag for 10 at
    a time and shows 10 rows, so the visible table cannot answer "is Main
    there twice". Raises RuntimeError on a non-200 answer.
    """
    import re as _re
    labels, offset, total = [], 0, None
    while total is None or offset < total:
        url = _re.sub(r"limit=\d+", "limit=100", captured_url)
        url = _re.sub(r"offset=\d+", f"offset={offset}", url)
        r = ctx.request.get(url, headers={"authorization": auth} if auth else {})
        if r.status != 200:
            raise RuntimeError(f"SGT list API answered HTTP {r.status}")
        j = r.json()
        data = j.get("data") or []
        total = int(j.get("total", len(data)))
        labels += [x.get("label", "") for x in data]
        if not data:
            break
        offset += len(data)
    return labels


def _host_sgt_verify(pod_id: str, sa_org_id: str, session_path: str, log_fn,
                     skip_wait: bool = False, heal_fn=None) -> tuple:
    """Verify Production, Main and IoT SGTs reached Secure Access (ISE→SCC).

    Checks every 5 min up to 50 min total (10 checks), stopping at the first
    pass. 20 min was too short: on 2026-12-07 eight PODs soft-failed at
    20 min and had their tags ~35 min later. If skip_wait=True, checks once,
    immediately (the Re-verify SGTs button).

    heal_fn: called once, at check SGT_HEAL_AT_CHECK, when a must-have tag is
    still missing; it re-runs ISE→SCC step 3 and returns (active, message).

    A browser is open only DURING a check (~30-60s): each check opens its own
    SCC session and closes it again, so waiting PODs hold no Chromium.
    """
    import time as _t
    from playwright.sync_api import sync_playwright

    MAX_WAIT    = 50 * 60   # 50 min total — must equal SGT_VERIFY_WINDOW_S (tested)
    INTERVAL    = 5  * 60   # check every 5 min
    CHECKS      = MAX_WAIT // INTERVAL

    def _check_once(tag: str):
        """One check in a fresh browser. Returns the SGT labels, or None when
        the SCC session could not be established. Raises on anything else."""
        browser = page = None
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                ctx, page, _eid = _host_scc_open(browser, pod_id, log_fn, session_path)
                cap = {}

                def _on_req(r):
                    if "security_group_tag" in r.url and "url" not in cap:
                        cap["url"] = r.url
                        cap["auth"] = r.headers.get("authorization", "")
                page.on("request", _on_req)
                sgt_url = (
                    f"https://security.cisco.com/secure-access/org/{sa_org_id}"
                    f"/resources/securitygrouptags"
                    + (f"?enterpriseId={_eid}" if _eid else "")
                )
                log_fn(f"[sgt-verify] SGT URL: {sgt_url}")
                page.goto(sgt_url, wait_until="domcontentloaded", timeout=60000)
                for _ in range(30):
                    if "url" in cap:
                        break
                    page.wait_for_timeout(1000)
                page.wait_for_timeout(3000)
                page.screenshot(path=str(DATA_DIR / "data" / f"sgt_verify_{tag}_{pod_id}.png"))
                if "sign-on" in page.url.lower():
                    return None
                if "url" not in cap:
                    raise RuntimeError("the Security Group Tags page never asked "
                                       "for its tag list (page did not load)")
                labels = _sgt_fetch_labels(ctx, cap["url"], cap.get("auth", ""))
                # Close INSIDE the sync_playwright block: once it exits, the
                # event loop is gone and browser.close() raises "Event loop is
                # closed!" (the browser is already shut down by then anyway).
                browser.close()
                return labels
        except Exception:
            if page:
                try:
                    page.screenshot(path=str(DATA_DIR / "data" / f"sgt_verify_error_{pod_id}.png"))
                except Exception as _se:
                    log_fn(f"[sgt-verify] error screenshot failed: {_se}")
            raise

    def _report(labels) -> tuple:
        ok, msg = _sgt_evaluate(labels)
        if ok and msg.startswith(SGT_DUP_MARK):
            log_fn(f"[sgt-verify] ⚠ DUPLICATE MUST-HAVE SGTs: {msg} — "
                   f"marking ISE degraded")
        return ok, msg

    _no_session = ("SCC session could not be established — check that this POD's "
                   "org has an idac_url set in Org Credentials")
    try:
        if skip_wait:
            # ── Immediate recheck — no propagation wait ───────────────────────
            log_fn("[sgt-verify] Immediate recheck — querying SGTs now...")
            labels = _check_once("recheck")
            if labels is None:
                return False, _no_session
            ok, msg = _report(labels)
            log_fn(f"[sgt-verify] {'✓' if ok else '✗'} {msg}")
            return ok, msg

        # ── Check every 5 min up to 50 min ───────────────────────────────────
        log_fn(f"[sgt-verify] Checking every 5 min up to {MAX_WAIT // 60} min "
               f"({CHECKS} checks) for Production, Main, IoT...")
        start = _t.time()
        msg = "no check ran"
        heal = None
        for check_num in range(1, CHECKS + 1):   # checks at 5, 10, ... 50 min
            next_check_at = check_num * INTERVAL
            # Wait with elapsed logging every 60s — no browser open meanwhile.
            while True:
                elapsed = _t.time() - start
                if elapsed >= next_check_at:
                    break
                e_mins, e_secs = divmod(int(elapsed), 60)
                log_fn(f"[sgt-verify] Elapsed {e_mins:02d}:{e_secs:02d} — next check at {check_num*5} min...")
                wake = min(_t.time() + 60, start + next_check_at)
                while _t.time() < wake:
                    _t.sleep(2)

            elapsed = _t.time() - start
            e_mins, e_secs = divmod(int(elapsed), 60)
            log_fn(f"[sgt-verify] Check {check_num}/{CHECKS} at {e_mins:02d}:{e_secs:02d} elapsed...")
            try:
                labels = _check_once(f"check{check_num}")
            except Exception as _ce:
                # One unreadable page is not a verdict; the next check retries.
                msg = f"could not read the SGT list: {_ce}"
                log_fn(f"[sgt-verify] {msg}")
                continue
            if labels is None:
                return False, _no_session
            ok, msg = _report(labels)
            if ok:
                log_fn(f"[sgt-verify] ✓ at check {check_num} ({e_mins:02d}:{e_secs:02d} elapsed): {msg}")
                _healed = (f" ({SGT_HEAL_MARK}: ISE→SCC reactivated at 15 min)"
                           if heal is not None else "")
                return True, f"{msg} after {e_mins}m{e_secs:02d}s{_healed}"
            if check_num < CHECKS:
                log_fn(f"[sgt-verify] {msg} — next check in 5 min...")
            if heal_fn and heal is None and check_num >= SGT_HEAL_AT_CHECK and check_num < CHECKS:
                log_fn(f"[sgt-verify] {SGT_HEAL_MARK}: must-have tags still missing at "
                       f"{e_mins} min — re-running ISE→SCC Deactivate + Reactivate once")
                try:
                    heal = heal_fn()
                except Exception as _he:
                    heal = (False, f"self-heal error: {_he}")
                log_fn(f"[sgt-verify] {SGT_HEAL_MARK}: "
                       f"{'ISE Active' if heal[0] else 'ISE NOT Active'} — {heal[1][:200]}")

        log_fn(f"[sgt-verify] ⚠ after {MAX_WAIT // 60} min: {msg}")
        return False, (
            f"after {MAX_WAIT // 60} min: {msg} — {_sgt_fail_reason(heal)}; "
            f"the tags can still arrive later, so try Re-verify SGTs "
            f"(screenshot: sgt_verify_check{CHECKS}_{pod_id}.png)"
        )

    except Exception as _e:
        log_fn(f"[sgt-verify] Exception: {_e}")
        return False, f"SGT verify exception: {_e}"


# ISE step 5 host half. Mostly waiting (checks at 5/10/15/20 min) with no
# browser open between checks, so several PODs can run at once cheaply. It
# used to be one POD at a time: POD-5 queued 12 min on 2026-09-28, and the card
# only waits 45 min in total (the trigger itself is dropped after 40).
SGT_VERIFY_WORKERS = 6
SGT_TRIGGER_MAX_AGE_S = 2400
_sgt_slots = threading.Semaphore(SGT_VERIFY_WORKERS)
_sgt_inflight = set()


def _sgt_verify_job(_pod_id, _sa_org):
    log(_pod_id, f"[sgt-verify] Watcher picked up SGT trigger for {_pod_id}")
    # Mark step as running immediately so dashboard shows progress
    _ensure_ise_table()
    _dbc = _db()
    _dbc.execute(
        "INSERT INTO ise_steps (pod_id, step_name, status, result, started_at) "
        "VALUES (?,?,?,?,?) ON CONFLICT(pod_id,step_name) DO UPDATE SET "
        "status=excluded.status, result=excluded.result, started_at=excluded.started_at",
        (_pod_id, "ise_sgt_verify", "running",
         f"SGT verify in progress — waiting up to {SGT_VERIFY_WINDOW_S // 60} min "
         f"for SGTs to propagate...",
         datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
    )
    _dbc.commit(); _dbc.close()
    # Not gated on the file: _host_scc_open mints a fresh
    # iDAC session and only falls back to it.
    _session_path = DATA_DIR / "data" / f"scc_session_{_pod_id}.json"
    _ok, _msg = _host_sgt_verify(
        _pod_id, _sa_org, str(_session_path),
        lambda m: log(_pod_id, m),
        heal_fn=lambda: _run_ise_reactivate_blocking(_pod_id, lambda m: log(_pod_id, m)),
    )
    _res = {"ok": _ok, "message": _msg}
    log(_pod_id, f"[sgt-verify] {'OK' if _res['ok'] else 'FAIL'}: {_res['message']}")
    # Update final status in ise_steps
    _dbc2 = _db()
    _dbc2.execute(
        "UPDATE ise_steps SET status=?, result=?, completed_at=? "
        "WHERE pod_id=? AND step_name='ise_sgt_verify'",
        ("completed" if _res["ok"] else "failed", _res["message"],
         datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), _pod_id)
    )
    _dbc2.commit(); _dbc2.close()
    _result_path = DATA_DIR / "data" / f"ise_sgt_result_{_pod_id}.json"
    Path(_result_path).write_text(json.dumps(_res))


def _sgt_verify_watcher():
    """Background thread: watch for ise_sgt_trigger_{pod_id}.json written by Docker step 5.
    Calls _host_sgt_verify (with countdown + Playwright) and writes ise_sgt_result_{pod_id}.json.
    Up to SGT_VERIFY_WORKERS PODs are verified at once.
    """
    import glob as _glob
    _queued = set()
    while True:
        try:
            for _trig_file in _glob.glob(str(DATA_DIR / "data" / "ise_sgt_trigger_*.json")):
                try:
                    _data = json.loads(Path(_trig_file).read_text())
                    _pod_id  = _data.get("pod_id", "")
                    _sa_org  = _data.get("sa_org_id", "")
                    _ts      = _data.get("ts", 0)
                    if not _pod_id or not _sa_org:
                        continue
                    _age = time.time() - _ts
                    if _age > SGT_TRIGGER_MAX_AGE_S:   # 40 min stale guard
                        Path(_trig_file).unlink(missing_ok=True)
                        _queued.discard(_pod_id)
                        log(_pod_id, f"[sgt-verify] dropped an SGT trigger that waited "
                                     f"{int(_age)}s (limit {SGT_TRIGGER_MAX_AGE_S}s)")
                        continue
                    if _dispatch_host_job(_sgt_slots, _pod_id, "sgt-verify",
                                          lambda p=_pod_id, o=_sa_org: _sgt_verify_job(p, o),
                                          _queued, "[sgt-verify]", "SGT verify",
                                          _sgt_inflight):
                        Path(_trig_file).unlink(missing_ok=True)
                except Exception as _e:
                    try:
                        log("SGT_WATCHER", f"[sgt-verify] watcher error: {_e}")
                    except Exception:
                        pass
        except Exception:
            pass
        time.sleep(2)


threading.Thread(target=_sgt_verify_watcher, daemon=True, name="sgt-verify-watcher").start()


@app.route("/api/ise/sgt-recheck/<pod_id>", methods=["POST"])
def api_ise_sgt_recheck(pod_id):
    """Immediately recheck SGTs in Secure Access — no propagation wait."""
    import threading as _th
    _ensure_ise_table()
    # _host_scc_open mints a session from the org's iDAC URL, so a missing
    # session file no longer blocks a manual recheck.
    _session_path = DATA_DIR / "data" / f"scc_session_{pod_id}.json"
    _sa_org = None
    try:
        import re as _re
        with contextlib.closing(sqlite3.connect(str(DATA_DIR / "data" / "pod_state.db"))) as _c, _c:
            _row = _c.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
            if _row and _row[0]:
                _m = _re.search(r"pseudoco-(\d+)", _row[0])
                if _m:
                    _oc = _c.execute("SELECT sa_org_id FROM org_credentials WHERE org_number=?", (_m.group(1),)).fetchone()
                    if _oc:
                        _sa_org = _oc[0]
    except Exception:
        pass
    if not _sa_org:
        return jsonify({"status": "error", "message": "sa_org_id not set — check Org Credentials card"}), 400

    def _run():
        try:
            log(pod_id, f"[sgt-recheck] Manual SGT recheck triggered for {pod_id}")
            _ok, _msg = _host_sgt_verify(
                pod_id, _sa_org, str(_session_path),
                lambda m: log(pod_id, m),
                skip_wait=True,
            )
            log(pod_id, f"[sgt-recheck] {'✓' if _ok else '✗'} {_msg}")
            # Update step 5 result in DB
            try:
                with contextlib.closing(sqlite3.connect(str(DATA_DIR / "data" / "pod_state.db"))) as _c, _c:
                    _status = "completed" if _ok else "failed"
                    _c.execute(
                        "UPDATE ise_steps SET status=?, result=?, completed_at=? WHERE pod_id=? AND step_name='ise_sgt_verify'",
                        (_status, _msg, datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), pod_id)
                    )
            except Exception as _e:
                log(pod_id, f"[sgt-recheck] DB update error: {_e}")
        except Exception as _e:
            log(pod_id, f"[sgt-recheck] Error: {_e}")

    _th.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "pod_id": pod_id})





@app.route("/api/idac/populate", methods=["POST"])
def api_idac_populate():
    """Fill org_credentials.idac_url from each pod's dCloud session log.

    Read-only: it copies the URL dCloud already created at session spin-up out
    of C:\\dcloud\\session_automation.log on the jump host. It never runs
    idac_sdk, which does not fetch a URL but REPROVISIONS — minting a new Duo
    AND SCC AND Meraki org and orphaning whatever was registered against the
    originals.

    This exists because the SCC reset is pipeline step 21 while the Duo
    bootstrap (the only thing that used to record a URL) runs afterwards, so on
    a genuinely new org the browser half of the reset could never authenticate.
    Populating up front breaks that ordering dependency.

    POST {"pod_id": "POD-18"} for one pod, or omit for every pod with a VPN up.
    Never overwrites a stored URL: a different one would point at different orgs.
    """
    import re as _re
    data = request.get_json(silent=True) or {}
    only = (data.get("pod_id") or "").strip()

    conn = _db()
    conn.row_factory = sqlite3.Row
    try:
        pods = [dict(r) for r in conn.execute(
            "SELECT pod_id, scc_org FROM pods ORDER BY pod_id")]
    finally:
        conn.close()
    if only:
        pods = [p for p in pods if p["pod_id"] == only]

    results = []
    for p in pods:
        pid = p["pod_id"]
        m = _re.search(r"pseudoco-(\d+)", (p.get("scc_org") or ""))
        if not m:
            results.append({"pod_id": pid, "status": "skipped",
                            "detail": "no scc_org yet — run the pipeline first"})
            continue
        org = m.group(1)

        conn = _db()
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT idac_url FROM org_credentials WHERE org_number=?", (org,)).fetchone()
        finally:
            conn.close()
        existing = (row["idac_url"] if row else "") or ""
        # Deliberately NOT "skip if set". The iDAC URL is scoped to the dCloud
        # SESSION, but we store it against the ORG — so resetting a session
        # leaves a dead URL behind, and reusing it fails obscurely. The session
        # log is authoritative for the session running right now, so refresh
        # whenever it differs. Reading the log is read-only; nothing is minted.

        try:
            import duo_automation as _da
            url = _da.read_idac_url_from_session(pid, log=lambda m: log(pid, f"[idac] {m}"))
        except Exception as e:
            results.append({"pod_id": pid, "org": org, "status": "error",
                            "detail": str(e)[:160]})
            continue

        if not url:
            results.append({"pod_id": pid, "org": org, "status": "not_found",
                            "detail": "no iDAC URL in the session log"})
            continue
        if url == existing.strip():
            results.append({"pod_id": pid, "org": org, "status": "unchanged"})
            continue

        conn = _db()
        try:
            conn.execute(
                "INSERT INTO org_credentials (org_number, idac_url) VALUES (?,?) "
                "ON CONFLICT(org_number) DO UPDATE SET idac_url=excluded.idac_url",
                (org, url))
            conn.commit()
        finally:
            conn.close()
        log(pid, f"[idac] stored session iDAC URL for org {org}")
        results.append({"pod_id": pid, "org": org,
                        "status": "refreshed" if existing.strip() else "stored",
                        "chars": len(url)})

    return jsonify({"status": "ok", "results": results})


@app.route("/api/scc/session-status", methods=["GET"])
def api_scc_session_status():
    """Return freshness of per-POD SCC session files."""
    import time as _time
    pod_id = request.args.get("pod_id")
    result = {}
    # If specific pod_id, just check that one; otherwise check all
    if pod_id:
        f = DATA_DIR / "data" / f"scc_session_{pod_id}.json"
        if not f.exists():
            # Fallback: legacy scc_session.json
            f = DATA_DIR / "data" / "scc_session.json"
        result[pod_id] = {
            "exists": f.exists(),
            "age_hours": round((_time.time() - f.stat().st_mtime) / 3600, 1) if f.exists() else None,
            "file": f.name if f.exists() else None,
        }
    else:
        # Only include real POD sessions (scc_session_POD-*.json) so stale
        # orphan files (scc_session_fresh.json, scc_session.json, etc.) don't
        # inflate `total` in the JS poller and prevent it from ever declaring done.
        for f in (DATA_DIR / "data").glob("scc_session_POD-*.json"):
            pid = f.stem.replace("scc_session_", "")
            result[pid] = {
                "exists": True,
                "age_hours": round((_time.time() - f.stat().st_mtime) / 3600, 1),
                "file": f.name,
            }
    return jsonify(result)


@app.route("/api/catc/discover/<pod_id>", methods=["POST"])
def api_catc_discover(pod_id):
    """Run Catalyst Center discovery for a POD's switches (manual trigger)."""
    import threading

    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    def _run():
        # Clear previous catc step logs for this pod so re-runs start fresh
        c = _db()
        c.execute("DELETE FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[catc:step]%'", (pod_id,))
        c.commit(); c.close()

        proc = subprocess.Popen([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
            "-e", "CATC_USER", "-e", "CATC_PASS",
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest", "-u", "-c",
            "import sys; sys.path.insert(0,'/pipeline'); import onboard_router; "
            "ok, r = onboard_router.phase_catc_discover(); "
            "print(('OK: ' if ok else 'FAIL: ') + str(r))"
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(pod_id, line)  # writes every [catc:step] line to pipeline_logs

        proc.wait()

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "message": f"Catalyst Center discovery started for {pod_id}"})


@app.route("/api/catc/clear/<pod_id>", methods=["POST"])
def api_catc_clear(pod_id):
    """Clear CatC discovery step logs so the tile resets to pending."""
    c = _db()
    c.execute("DELETE FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[catc:step]%'", (pod_id,))
    c.commit(); c.close()
    return jsonify({"status": "ok", "message": f"CatC discovery reset for {pod_id}"})


@app.route("/api/catc/status/<pod_id>")
def api_catc_status(pod_id):
    """Return per-step CatC discovery status for a POD."""
    c = _db()
    rows = c.execute(
        "SELECT log_line FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[catc:step]%' ORDER BY rowid",
        (pod_id,)
    ).fetchall()
    c.close()

    # Steps in order
    step_order = ["auth", "check_inventory", "create_discovery", "verify_results", "assign_site", "provision", "discover_wlc", "assign_wlc_site"]
    step_labels = {
        "auth":             "Authenticate to Catalyst Center",
        "check_inventory":  "Check Existing Inventory",
        "create_discovery": "Run Discovery Job",
        "verify_results":   "Verify Reachability",
        "assign_site":      "Assign to Site (MAIN)",
        "provision":        "Provision / Sync with Site",
        "discover_wlc":     "Discover C9800-WLC",
        "assign_wlc_site":  "Assign WLC to Site",
    }

    # Parse log lines: [catc:step] <step> | <status> | <message>
    steps = {}
    for row in rows:
        line = row["log_line"]
        # format: [catc:step] step_name | status | message
        body = line[len("[catc:step] "):]
        parts = [p.strip() for p in body.split("|", 2)]
        if len(parts) < 2:
            continue
        name, status = parts[0], parts[1]
        msg = parts[2] if len(parts) > 2 else ""
        # Last line wins for each step
        steps[name] = {"status": status, "message": msg}

    step_list = []
    overall_running = False
    for key in step_order:
        s = steps.get(key, {"status": "pending", "message": ""})
        if s["status"] == "running":
            overall_running = True
        step_list.append({
            "key":     key,
            "label":   step_labels[key],
            "status":  s["status"],
            "message": s["message"],
        })

    completed = sum(1 for s in step_list if s["status"] == "completed")
    failed    = sum(1 for s in step_list if s["status"] == "failed")
    overall   = "running" if overall_running else ("failed" if failed else ("completed" if completed == len(step_order) else "pending"))

    return jsonify({
        "steps":   step_list,
        "overall": overall,
        "running": overall_running,
        "total":   len(step_order),
        "done":    completed,
    })

BASECONFIG_SWITCHES = {
    "border_spine": {"name": "Border Spine", "ip": "198.18.128.24"},
    "leaf1":        {"name": "Leaf 1",        "ip": "198.18.128.22"},
    "leaf2":        {"name": "Leaf 2",        "ip": "198.18.128.23"},
}

@app.route("/api/baseconfig/status/<pod_id>")
def api_baseconfig_status(pod_id):
    """Return last reset/verify result for each switch from pipeline_logs."""
    result = {}
    c = _db()
    for key in BASECONFIG_SWITCHES:
        # Look for reset result
        rows = c.execute(
            "SELECT log_line FROM pipeline_logs WHERE pod_id=? AND log_line LIKE ? ORDER BY rowid DESC LIMIT 1",
            (pod_id, f"[baseconfig/{key}]%")
        ).fetchall()
        reset_line = rows[0]["log_line"] if rows else None
        # Look for verify result
        vrows = c.execute(
            "SELECT log_line FROM pipeline_logs WHERE pod_id=? AND log_line LIKE ? ORDER BY rowid DESC LIMIT 1",
            (pod_id, f"[verify/{key}]%")
        ).fetchall()
        verify_line = vrows[0]["log_line"] if vrows else None
        result[key] = {"reset": reset_line, "verify": verify_line}
    # ISE cleanup status
    ise_rows = c.execute(
        "SELECT log_line FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[baseconfig/ise]%' ORDER BY rowid DESC LIMIT 1",
        (pod_id,)
    ).fetchall()
    result["ise"] = {"reset": ise_rows[0]["log_line"] if ise_rows else None, "verify": None}
    # CC cleanup status
    catc_rows = c.execute(
        "SELECT log_line FROM pipeline_logs WHERE pod_id=? AND log_line LIKE '[baseconfig/catc]%' ORDER BY rowid DESC LIMIT 1",
        (pod_id,)
    ).fetchall()
    result["catc"] = {"reset": catc_rows[0]["log_line"] if catc_rows else None, "verify": None}
    c.close()
    return jsonify(result)


@app.route("/api/baseconfig/verify/<pod_id>", methods=["POST"])
def api_baseconfig_verify(pod_id):
    """Verify base config on all 3 switches via docker run in VPN namespace."""
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    def _run():
        for key in BASECONFIG_SWITCHES:
            ts = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
            log(pod_id, f"[verify/{key}] RUNNING started_at={ts}: connecting to {BASECONFIG_SWITCHES[key]['ip']}...")
            script = (
                "import sys, os; sys.path.insert(0, '.'); import onboard_router; "
                f"ok, detail = onboard_router.phase_baseconfig_verify('{key}'); "
                "print(repr((ok, detail)))"
            )
            result = subprocess.run([
                "docker", "run", "--rm",
                "--network", f"container:vpn-{pod_id}",
                "-v", f"{os.path.abspath(DATA_DIR / 'base_configs')}:/pipeline/base_configs:ro",
                "-e", "BASE_CONFIGS_DIR=/pipeline/base_configs",
                "--entrypoint", "python3",
                "pod-automator:latest", "-c", script
            ], capture_output=True, text=True, timeout=120)
            stdout = result.stdout.strip()
            last_line = stdout.splitlines()[-1] if stdout else ""
            try:
                ok_val, detail_val = eval(last_line)
            except Exception:
                ok_val, detail_val = False, f"parse error: {stdout[:200]}"
            status_str = "OK" if ok_val else "FAILED"
            log(pod_id, f"[verify/{key}] {status_str}: {detail_val}")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "message": f"Verify started for all switches on {pod_id}"})

@app.route("/api/baseconfig/reset/<pod_id>/<switch_key>", methods=["POST"])
def api_baseconfig_reset(pod_id, switch_key):
    """Push base config to one switch (or 'all') via docker run in VPN namespace."""
    if switch_key not in BASECONFIG_SWITCHES and switch_key != "all":
        return jsonify({"status": "error", "message": f"Unknown switch: {switch_key}"}), 400

    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    # Leaves first, then Border Spine — leafs are only reachable through the spine's
    # management VLAN, so resetting the spine first would lose reachability to the leafs.
    RESET_ORDER = ["leaf1", "leaf2", "border_spine"]
    keys = [k for k in RESET_ORDER if k in BASECONFIG_SWITCHES] if switch_key == "all" else [switch_key]

    def _sanitize(s):
        """Collapse multiline error strings to a single line for clean card display."""
        return " | ".join(line.strip() for line in str(s).splitlines() if line.strip())[:300]
    def _run():
        # ── Step 1: ISE cleanup (before switch resets so NADs are gone before fabric tear-down) ──
        if switch_key == "all":
            import datetime as _dt
            ts = _dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
            log(pod_id, f"[baseconfig/ise] RUNNING started_at={ts}: removing switch NADs from ISE...")
            script = (
                "import sys; sys.path.insert(0, '.'); import onboard_router; "
                "ok, detail = onboard_router.phase_ise_cleanup(); "
                "print(repr((ok, detail)))"
            )
            try:
                result = subprocess.run([
                    "docker", "run", "--rm",
                    "--network", f"container:vpn-{pod_id}",
                    "--entrypoint", "python3",
                    "pod-automator:latest", "-c", script
                ], capture_output=True, text=True, timeout=90)
                stdout = result.stdout.strip()
                last_line = stdout.splitlines()[-1] if stdout else ""
                try:
                    ok_val, detail_val = eval(last_line)
                except Exception:
                    ok_val, detail_val = False, f"parse error: {stdout[:200]} stderr: {result.stderr[:100]}"
            except subprocess.TimeoutExpired:
                ok_val, detail_val = False, "timed out after 90s"
            except Exception as e:
                ok_val, detail_val = False, str(e)
            status_str = "OK" if ok_val else "FAILED"
            log(pod_id, f"[baseconfig/ise] {status_str}: {_sanitize(detail_val)}")

            # ── Step 2: CatC cleanup (before switch resets — retries internally on 'being provisioned') ──
            ts = _dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
            log(pod_id, f"[baseconfig/catc] RUNNING started_at={ts}: removing switches from Catalyst Center...")
            script = (
                "import sys; sys.path.insert(0, '.'); import onboard_router; "
                "ok, detail = onboard_router.phase_catc_cleanup(); "
                "print(repr((ok, detail)))"
            )
            try:
                result = subprocess.run([
                    "docker", "run", "--rm",
                    "--network", f"container:vpn-{pod_id}",
                    "-e", "CATC_USER", "-e", "CATC_PASS",
                    "--entrypoint", "python3",
                    "pod-automator:latest", "-c", script
                ], capture_output=True, text=True, timeout=120)  # best-effort delete, ~30s task poll per device
                stdout = result.stdout.strip()
                last_line = stdout.splitlines()[-1] if stdout else ""
                try:
                    ok_val, detail_val = eval(last_line)
                except Exception:
                    ok_val, detail_val = False, f"parse error: {stdout[:200]} stderr: {result.stderr[:100]}"
            except subprocess.TimeoutExpired:
                ok_val, detail_val = False, "timed out after 120s"
            except Exception as e:
                ok_val, detail_val = False, str(e)
            status_str = "OK" if ok_val else "FAILED"
            log(pod_id, f"[baseconfig/catc] {status_str}: {_sanitize(detail_val)}")

        # ── Step 3: Switch resets (leaves first, then Border Spine) ──
        for key in keys:
            import datetime as _dt
            ts = _dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
            log(pod_id, f"[baseconfig/{key}] RUNNING started_at={ts}: connecting to {BASECONFIG_SWITCHES[key]['ip']}...")
            script = (
                "import sys, os; sys.path.insert(0, '.'); import onboard_router; "
                f"ok, detail = onboard_router.phase_baseconfig_reset('{key}'); "
                "print(repr((ok, detail)))"
            )
            try:
                result = subprocess.run([
                    "docker", "run", "--rm",
                    "--network", f"container:vpn-{pod_id}",
                    "-v", f"{os.path.abspath(DATA_DIR / 'base_configs')}:/pipeline/base_configs:ro",
                    "-e", "BASE_CONFIGS_DIR=/pipeline/base_configs",
                    "-e", "CATC_USER", "-e", "CATC_PASS",
                    "--entrypoint", "python3",
                    "pod-automator:latest", "-c", script
                ], capture_output=True, text=True, timeout=900)  # two-pass reset: 2×300s waits + overhead ≈ 750s; 900s gives headroom
                stdout = result.stdout.strip()
                last_line = stdout.splitlines()[-1] if stdout else ""
                try:
                    ok_val, detail_val = eval(last_line)
                except Exception:
                    ok_val, detail_val = False, f"parse error: {stdout[:200]} stderr: {result.stderr[:100]}"
            except subprocess.TimeoutExpired:
                ok_val, detail_val = False, "timed out after 900s"
            except Exception as e:
                ok_val, detail_val = False, str(e)
            status_str = "OK" if ok_val else "FAILED"
            log(pod_id, f"[baseconfig/{key}] {status_str}: {_sanitize(detail_val)}")

            # Auto-verify after successful reset
            if ok_val:
                import datetime as _dt2
                ts2 = _dt2.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
                log(pod_id, f"[verify/{key}] RUNNING started_at={ts2}: connecting to {BASECONFIG_SWITCHES[key]['ip']}...")
                vscript = (
                    "import sys, os; sys.path.insert(0, '.'); import onboard_router; "
                    f"ok, detail = onboard_router.phase_baseconfig_verify('{key}'); "
                    "print(repr((ok, detail)))"
                )
                try:
                    vresult = subprocess.run([
                        "docker", "run", "--rm",
                        "--network", f"container:vpn-{pod_id}",
                        "-v", f"{os.path.abspath(DATA_DIR / 'base_configs')}:/pipeline/base_configs:ro",
                        "-e", "BASE_CONFIGS_DIR=/pipeline/base_configs",
                        "--entrypoint", "python3",
                        "pod-automator:latest", "-c", vscript
                    ], capture_output=True, text=True, timeout=150)
                    vout = vresult.stdout.strip()
                    vlast = vout.splitlines()[-1] if vout else ""
                    try:
                        vok, vdetail = eval(vlast)
                    except Exception:
                        vok, vdetail = False, f"parse error: {vout[:200]} stderr: {vresult.stderr[:100]}"
                except subprocess.TimeoutExpired:
                    vok, vdetail = False, "verify timed out after 150s"
                except Exception as ve:
                    vok, vdetail = False, str(ve)
                vstatus = "OK" if vok else "FAILED"
                log(pod_id, f"[verify/{key}] {vstatus}: {_sanitize(vdetail)}")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "message": f"Base config reset started for {switch_key} on {pod_id}"})


@app.route("/api/baseconfig/service/<pod_id>/<service>", methods=["POST"])
def api_baseconfig_service(pod_id, service):
    """Run ISE or CC cleanup individually for a POD."""
    if service not in ("ise", "catc"):
        return jsonify({"status": "error", "message": f"Unknown service: {service}"}), 400

    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=5
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    fn = "phase_ise_cleanup" if service == "ise" else "phase_catc_cleanup"
    label = "ISE NAD cleanup" if service == "ise" else "Catalyst Center cleanup"

    def _run():
        import datetime as _dt
        ts = _dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        log(pod_id, f"[baseconfig/{service}] RUNNING started_at={ts}: starting {label}...")
        script = (
            f"import sys; sys.path.insert(0, '.'); import onboard_router; "
            f"ok, detail = onboard_router.{fn}(); "
            f"print(repr((ok, detail)))"
        )
        try:
            result = subprocess.run([
                "docker", "run", "--rm",
                "--network", f"container:vpn-{pod_id}",
                "-e", "CATC_USER", "-e", "CATC_PASS",
                "--entrypoint", "python3",
                "pod-automator:latest", "-c", script
            ], capture_output=True, text=True, timeout=60)
            stdout = result.stdout.strip()
            last_line = stdout.splitlines()[-1] if stdout else ""
            try:
                ok_val, detail_val = eval(last_line)
            except Exception:
                ok_val, detail_val = False, f"parse error: {stdout[:200]} stderr: {result.stderr[:100]}"
        except subprocess.TimeoutExpired:
            ok_val, detail_val = False, "timed out after 60s"
        except Exception as e:
            ok_val, detail_val = False, str(e)
        status_str = "OK" if ok_val else "FAILED"
        detail_clean = " | ".join(line.strip() for line in str(detail_val).splitlines() if line.strip())[:300]
        log(pod_id, f"[baseconfig/{service}] {status_str}: {detail_clean}")

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "message": f"{label} started for {pod_id}"})


@app.route("/api/baseconfig/clear/<pod_id>", methods=["POST"])
def api_baseconfig_clear(pod_id):
    """Delete all baseconfig and verify log lines for this POD so cards reset to 'Not run'."""
    c = _db()
    c.execute(
        "DELETE FROM pipeline_logs WHERE pod_id=? AND (log_line LIKE '[baseconfig/%' OR log_line LIKE '[verify/%')",
        (pod_id,)
    )
    c.commit()
    c.close()
    return jsonify({"status": "ok", "message": f"Baseconfig status cleared for {pod_id}"})



    """Run a named phase function from onboard_router.py inside the VPN network namespace."""
    script = (
        "import sys, os\n"
        "sys.path.insert(0, '/pipeline')\n"
        f"os.environ['POD_ID'] = '{pod_id}'\n"
        "os.environ['DB_PATH'] = '/pipeline/host-data/pod_state.db'\n"
        "os.environ['SCC_KEYS_DIR'] = '/pipeline/host-data/scc_keys'\n"
        "import onboard_router\n"
        f"fn = getattr(onboard_router, '{phase_fn}')\n"
        "ok, result = fn()\n"
        "print('ok' if ok else 'fail', str(result)[:300])\n"
    )
    subprocess.run(
        ["docker", "run", "--rm",
         "--network", f"container:vpn-{pod_id}",
         "-v", f"{os.path.expanduser('~/sw_projects/pod_automator')}:/pipeline",
         "-v", f"{os.path.expanduser('~/sw_projects/pod_automator/data')}:/pipeline/host-data",
         "-e", f"POD_ID={pod_id}",
         "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
         "-e", "SCC_KEYS_DIR=/pipeline/host-data/scc_keys",
         "pod-automator-pipeline",
         "python3", "-c", script],
        timeout=120
    )


@app.route("/api/ssh/terminal/<pod_id>/<ip>", methods=["POST"])
def api_ssh_terminal(pod_id, ip):
    """Opens macOS Terminal.app with SSH to switch via docker exec through VPN container.
    Writes a temp shell script to avoid quoting issues with sshpass inside osascript."""
    import tempfile, stat
    script_content = (
        "#!/bin/bash\n"
        f"docker exec -it vpn-{pod_id} sshpass -p '{LAB_PASS}' "
        f"ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        f"netadmin@{ip}\n"
        "echo ''\n"
        "read -p 'Press Enter to close...'\n"
    )
    tmp = tempfile.NamedTemporaryFile(mode='w', suffix='.sh', delete=False, prefix='pod_ssh_')
    tmp.write(script_content)
    tmp.close()
    os.chmod(tmp.name, stat.S_IRWXU)
    apple_script = f'tell application "Terminal" to do script "{tmp.name}"'
    subprocess.Popen(["osascript", "-e", apple_script])
    return jsonify({"status": "ok"})


# dCloud session IDs encode the datacenter in their first digit, and each
# datacenter has its own AnyConnect headend. The raw EventsDetails export has
# no VPN host column, so it is derived from the session ID.
VPN_HOST_BY_SESSION_PREFIX = {
    "1": "dcloud-rtp-anyconnect.cisco.com",
    "4": "dcloud-sjc-anyconnect.cisco.com",
    "5": "dcloud-sjc-anyconnect.cisco.com",   # SJC session IDs rolled over from 4… to 5… (2026-12-21)
}
DEFAULT_ROUTER_IP = "198.18.133.25"  # all PODs share the same router IP, isolated by per-POD VPN


def _vpn_host_for_session(session_id):
    """RTP for session IDs starting with 1, SJC for 4 or 5, '' when unknown."""
    return VPN_HOST_BY_SESSION_PREFIX.get((session_id or "").strip()[:1], "")


def _parse_event_rows(fieldnames, rows, start_pod=1):
    """Turn event-CSV rows into POD records.

    Accepts both the hand-built format (with a "POD Number" column) and the raw
    dCloud EventsDetails export, which has no POD column: those rows are
    numbered start_pod, start_pod+1, ... in session-ID order. The internal
    pod_id is only a slot; detect_pod_number fills the real number from AD.
    A missing vpn host is derived from the session ID.

    Returns (records, warnings)."""
    headers = [h.strip() for h in (fieldnames or []) if h]
    rows = [{(k or "").strip(): (v or "").strip() for k, v in r.items()} for r in rows]

    def _col(*aliases):
        for a in aliases:
            for h in headers:
                if h.lower() == a.lower():
                    return h
        return None

    vpn_host_col = _col("vpn_host", "vpn host", "vpn-host", "vpn_server", "vpnh")
    vpn_user_col = _col("vpn_user", "username", "vpn username", "vpn-user", "user")
    vpn_pass_col = _col("vpn_pass", "password", "vpn password", "vpn-password", "pass")
    session_col = _col("session_id", "session id", "session", "sessionid")
    router_ip_col = _col("router_ip", "router ip", "router-ip", "device ip", "device_ip")
    assigned_col = _col("assigned_to", "assigned", "cco id", "cco_id", "attendee", "student")
    pod_col = _col("POD Number", "pod_number", "POD", "Pod", "Session Number")
    ev_col = _col("Event Id", "event_id", "event id")
    ev_tz_col = _col("Event Timezone", "event_tz")
    ev_start_col = _col("Event Start", "event_start")
    ev_stop_col = _col("Event Stop", "event_stop")
    ev_name_col = _col("Session Name")

    def _get(row, col):
        return row.get(col, "") if col else ""

    warnings = []
    if pod_col:
        numbered = [(_get(r, pod_col), r) for r in rows if _get(r, pod_col)]
    else:
        # Raw export: one row per session. Skip blank/trailing rows.
        sessions = [r for r in rows if _get(r, session_col)]
        sessions.sort(key=lambda r: (len(_get(r, session_col)), _get(r, session_col)))
        numbered = [(str(start_pod + i), r) for i, r in enumerate(sessions)]

    records = []
    for pod_num, row in numbered:
        device_data, router_serial = {}, ""
        for col, val in row.items():
            if not val:
                continue
            cl = col.lower()
            if "serial" in cl or "chassis" in cl or cl == "sn":
                device_data[col] = val
                if not router_serial:
                    router_serial = val
                if "C8231" in val or "ISR" in val or "C8000" in val:
                    router_serial = val

        session_id = _get(row, session_col)
        vpn_host = _get(row, vpn_host_col) or _vpn_host_for_session(session_id)
        if not vpn_host:
            warnings.append(f"POD-{pod_num}: no VPN host — session ID "
                            f"'{session_id}' does not start with 1 (RTP) or 4/5 (SJC)")
        records.append({
            "pod_id": f"POD-{pod_num}",
            "session_id": session_id,
            "vpn_host": vpn_host,
            # Raw exports can list every session user in one cell
            # ("v3635user1; v3635user2; ... v3635user16"); the VPN logs in as the first.
            "vpn_user": _get(row, vpn_user_col).split(";")[0].strip(),
            "vpn_pass": _get(row, vpn_pass_col),
            "router_ip": _get(row, router_ip_col) or DEFAULT_ROUTER_IP,
            "router_serial": router_serial,
            "device_data": device_data,
            "assigned_to": _get(row, assigned_col),
            "event_id": _get(row, ev_col),
            "event_meta": {"tz": _get(row, ev_tz_col), "start": _get(row, ev_start_col),
                           "stop": _get(row, ev_stop_col), "name": _get(row, ev_name_col)},
        })
    return records, warnings


def _upsert_pod(conn, rec, note):
    """Load one POD record onto its pod_id and reset that POD to 'pending'."""
    pod_id = rec["pod_id"]
    vals = (json.dumps(rec.get("device_data") or {}), rec.get("router_serial", ""),
            rec["vpn_host"], rec["vpn_user"], rec["vpn_pass"],
            rec.get("router_ip") or DEFAULT_ROUTER_IP, rec["session_id"])
    assigned_to = rec.get("assigned_to", "")
    existing = conn.execute("SELECT pod_id FROM pods WHERE pod_id = ?", (pod_id,)).fetchone()
    if existing:
        # Only overwrite assigned_to if a non-blank value was provided
        if assigned_to:
            conn.execute("""UPDATE pods SET status='pending', device_data=?, router_serial=?,
                vpn_host=?, vpn_user=?, vpn_pass=?, router_ip=?, session_id=?, assigned_to=?,
                notes=?, updated_at=datetime('now')
                WHERE pod_id=?""", vals + (assigned_to, note, pod_id))
        else:
            conn.execute("""UPDATE pods SET status='pending', device_data=?, router_serial=?,
                vpn_host=?, vpn_user=?, vpn_pass=?, router_ip=?, session_id=?,
                notes=?, updated_at=datetime('now')
                WHERE pod_id=?""", vals + (note, pod_id))
    else:
        conn.execute("""INSERT INTO pods
            (pod_id, status, device_data, router_serial, vpn_host, vpn_user, vpn_pass, router_ip, session_id, assigned_to, notes)
            VALUES (?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (pod_id,) + vals + (assigned_to, note))
    if rec.get("event_id"):
        conn.execute("UPDATE pods SET event_id=?, event_meta=? WHERE pod_id=?",
                     (rec["event_id"], json.dumps(rec.get("event_meta") or {}), pod_id))
    # Clear EVERY pod_id-keyed table, not just pipeline_steps. Loading a new
    # session onto this pod_id resets the POD to 'pending', but the Duo and ISE
    # card rows used to survive it — so a freshly loaded POD inherited the
    # previous session's card state and showed a failed ISE step it had never
    # run. Card state belongs to the session that produced it, exactly like the
    # pipeline steps beside it.
    #
    # failure_events is deliberately NOT in this list: it is append-only and
    # outliving the run that produced it is the whole point of it.
    _delete_all_pod_data(conn, pod_id)


# ---- One Lab proctor console (seats.usc-engineering.com) ----
# Sends ONLY POD number, site, dCloud session ID and PseudoCo org of the PODs the user ticks -- never credentials.
# Each send carries one event ID (the dCloud Event Id from the EventsDetails CSV, or blank for a single POD, which the
# seat site answers with a random OCEL-... ID that is stored back on the POD). The seat site lists them under
# "PODs for events"; a proctor then creates or adds to that event (or ignores them). Token: ~/.one_lab_proctor/import.token, written by one_lab_proctor/node2/arm.sh import-token.
ONESEAT_URL = os.environ.get("ONESEAT_URL", "https://seats.usc-engineering.com:5000").rstrip("/")
ONESEAT_TOKEN_FILE = Path(os.environ.get("ONESEAT_IMPORT_TOKEN_FILE",
                                         str(Path.home() / ".one_lab_proctor" / "import.token")))


def _oneseat_pods(pod_ids=None):
    rows = _db().execute("SELECT pod_id, pod_number, pod_site, session_id, scc_org, event_id, event_meta FROM pods "
                         "ORDER BY pod_number, pod_id").fetchall()
    out = []
    for r in rows:
        if pod_ids is not None and r["pod_id"] not in pod_ids:
            continue
        m = re.search(r"pseudoco-(\d{3,4})", str(r["scc_org"] or ""), re.I)
        out.append({"pod_id": r["pod_id"], "pod": str(r["pod_number"] or ""), "site": (r["pod_site"] or "").lower(),
                    "session": str(r["session_id"] or ""), "org": m.group(1) if m else "",
                    "event_id": str(r["event_id"] or ""), "event_meta": _json_or_empty(r["event_meta"])})
    return out


def _json_or_empty(v):
    try:
        d = json.loads(v or "{}")
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def _oneseat_event(pods, typed):
    """(event_id, error) for one send. A typed ID wins; otherwise PODs from different stored events go in separate
    sends; several PODs with no event need the dCloud Event Id typed; a single POD
    with none goes blank, so the seat site gives it its own random event ID."""
    typed = (typed or "").strip().upper()
    known = {p["event_id"].upper() for p in pods if p["event_id"]}
    if typed and typed.isdigit() is False and not typed.startswith("OCEL-"):
        return None, "Event ID: the dCloud Event Id (numbers only, first column of the EventsDetails CSV)."
    if typed:                        # typed wins: PODs are reused, so an older stored ID must not block a new event
        return typed, None
    if len(known) > 1:
        return None, f"These PODs are in different events ({', '.join(sorted(known))}); send each event separately."
    if known and all(p["event_id"] for p in pods):
        return known.pop(), None
    if len(pods) == 1:
        return "", None
    return None, "Enter the dCloud Event Id for these PODs (first column of the EventsDetails CSV)."


@app.route("/api/oneseat/pods")
def oneseat_pods():
    return jsonify({"pods": _oneseat_pods(), "token_set": ONESEAT_TOKEN_FILE.is_file(), "url": ONESEAT_URL})


@app.route("/api/oneseat/seats.csv")
def oneseat_seats_csv():
    ids = [i for i in request.args.get("pods", "").split(",") if i] or None
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["event_id", "event_tz", "event_start", "event_stop", "pod_number", "pod_site", "session_id", "scc_org"])
    for p in _oneseat_pods(ids):
        m = p["event_meta"]
        w.writerow([p["event_id"], m.get("tz", ""), m.get("start", ""), m.get("stop", ""), p["pod"], p["site"],
                    p["session"], f"PseudoCo-{p['org']}" if p["org"] else ""])
    resp = make_response(buf.getvalue())
    resp.headers["Content-Type"] = "text/csv"
    resp.headers["Content-Disposition"] = "attachment; filename=seats.csv"
    return resp


@app.route("/api/oneseat/send", methods=["POST"])
def oneseat_send():
    import urllib.request
    import urllib.error
    data = request.get_json(silent=True) or {}
    ids = [str(i) for i in data.get("pod_ids", [])]
    pods = [p for p in _oneseat_pods(ids) if p["org"]]
    if not pods:
        return jsonify({"error": "None of the ticked PODs has a PseudoCo org yet (the pipeline learns it)."}), 400
    event_id, err = _oneseat_event(pods, str(data.get("event_id", "")))
    if err:
        return jsonify({"error": err}), 400
    meta = next((p["event_meta"] for p in pods if p["event_id"].upper() == event_id and p["event_meta"]), {})
    if not ONESEAT_TOKEN_FILE.is_file():
        return jsonify({"error": "No import token. Run one_lab_proctor/node2/arm.sh import-token on this Mac."}), 400
    token = ONESEAT_TOKEN_FILE.read_text().strip()
    body = json.dumps({"source": "POD Automator", "event_id": event_id, "event_meta": meta,
                       "pods": [{k: p[k] for k in ("pod", "site", "session", "org")} for p in pods]}).encode()
    rq = urllib.request.Request(ONESEAT_URL + "/api/import", data=body, method="POST",
                                headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(rq, timeout=20) as r:
            res = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            why = json.loads(e.read() or b"{}").get("error", "")
        except ValueError:
            why = ""
        typed = str(data.get("event_id", "")).strip()
        if e.code == 409 and not typed and event_id and "has ended" in why:
            # A reused POD still holds the ID of an event that ended: forget it, so the next send starts fresh.
            conn = _db()
            try:
                conn.executemany("UPDATE pods SET event_id='' WHERE pod_id=? AND upper(event_id)=?",
                                 [(p["pod_id"], event_id) for p in pods])
                conn.commit()
            finally:
                conn.close()
            why += " Cleared the old ID from these PODs: type the new dCloud Event Id (or leave it blank for one POD) and send again."
        return jsonify({"error": f"Seat site answered {e.code}"
                        + (" (import token not accepted; run arm.sh import-token)" if e.code == 401 else "")
                        + (f": {why}" if why and e.code != 401 else "")}), 502
    except (urllib.error.URLError, OSError) as e:
        return jsonify({"error": f"Can't reach the seat site: {e}"}), 502
    got = str(res.get("event_id") or "")
    if got:                                   # re-sends of these PODs land in the same event
        conn = _db()
        try:
            conn.executemany("UPDATE pods SET event_id=? WHERE pod_id=?", [(got, p["pod_id"]) for p in pods])
            conn.commit()
        finally:
            conn.close()
    return jsonify({"ok": True, "sent": res.get("pods", len(pods)), "event_id": got,
                    "skipped": len(ids) - len(pods)})


@app.route("/api/upload-event", methods=["POST"])
def upload_event():
    if "file" not in request.files:
        return jsonify({"error": "No file"}), 400
    f = request.files["file"]
    if not f.filename.lower().endswith(".csv"):
        return jsonify({"error": "Must be .csv"}), 400
    try:
        start_pod = int(request.form.get("start_pod") or 1)
    except ValueError:
        return jsonify({"error": "Start POD # must be a number"}), 400
    if start_pod < 1:
        return jsonify({"error": "Start POD # must be 1 or higher"}), 400

    content = f.stream.read().decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(content))
    if not reader.fieldnames:
        return jsonify({"error": "Empty CSV"}), 400

    records, warnings = _parse_event_rows(reader.fieldnames, list(reader), start_pod)
    conn = _db()
    try:
        for rec in records:
            _upsert_pod(conn, rec, "Imported from event CSV")
        conn.commit()
    finally:
        conn.close()

    return jsonify({"status": "ok", "pods_created": len(records),
                    "pods": [{"pod_id": r["pod_id"], "session_id": r["session_id"],
                              "vpn_host": r["vpn_host"]} for r in records],
                    "warnings": warnings,
                    "columns": [h.strip() for h in reader.fieldnames]})


@app.route("/api/add-pod", methods=["POST"])
def add_single_pod():
    """Add (or reload) one POD from the dashboard form — for one-offs outside an event."""
    data = request.get_json(silent=True) or {}
    pod_num = str(data.get("pod_number", "")).strip()
    if not pod_num.isdigit() or int(pod_num) < 1:
        return jsonify({"error": "POD # must be a positive number"}), 400
    session_id = str(data.get("session_id", "")).strip()
    vpn_user = str(data.get("vpn_user", "")).strip()
    vpn_pass = str(data.get("vpn_pass", "")).strip()
    missing = [n for n, v in (("Session ID", session_id), ("Username", vpn_user),
                              ("Password", vpn_pass)) if not v]
    if missing:
        return jsonify({"error": "Required: " + ", ".join(missing)}), 400
    vpn_host = str(data.get("vpn_host", "")).strip() or _vpn_host_for_session(session_id)
    if not vpn_host:
        return jsonify({"error": f"Session ID '{session_id}' does not start with 1 (RTP) "
                                 f"or 4/5 (SJC) — enter the VPN host"}), 400
    router_serial = str(data.get("router_serial", "")).strip()
    rec = {
        "pod_id": f"POD-{int(pod_num)}",
        "session_id": session_id,
        "vpn_host": vpn_host,
        "vpn_user": vpn_user,
        "vpn_pass": vpn_pass,
        "router_ip": DEFAULT_ROUTER_IP,
        "router_serial": router_serial,
        "device_data": {"router_serial": router_serial} if router_serial else {},
        "assigned_to": str(data.get("assigned_to", "")).strip(),
    }
    conn = _db()
    try:
        _upsert_pod(conn, rec, "Added manually")
        conn.commit()
    finally:
        conn.close()
    return jsonify({"status": "ok", "pod_id": rec["pod_id"], "vpn_host": vpn_host})


# ---------------------------------------------------------------------------
# Upgrade Config endpoints
# ---------------------------------------------------------------------------

@app.route("/api/upgrade/config", methods=["GET"])
def api_upgrade_config_get():
    c = _db()
    rows = c.execute("SELECT * FROM upgrade_config").fetchall()
    c.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/upgrade/config", methods=["POST"])
def api_upgrade_config_set():
    data = request.json
    device_type = data.get("device_type")
    golden = data.get("golden_version", "").strip()
    if not device_type or not golden:
        return jsonify({"status": "error", "message": "device_type and golden_version required"}), 400
    c = _db()
    c.execute("""INSERT INTO upgrade_config (device_type, golden_version, updated_at)
                 VALUES (?, ?, datetime('now'))
                 ON CONFLICT(device_type) DO UPDATE SET
                     golden_version=excluded.golden_version,
                     updated_at=excluded.updated_at""",
              (device_type, golden))
    c.commit(); c.close()
    return jsonify({"status": "ok"})


@app.route("/api/upgrade/upload-image", methods=["POST"])
def api_upgrade_upload_image():
    """Receive a .bin image and save it locally to data/images/.
    At upgrade time the pipeline container will check Ubuntu PC first,
    and only copy from here if the file is not already there."""
    if "file" not in request.files:
        return jsonify({"status": "error", "message": "No file provided"}), 400
    f = request.files["file"]
    device_type = request.form.get("device_type", "switch")
    if not f.filename.endswith(".bin"):
        return jsonify({"status": "error", "message": "File must be a .bin image"}), 400

    filename = f.filename
    images_dir = Path(__file__).parent / "data" / "images"
    images_dir.mkdir(parents=True, exist_ok=True)
    local_path = images_dir / filename
    f.save(str(local_path))

    # Update DB
    c = _db()
    c.execute("UPDATE upgrade_config SET image_filename=?, image_path=?, updated_at=datetime('now') WHERE device_type=?",
              (filename, f"/home/cisco/{filename}", device_type))
    c.commit(); c.close()

    return jsonify({"status": "ok", "filename": filename, "local_path": str(local_path)})


def _run_upgrade_container(pod_id, step_name, script):
    """
    Run an upgrade script in a docker container, streaming stdout to pipeline_logs
    and updating the step result live. Shared by switch and router upgrade endpoints.
    """
    import subprocess as sp

    # Mark step as running
    c2 = _db()
    c2.execute("INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, started_at, result) "
               "VALUES (?, ?, 'running', datetime('now'), 'Starting...')", (pod_id, step_name))
    c2.commit(); c2.close()

    cmd = [
        "docker", "run", "--rm",
        "--network", f"container:vpn-{pod_id}",
        "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
        "--entrypoint", "python3",
        "pod-automator:latest", "-u", "-c", script
    ]

    ok_val, result_val = False, "No output"
    last_progress = ""
    try:
        proc = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        for raw_line in proc.stdout:
            line = raw_line.rstrip()
            if not line:
                continue
            # Write to live logs
            cx = _db()
            cx.execute("INSERT INTO pipeline_logs (pod_id, log_line) VALUES (?, ?)",
                       (pod_id, f"[{step_name}] {line}"))
            cx.commit()
            # Update live result field with latest meaningful line
            if not line.startswith("("):
                last_progress = line.strip()
                cx.execute("UPDATE pipeline_steps SET result=? WHERE pod_id=? AND step_name=?",
                           (last_progress[:500], pod_id, step_name))
                cx.commit()
            cx.close()
            # Parse final result tuple
            if line.startswith("("):
                try: ok_val, result_val = eval(line)
                except Exception: pass
        proc.wait(timeout=60)
    except Exception as e:
        result_val = f"Container error: {e}"

    status = "completed" if ok_val else "failed"
    c3 = _db()
    c3.execute("INSERT OR REPLACE INTO pipeline_steps "
               "(pod_id, step_name, status, started_at, completed_at, result) "
               "VALUES (?, ?, ?, datetime('now'), datetime('now'), ?)",
               (pod_id, step_name, status, str(result_val)[:500]))
    c3.commit(); c3.close()


@app.route("/api/upgrade/switch/<pod_id>/<switch_key>", methods=["POST"])
def api_upgrade_switch(pod_id, switch_key):
    """Run switch upgrade for a specific switch in a POD."""
    import threading
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=8
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    c = _db()
    cfg = c.execute("SELECT * FROM upgrade_config WHERE device_type='switch'").fetchone()
    c.close()
    if not cfg or not cfg["image_filename"]:
        return jsonify({"status": "error", "message": "No switch image configured — upload one first"}), 400

    golden = cfg["golden_version"]
    image = cfg["image_filename"]

    def _upgrade():
        script = (
            "import sys; sys.path.insert(0, '.'); import onboard_router; "
            f"onboard_router.UPGRADE_IMAGE_SWITCH = '{image}'; "
            f"onboard_router.GOLDEN_VERSION_SWITCH = '{golden}'; "
            f"ok, result = onboard_router.phase_switch_upgrade('{switch_key}'); "
            "print(repr((ok, result)))"
        )
        step_name = f"upgrade_{switch_key}"
        _run_upgrade_container(pod_id, step_name, script)

    threading.Thread(target=_upgrade, daemon=True).start()
    return jsonify({"status": "ok", "message": f"Switch upgrade started for {switch_key} on {pod_id}"})


@app.route("/api/upgrade/router/<pod_id>", methods=["POST"])
def api_upgrade_router(pod_id):
    """Run router upgrade for a POD."""
    import threading
    r = subprocess.run(
        ["docker", "inspect", f"vpn-{pod_id}", "--format", "{{.State.Status}}"],
        capture_output=True, text=True, timeout=8
    )
    if r.returncode != 0 or r.stdout.strip() != "running":
        return jsonify({"status": "error", "message": f"VPN container vpn-{pod_id} is not running"}), 400

    c = _db()
    cfg = c.execute("SELECT * FROM upgrade_config WHERE device_type='router'").fetchone()
    pod = c.execute("SELECT router_ip FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
    c.close()
    if not cfg or not cfg["image_filename"]:
        return jsonify({"status": "error", "message": "No router image configured — upload one first"}), 400

    golden = cfg["golden_version"]
    image = cfg["image_filename"]
    router_ip = pod["router_ip"] if pod else "198.18.133.25"

    def _upgrade():
        script = (
            "import sys; sys.path.insert(0, '.'); import onboard_router; "
            f"onboard_router.ROUTER_IP = '{router_ip}'; "
            f"onboard_router.UPGRADE_IMAGE_ROUTER = '{image}'; "
            f"onboard_router.GOLDEN_VERSION_ROUTER = '{golden}'; "
            "ok, result = onboard_router.phase_router_upgrade(); "
            "print(repr((ok, result)))"
        )
        step_name = "upgrade_router"
        _run_upgrade_container(pod_id, step_name, script)

    threading.Thread(target=_upgrade, daemon=True).start()
    return jsonify({"status": "ok", "message": f"Router upgrade started for {pod_id}"})


@app.route("/api/upgrade/status/<pod_id>")
def api_upgrade_status(pod_id):
    """Return upgrade step statuses for a POD."""
    c = _db()
    rows = c.execute(
        "SELECT step_name, status, result, completed_at FROM pipeline_steps "
        "WHERE pod_id=? AND step_name LIKE 'upgrade_%'", (pod_id,)
    ).fetchall()
    c.close()
    return jsonify([dict(r) for r in rows])
@app.route("/api/vpn-connect-pod/<pod_id>", methods=["POST"])
def vpn_connect_pod(pod_id):
    """Connect VPN for a single POD (Docker stack, VPN container only)."""
    import subprocess
    try:
        r = subprocess.run(
            [sys.executable, "docker/generate.py", "--db", "--up", "--pod", pod_id, "--vpn-only"],
            capture_output=True, text=True, timeout=300,
            cwd=os.path.dirname(os.path.abspath(__file__))
        )
        output = (r.stdout + r.stderr)[:2000]
        return jsonify({
            "status": "ok" if r.returncode == 0 else "error",
            "output": output
        })
    except subprocess.TimeoutExpired:
        return jsonify({"status": "error", "output": "Timed out after 300s"})
    except Exception as e:
        return jsonify({"status": "error", "output": str(e)[:500]})

@app.route("/api/vpn/connect/<pod_id>", methods=["POST"])
def api_vpn_connect(pod_id):
    """Reconnect VPN: teardown then bring up fresh (picks up latest image)."""
    import subprocess
    dp_id = pod_id.lower()
    # Tear down existing container if any
    subprocess.run(
        ["docker", "compose", "-p", dp_id, "down", "vpn"],
        capture_output=True, timeout=30
    )
    # Bring up fresh via generate.py
    try:
        r = subprocess.run(
            [sys.executable, "docker/generate.py", "--db", "--up", "--pod", pod_id, "--vpn-only"],
            capture_output=True, text=True, timeout=300,
            cwd=os.path.dirname(os.path.abspath(__file__))
        )
        output = (r.stdout + r.stderr)[:2000]
        return jsonify({
            "status": "ok" if r.returncode == 0 else "error",
            "output": output
        })
    except subprocess.TimeoutExpired:
        return jsonify({"status": "error", "output": "Timed out after 300s"})
    except Exception as e:
        return jsonify({"status": "error", "output": str(e)[:500]})

SESSION_TABLES = ("pipeline_steps", "pipeline_logs", "scc_checklist",
                  "fabric_steps", "sda_steps", "duo_steps", "duo_scc_steps",
                  "ise_steps", "preflight_results", "cloudfabric_steps", "cloudfabric_devices")
# failure_events is deliberately excluded: it is append-only history and
# outliving the run that produced it is the whole point of it.


def _existing_tables(conn) -> set:
    """Table names actually present in this database."""
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}


def _wipe_tables(conn, tables, pod_id: str = None) -> tuple:
    """Delete rows from each table that EXISTS, one statement at a time.

    Returns (wiped, missing, failed).

    sda_steps and fabric_steps are created lazily -- by sda_fabric.py and
    evpn_fabric.py respectively -- so an install that has never run the fabric
    cards simply does not have them. The wipe used to be one loop over a fixed
    list, so on those machines it raised "no such table: sda_steps" and every
    table AFTER it in the list (duo_steps, ise_steps) was never wiped at all,
    while the reset reported a hard failure. A table that does not exist has no
    rows to delete: that is a note, not an error.

    Each DELETE is also independent now, so one failure cannot abandon the rest.
    """
    present = _existing_tables(conn)
    wiped, missing, failed = [], [], []
    for tbl in tables:
        if tbl not in present:
            missing.append(tbl)
            continue
        try:
            if pod_id is None:
                conn.execute(f"DELETE FROM {tbl}")
            else:
                conn.execute(f"DELETE FROM {tbl} WHERE pod_id=?", (pod_id,))
            wiped.append(tbl)
        except sqlite3.Error as e:
            failed.append(f"{tbl}: {e}")
    return wiped, missing, failed


def _count_rows(conn, tables, pod_id: str = None) -> dict:
    """Row counts for the tables that exist; absent tables are simply absent."""
    present = _existing_tables(conn)
    out = {}
    for tbl in tables:
        if tbl not in present:
            continue
        try:
            if pod_id is None:
                out[tbl] = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            else:
                out[tbl] = conn.execute(f"SELECT COUNT(*) FROM {tbl} WHERE pod_id=?",
                                        (pod_id,)).fetchone()[0]
        except sqlite3.Error:
            continue
    return out


def _pod_container_names(pod_id: str) -> list:
    """Every container this POD can leave behind, not just the obvious two.

    The resets used to look only for vpn-POD-N and pipeline-POD-N. That misses
    the WinRM proxies (winrm-proxy-pod-N-<epoch>, note the LOWERCASED pod) and
    any Duo/ISE card container, which docker names randomly and which joins the
    POD's netns with --network container:vpn-POD-N. A card container that
    survives the wipe keeps writing its step rows afterwards, so a reset that
    reported success re-populates seconds later.
    """
    import subprocess as _sp
    found, seen = [], set()

    def _add(name):
        if name and name not in seen:
            seen.add(name)
            found.append(name)

    for _pat in (f"vpn-{pod_id}", f"pipeline-{pod_id}",
                 f"winrm-proxy-{pod_id.lower()}"):
        try:
            r = _sp.run(["docker", "ps", "-a", "--format", "{{.Names}}",
                         f"--filter=name={_pat}"],
                        capture_output=True, text=True, timeout=15)
            for n in r.stdout.split():
                _add(n.strip())
        except Exception:
            pass

    # Containers sharing the POD's network namespace -- the card containers.
    try:
        _vid = _sp.run(["docker", "inspect", "-f", "{{.Id}}", f"vpn-{pod_id}"],
                       capture_output=True, text=True, timeout=15).stdout.strip()
        if _vid:
            _ids = _sp.run(["docker", "ps", "-aq"], capture_output=True,
                           text=True, timeout=15).stdout.split()
            for _cid in _ids:
                try:
                    _nm = _sp.run(["docker", "inspect", "-f",
                                   "{{.HostConfig.NetworkMode}}", _cid],
                                  capture_output=True, text=True,
                                  timeout=10).stdout.strip()
                    if _nm in (f"container:{_vid}", f"container:vpn-{pod_id}"):
                        _n = _sp.run(["docker", "inspect", "-f", "{{.Name}}", _cid],
                                     capture_output=True, text=True,
                                     timeout=10).stdout.strip().lstrip("/")
                        _add(_n or _cid)
                except Exception:
                    continue
    except Exception:
        pass
    return found


def _stop_pod_containers(pod_id: str, log=None) -> list:
    """Compose-down the POD, then force-remove anything still standing.

    Runs compose in-process per POD rather than through one generate.py call
    for every POD. That outer call was wrapped in a single 180s timeout while
    each compose down gets 60s of its own, so with four or more PODs the parent
    timed out, the child kept running AND KEPT THE SQLITE DB OPEN, and the wipe
    that followed could fail on a locked database -- while still reporting
    success.
    """
    import subprocess as _sp
    _log = log or (lambda m: None)
    notes = []
    try:
        from docker.generate import generate_compose, read_db as _gen_read_db
        import tempfile as _tf
        # generate_compose needs read_db's MERGED dict, not a raw pods row: it
        # renames router_serial -> serial and adds pod_subnet / host_data. Handing
        # it the raw row fails with "Missing template variable: serial", so
        # compose down never ran and the POD's network and volume stayed behind
        # while the containers were force-removed around them.
        _row = None
        try:
            _row = next((p for p in _gen_read_db(status_filter=())
                         if p["pod_id"] == pod_id), None)
        except Exception as _re:
            notes.append(f"{pod_id} could not load compose inputs: {str(_re)[:90]}")
        if _row is None:
            # read_db skips PODs with no VPN credentials. Nothing to compose-down
            # in that case, but the force-remove below still applies.
            notes.append(f"{pod_id} not renderable for compose (no VPN creds?) — "
                         f"removing containers by name only")
        if _row is not None:
            with _tf.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as _f:
                _f.write(generate_compose(dict(_row)))
                _tmp = _f.name
            try:
                r = _sp.run(["docker", "compose", "-p", pod_id.lower(), "-f", _tmp,
                             "down", "-v", "--remove-orphans"],
                            capture_output=True, text=True, timeout=120)
                notes.append(f"{pod_id} compose down: "
                             f"{'ok' if r.returncode == 0 else 'rc=' + str(r.returncode)}")
            finally:
                try:
                    os.unlink(_tmp)
                except Exception:
                    pass
    except Exception as e:
        notes.append(f"{pod_id} compose down error: {str(e)[:110]}")

    # Whatever compose did not own still has to go.
    for _cn in _pod_container_names(pod_id):
        try:
            _sp.run(["docker", "rm", "-f", _cn], capture_output=True, timeout=20)
            notes.append(f"{pod_id} removed container {_cn}")
        except Exception as e:
            notes.append(f"{pod_id} could not remove {_cn}: {str(e)[:70]}")
    for n in notes:
        _log(n)
    return notes


def _pod_session_files(pod_id: str) -> list:
    """Per-POD files that must not outlive the POD.

    A stale scc_session_POD-N.json is a usable fallback session, so leaving one
    behind lets the NEXT POD with that id silently reuse the old lab's session.
    Full Reset already deleted these; per-POD delete did not.
    """
    return list((Path(__file__).parent / "data").glob(f"scc_session_{pod_id}.json"))


def _delete_all_pod_data(conn, pod_id):
    """Delete all session data for a POD across every pod_id-keyed table."""
    _wipe_tables(conn, SESSION_TABLES, pod_id=pod_id)


@app.route("/api/delete-pod/<pod_id>", methods=["POST"])
def delete_pod(pod_id):
    """Delete a POD and all its data from the DB, stopping its Docker containers first."""
    import subprocess as _sp
    _steps, _errors = [], []

    # Same hazard as Full Reset: a Duo card runs in this process and an ISE card
    # in its own container, and either will re-create this POD's step rows after
    # they are deleted.
    try:
        if pod_id in _runners and _runners[pod_id].is_alive():
            _errors.append(f"a pipeline thread is still running for {pod_id} — its "
                           f"rows may reappear; stop it and delete again")
    except Exception:
        pass
    if pod_id in _DUO_INFLIGHT:
        _errors.append(f"the Duo card is still running for {pod_id} — it will "
                       f"re-create duo_steps rows after this delete")
    if pod_id in _DUO_SCC_INFLIGHT:
        _errors.append(f"the DUO-SCC card is still running for {pod_id} — it will "
                       f"re-create duo_scc_steps rows after this delete")

    # Fault Lab faults are live Meraki config: put them back before the POD's
    # org mapping disappears with its row. A failed revert keeps its record.
    _fl_steps, _fl_errors = _faultlab_teardown(pod_id)
    _steps.extend(_fl_steps)
    _errors.extend(_fl_errors)

    # Compose down plus every container this POD can leave behind: the WinRM
    # proxies and card containers were previously missed.
    _steps.extend(_stop_pod_containers(pod_id))

    try:
        conn = _db()
        _delete_all_pod_data(conn, pod_id)
        conn.execute("DELETE FROM pods WHERE pod_id=?", (pod_id,))
        conn.commit()
        conn.close()
        _steps.append(f"db rows deleted for {pod_id}")
    except Exception as _e:
        _errors.append(f"DB delete FAILED for {pod_id}: {str(_e)[:150]}")

    # Verify, so a locked DB cannot read as a successful delete.
    try:
        conn = _db()
        _left = _count_rows(conn, ("pods",) + SESSION_TABLES, pod_id=pod_id)
        conn.close()
        _dirty = {t: n for t, n in _left.items() if n}
        if _dirty:
            _errors.append(f"rows SURVIVED the delete for {pod_id}: {_dirty}")
        else:
            _steps.append("verified: no rows remain for this POD")
    except Exception as _e:
        _errors.append(f"could not verify the delete: {str(_e)[:120]}")

    # Verify docker too. A compose failure previously left the network and
    # volume behind while the endpoint still said "deleted".
    try:
        _left_c = _pod_container_names(pod_id)
        if _left_c:
            _errors.append(f"containers SURVIVED the delete for {pod_id}: {_left_c}")
        else:
            _steps.append("verified: no containers remain for this POD")
    except Exception as _e:
        _errors.append(f"could not verify containers: {str(_e)[:110]}")

    # Full Reset removed these; per-POD delete did not, so a stale session file
    # stayed behind for the next POD with the same id to pick up.
    for _sf in _pod_session_files(pod_id):
        try:
            _sf.unlink()
            _steps.append(f"session file deleted: {_sf.name}")
        except Exception as _e:
            _errors.append(f"could not delete {_sf.name}: {str(_e)[:80]}")

    _ok = not _errors
    return jsonify({
        "status": "ok" if _ok else "error",
        "message": (f"{pod_id} deleted and verified" if _ok
                    else f"{pod_id} NOT fully deleted: " + " | ".join(_errors)),
        "errors": _errors,
        "steps": _steps,
    }), (200 if _ok else 500)


@app.route("/api/reset-pipeline/<pod_id>", methods=["POST"])
def reset_pipeline(pod_id):
    """Reset all pipeline steps and session data so the pipeline can be re-run fresh.
    Also stops the pipeline container so Run All launches a clean new one."""
    # Stop the pipeline container if it's running
    try:
        subprocess.run(
            ["docker", "rm", "-f", f"pipeline-{pod_id}"],
            capture_output=True, timeout=15
        )
    except Exception:
        pass
    conn = _db()
    _delete_all_pod_data(conn, pod_id)
    conn.execute("""UPDATE pods SET status='pending', sdwan_online='', notes='',
                    updated_at=datetime('now') WHERE pod_id=?""", (pod_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "ok", "message": f"{pod_id} pipeline reset — ready to re-run"})


@app.route("/api/pod-assigned/<pod_id>", methods=["POST"])
def pod_assigned(pod_id):
    """Update the assigned_to field for a POD."""
    data = request.get_json(force=True)
    assigned_to = data.get("assigned_to", "")
    conn = _db()
    conn.execute("UPDATE pods SET assigned_to=?, updated_at=datetime('now') WHERE pod_id=?", (assigned_to, pod_id))
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/pod-scc-keys/<pod_id>", methods=["GET"])
def get_scc_keys(pod_id):
    """Return SCC API key/secret for a POD.
    Priority: pods table override → org_credentials fallback (same as _scc_load_keys)."""
    import re as _re
    conn = _db()
    row = conn.execute(
        "SELECT scc_api_key, scc_api_secret, scc_org FROM pods WHERE pod_id=?", (pod_id,)
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"scc_api_key": "", "scc_api_secret": ""})
    # 1. POD-level override
    if row["scc_api_key"] and row["scc_api_secret"]:
        return jsonify({"scc_api_key": row["scc_api_key"], "scc_api_secret": row["scc_api_secret"]})
    # 2. Fallback: org_credentials table
    m = _re.search(r"pseudoco-(\d+)", row["scc_org"] or "")
    if m:
        conn2 = _db()
        oc = conn2.execute(
            "SELECT scc_api_key, scc_api_secret FROM org_credentials WHERE org_number=?", (m.group(1),)
        ).fetchone()
        conn2.close()
        if oc and oc["scc_api_key"] and oc["scc_api_secret"]:
            return jsonify({"scc_api_key": oc["scc_api_key"], "scc_api_secret": oc["scc_api_secret"]})
    return jsonify({"scc_api_key": "", "scc_api_secret": ""})


@app.route("/api/pod-scc-keys/<pod_id>", methods=["POST"])
def save_scc_keys(pod_id):
    """Save SCC API key/secret for a POD."""
    data = request.get_json(force=True)
    key = data.get("scc_api_key", "").strip()
    secret = data.get("scc_api_secret", "").strip()
    conn = _db()
    conn.execute(
        "UPDATE pods SET scc_api_key=?, scc_api_secret=?, updated_at=datetime('now') WHERE pod_id=?",
        (key, secret, pod_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/pod-duo-keys/<pod_id>", methods=["GET"])
def get_duo_keys(pod_id):
    """Return Duo Admin API credentials for a POD."""
    conn = _db()
    row = conn.execute(
        "SELECT duo_ikey, duo_skey, duo_host FROM pods WHERE pod_id=?", (pod_id,)
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"duo_ikey": "", "duo_skey": "", "duo_host": ""})
    return jsonify({
        "duo_ikey": row["duo_ikey"] or "",
        "duo_skey": row["duo_skey"] or "",
        "duo_host": row["duo_host"] or "",
    })


@app.route("/api/pod-duo-keys/<pod_id>", methods=["POST"])
def save_duo_keys(pod_id):
    """Save Duo Admin API credentials for a POD."""
    data = request.get_json(force=True)
    ikey = data.get("duo_ikey", "").strip()
    skey = data.get("duo_skey", "").strip()
    host = data.get("duo_host", "").strip()
    conn = _db()
    conn.execute(
        "UPDATE pods SET duo_ikey=?, duo_skey=?, duo_host=?, updated_at=datetime('now') WHERE pod_id=?",
        (ikey, skey, host, pod_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/pod-sa-keys/<pod_id>", methods=["GET"])
def get_sa_keys(pod_id):
    """Return Secure Access API credentials for a POD."""
    conn = _db()
    row = conn.execute(
        "SELECT sa_org_id, sa_api_key, sa_api_secret FROM pods WHERE pod_id=?", (pod_id,)
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"sa_org_id": "", "sa_api_key": "", "sa_api_secret": ""})
    return jsonify({
        "sa_org_id":     row["sa_org_id"] or "",
        "sa_api_key":    row["sa_api_key"] or "",
        "sa_api_secret": row["sa_api_secret"] or "",
    })


@app.route("/api/pod-sa-keys/<pod_id>", methods=["POST"])
def save_sa_keys(pod_id):
    """Save Secure Access API credentials for a POD."""
    data = request.get_json(force=True)
    org_id = data.get("sa_org_id", "").strip()
    key    = data.get("sa_api_key", "").strip()
    secret = data.get("sa_api_secret", "").strip()
    conn = _db()
    conn.execute(
        "UPDATE pods SET sa_org_id=?, sa_api_key=?, sa_api_secret=?, updated_at=datetime('now') WHERE pod_id=?",
        (org_id, key, secret, pod_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


# ── Org-level credentials (shared across all PODs of the same org) ────────────

@app.route("/api/org-credentials", methods=["GET"])
def list_org_credentials():
    """List all org numbers that have credentials configured."""
    conn = _db()
    rows = conn.execute(
        "SELECT org_number, duo_saml_app_ikey, updated_at FROM org_credentials ORDER BY CAST(org_number AS INTEGER)"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/org-credentials/<org_number>", methods=["GET"])
def get_org_credentials(org_number):
    """Return all credentials for a given org number."""
    conn = _db()
    row = conn.execute(
        "SELECT * FROM org_credentials WHERE org_number=?", (org_number,)
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"org_number": org_number, "duo_ikey": "", "duo_skey": "", "duo_host": "",
                        "duo_saml_app_ikey": "",
                        "scc_api_key": "", "scc_api_secret": "",
                        "sa_org_id": "", "sa_api_key": "", "sa_api_secret": "",
                        "scc_email": "", "scc_password": "", "authproxy_cfg": "",
                        "sa_scim_token": "", "authproxy_enroll_blob": "",
                        "authproxy_blob_saved_at": "",
                        "pxgrid_cloud_email": "", "pxgrid_cloud_password": "",
                        "pxgrid_cloud_account": ""})
    return jsonify(dict(row))


@app.route("/api/org-credentials/<org_number>", methods=["POST"])
def save_org_credentials(org_number):
    """Create or update credentials for a given org number.
    Empty string values are ignored — existing DB values are preserved.
    This prevents accidental wipes when password fields aren't visible in the form.
    """
    data = request.get_json(force=True)
    conn = _db()
    # For new orgs: insert with whatever values were provided (empty is fine as placeholder)
    conn.execute("""
        INSERT OR IGNORE INTO org_credentials (org_number, updated_at)
        VALUES (?, datetime('now'))
    """, (org_number,))
    # For each field: only update if the submitted value is non-empty
    fields = {
        "duo_ikey":          data.get("duo_ikey", "").strip(),
        "duo_skey":          data.get("duo_skey", "").strip(),
        "duo_host":          data.get("duo_host", "").strip(),
        "duo_saml_app_ikey": data.get("duo_saml_app_ikey", "").strip(),
        "scc_api_key":       data.get("scc_api_key", "").strip(),
        "scc_api_secret":    data.get("scc_api_secret", "").strip(),
        "sa_org_id":         data.get("sa_org_id", "").strip(),
        "sa_api_key":        data.get("sa_api_key", "").strip(),
        "sa_api_secret":     data.get("sa_api_secret", "").strip(),
        "scc_email":         data.get("scc_email", "").strip(),
        "scc_password":      data.get("scc_password", "").strip(),
        "authproxy_cfg":          data.get("authproxy_cfg", ""),  # preserve whitespace
        "sa_scim_token":          data.get("sa_scim_token", "").strip(),
        "authproxy_enroll_blob":  data.get("authproxy_enroll_blob", "").strip(),
        "pxgrid_cloud_email":     data.get("pxgrid_cloud_email", "").strip(),
        "pxgrid_cloud_password":  data.get("pxgrid_cloud_password", "").strip(),
        "pxgrid_cloud_account":   data.get("pxgrid_cloud_account", "").strip(),
    }
    updates = {k: v for k, v in fields.items() if v != ""}
    if updates:
        set_clause = ", ".join(f"{k}=?" for k in updates)
        conn.execute(
            f"UPDATE org_credentials SET {set_clause}, updated_at=datetime('now') WHERE org_number=?",
            list(updates.values()) + [org_number]
        )
    # If a new blob was submitted, stamp its individual save time so UI can warn when stale
    if data.get("authproxy_enroll_blob", "").strip():
        conn.execute(
            "UPDATE org_credentials SET authproxy_blob_saved_at=datetime('now') WHERE org_number=?",
            (org_number,)
        )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


ORG_CSV_COLS = [
    "org_number", "duo_ikey", "duo_skey", "duo_host",
    "duo_saml_app_ikey",
    "scc_api_key", "scc_api_secret",
    "sa_org_id", "sa_api_key", "sa_api_secret",
    "scc_email", "scc_password", "authproxy_cfg",
    "sa_scim_token", "authproxy_enroll_blob",
]


@app.route("/api/org-credentials/export.csv")
def export_org_credentials_csv():
    """Download all org credentials as a CSV file."""
    import csv, io
    conn = _db()
    rows = conn.execute(
        "SELECT " + ",".join(ORG_CSV_COLS) + " FROM org_credentials ORDER BY CAST(org_number AS INTEGER)"
    ).fetchall()
    conn.close()
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=ORG_CSV_COLS)
    w.writeheader()
    for r in rows:
        w.writerow(dict(r))
    output = buf.getvalue()
    return output, 200, {
        "Content-Type": "text/csv",
        "Content-Disposition": "attachment; filename=org_credentials.csv",
    }


@app.route("/api/org-credentials/import", methods=["POST"])
def import_org_credentials_csv():
    """Bulk upsert org credentials from an uploaded CSV file."""
    import csv, io
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "No file uploaded"}), 400
    try:
        text = f.read().decode("utf-8-sig")  # strip BOM if present
        reader = csv.DictReader(io.StringIO(text))
        # Validate header
        missing = [c for c in ORG_CSV_COLS if c not in (reader.fieldnames or [])]
        if missing:
            return jsonify({"error": "Missing columns: " + ", ".join(missing)}), 400
        conn = _db()
        imported = 0
        skipped = 0
        for row in reader:
            org_num = row.get("org_number", "").strip()
            if not org_num:
                skipped += 1
                continue
            conn.execute("""
                INSERT INTO org_credentials
                    (org_number, duo_ikey, duo_skey, duo_host,
                     duo_saml_app_ikey,
                     scc_api_key, scc_api_secret,
                     sa_org_id, sa_api_key, sa_api_secret,
                     scc_email, scc_password, authproxy_cfg, sa_scim_token, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))
                ON CONFLICT(org_number) DO UPDATE SET
                    duo_ikey=excluded.duo_ikey, duo_skey=excluded.duo_skey, duo_host=excluded.duo_host,
                    duo_saml_app_ikey=excluded.duo_saml_app_ikey,
                    scc_api_key=excluded.scc_api_key, scc_api_secret=excluded.scc_api_secret,
                    sa_org_id=excluded.sa_org_id, sa_api_key=excluded.sa_api_key, sa_api_secret=excluded.sa_api_secret,
                    scc_email=excluded.scc_email,
                    scc_password=excluded.scc_password,
                    authproxy_cfg=excluded.authproxy_cfg,
                    sa_scim_token=excluded.sa_scim_token,
                    updated_at=datetime('now')
            """, (
                org_num,
                row.get("duo_ikey", "").strip(), row.get("duo_skey", "").strip(), row.get("duo_host", "").strip(),
                row.get("duo_saml_app_ikey", "").strip(),
                row.get("scc_api_key", "").strip(), row.get("scc_api_secret", "").strip(),
                row.get("sa_org_id", "").strip(), row.get("sa_api_key", "").strip(), row.get("sa_api_secret", "").strip(),
                row.get("scc_email", "").strip(),
                row.get("scc_password", "").strip(),
                row.get("authproxy_cfg", "").strip(),
                row.get("sa_scim_token", "").strip(),
            ))
            imported += 1
        conn.commit()
        conn.close()
        return jsonify({"status": "ok", "imported": imported, "skipped": skipped})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/global-config", methods=["GET"])
def get_global_config():
    """Return global key-value config (CCO credentials etc.)."""
    conn = _db()
    cco_user = _get_global_config(conn, "cco_username")
    cco_pass = _get_global_config(conn, "cco_password")
    conn.close()
    return jsonify({"cco_username": cco_user, "cco_password": cco_pass})


@app.route("/api/global-config", methods=["POST"])
def save_global_config():
    """Save global key-value config."""
    data = request.get_json(force=True)
    conn = _db()
    for key in ("cco_username", "cco_password"):
        if key in data:
            _set_global_config(conn, key, (data[key] or "").strip())
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})






# !! DO NOT REMOVE THE DECORATOR BELOW — this has been dropped 3 times by edits inserting new routes above this function !!
@app.route("/api/run-pod/<pod_id>", methods=["POST"])
def run_pod(pod_id):
    """Run the pipeline for a single POD (VPN must already be connected)."""
    import subprocess, os, tempfile
    from docker.generate import generate_compose, read_db
    pods = read_db(status_filter=("pending", "available", "ready", "running", "in_progress", ""))
    p = next((p for p in pods if p["pod_id"] == pod_id), None)
    if not p:
        return jsonify({"status": "error", "message": f"POD {pod_id} not found in DB"})
    # Pipeline-only runs used to skip the pre-check entirely; gate them like
    # run-pod-full so a POD without its dashboard automation is not started.
    if not request.args.get("skip_preflight"):
        _pf_d = {}
        _pf_ok, _pf_msg = _preflight_gate(pod_id, ["pipeline"], detail=_pf_d)
        _preflight_remember(pod_id, _pf_ok, _pf_msg, ["pipeline"],
                            _pf_d.get("degraded"), _pf_d.get("dash_fail", ""))
        if not _pf_ok:
            return jsonify({"status": "error", "preflight": "blocked",
                            "message": _pf_msg}), 409
    compose = generate_compose(p)
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False)
    tmp.write(compose)
    tmp.close()
    try:
        r = subprocess.run(
            ["docker", "compose", "-p", pod_id.lower(), "-f", tmp.name, "up", "-d", "pipeline"],
            capture_output=True, text=True, timeout=30
        )
        return jsonify({
            "status": "ok" if r.returncode == 0 else "error",
            "message": f"Pipeline started for {pod_id}" if r.returncode == 0 else (r.stderr[:300] or r.stdout[:300])
        })
    finally:
        os.unlink(tmp.name)


# ══════════════════════════════════════════════════════════════════════════════
# FULL AUTOMATION ORCHESTRATOR — pipeline (+ Duo) (+ ISE)
#
# The three run in three different execution contexts and cannot be merged into
# one step list: the pipeline is a compose service, the ISE card is a one-shot
# container, and the Duo card is a HOST thread (it needs host WinRM routing and
# host Playwright). So this chains them instead, each keeping its own runner,
# its own table and its own card. Nothing about running them individually
# changes.
#
# Concurrency is two independent limits, not one budget. Docker Desktop
# pre-reserves its memory as a fixed VM allocation, so container work and
# host-side Playwright do not compete for the same RAM:
#
#   pipeline  -> containers, ~280MB each measured, bounded by Docker's cap
#   Duo       -> host Chromium: ~1 GB peak per card MEASURED (0.9-1.4 GB alone,
#                4.5-5.1 GB for five at once; the ~700MB first estimated was
#                low). Bounded by DUO_MAX_CONCURRENT + the memory gate below.
#
# 30 PODs serialised on Duo would take ~12.5 hours, which is why this is a
# semaphore and not a lock.
DUO_MAX_CONCURRENT = 5
_duo_slots = threading.Semaphore(DUO_MAX_CONCURRENT)

# ── Host-browser admission (2026-09-28 re-measure) ────────────────────────────
# Measured, not estimated: one Duo card peaks at ~0.9-1.4 GB of host Chromium
# and five at once peaked at 4.5-5.1 GB (failure_events "peak host Chromium
# RSS", Sep 1-21) — ~1 GB per card, not the ~700MB assumed above. On this Mac
# (24 GB; Docker Desktop's VM holds 7.75 GB; desktop apps ~3-4 GB; wired ~3 GB)
# that leaves roughly 8 GB for host Chromium, shared by Duo cards, SCC resets
# (~3.5-4 min each) and the ISE host halves (steps 2, 4, 5 — one browser each).
#
# Fixed caps bound the worst case; this gate adapts to what else the Mac is
# doing: a new host-browser run waits while the kernel reports less than
# HOST_MEM_FREE_MIN_PCT free (kern.memorystatus_level, the figure
# memory_pressure prints). It holds its slot while it waits, so the caps still
# bound the total.
HOST_MEM_FREE_MIN_PCT = 20
SCC_RESET_MAX_CONCURRENT = 3
_scc_reset_slots = threading.Semaphore(SCC_RESET_MAX_CONCURRENT)


def _linux_meminfo(path="/proc/meminfo"):
    """(total_mb, available_mb) from /proc/meminfo, or None off Linux."""
    try:
        with open(path) as fh:
            kb = {l.split(":")[0]: int(l.split()[1]) for l in fh if l.split()[1:2]}
    except (OSError, ValueError, IndexError):
        return None
    if not kb.get("MemTotal") or "MemAvailable" not in kb:
        return None
    return kb["MemTotal"] // 1024, kb["MemAvailable"] // 1024


def _host_mem_free_pct(_meminfo=None):
    """Free-memory percentage of this host, or None if it cannot be read.

    macOS: the kernel's own figure (kern.memorystatus_level, what
    memory_pressure prints). Linux: MemAvailable / MemTotal — without this the
    gate never engaged on the Linux automator (sysctl has no such key there).
    """
    mi = _meminfo if _meminfo is not None else _linux_meminfo()
    if mi:
        total, avail = mi
        return int(avail * 100 / total) if total else None
    try:
        r = subprocess.run(["sysctl", "-n", "kern.memorystatus_level"],
                           capture_output=True, text=True, timeout=5)
        return int(r.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def _wait_for_host_memory(log_fn, what, _read=None, _sleep=None, poll_s=15):
    """Block until the host has room for another browser run.

    Unknown memory never blocks (a check that cannot run is not a failed
    check — same rule as _preflight_gate). Returns seconds waited.
    """
    read = _read or _host_mem_free_pct
    sleep = _sleep or time.sleep
    waited = 0
    while True:
        pct = read()
        if pct is None or pct >= HOST_MEM_FREE_MIN_PCT:
            if waited:
                log_fn(f"host memory back to {pct}% free — starting {what} "
                       f"after waiting {waited}s")
            return waited
        if waited % 60 == 0:
            log_fn(f"waiting for host memory before starting {what}: {pct}% free "
                   f"(needs {HOST_MEM_FREE_MIN_PCT}%)")
        sleep(poll_s)
        waited += poll_s


@contextmanager
def _duo_slot(log_fn):
    """Hold one Duo slot (and enough host memory) for the length of a Duo card.

    EVERY Duo start must come through here. /api/duo/run — the Duo card's own
    Run button — used to call duo_run_card directly, so DUO_MAX_CONCURRENT only
    ever bounded runs started by run-pod-full, and five-plus cards launched from
    their cards ran unbounded.
    """
    global _duo_slots_held
    if not _duo_slots.acquire(blocking=False):
        log_fn(f"queued for a Duo slot ({DUO_MAX_CONCURRENT} run at once)")
        _duo_slots.acquire()
    with _duo_slots_lock:
        _duo_slots_held += 1
    try:
        _wait_for_host_memory(log_fn, "the Duo card")
        yield
    finally:
        with _duo_slots_lock:
            _duo_slots_held = max(0, _duo_slots_held - 1)
        _duo_slots.release()

# How many Duo slots are actually held, tracked explicitly.
#
# The resources gauge used to divide the count of ALL host Playwright browsers
# by DUO_MAX_CONCURRENT, which are two different populations: scc_reset_check
# and three of the five ISE steps drive host browsers too and are not bounded
# by this semaphore. On 2026-09-14 that read "5/5" — apparently the Duo cap
# saturated — when it was 3 Duo cards plus 2 scc_reset_check browsers and two
# Duo slots were free. It can equally read 8/5.
_duo_slots_held = 0
_duo_slots_lock = threading.Lock()

# A pipeline step that fails without being in this set stops the chain. Mirrors
# onboard.py's SOFT_FAIL_STEPS; several core steps fail routinely on lab
# hardware and must not block the optional cards.
# Mirrors onboard.py's `steps` list and the JS PIPELINE_ORDER. Kept as data
# because onboard.py cannot be imported from the host (see _wait_for_pipeline).
PIPELINE_STEP_NAMES = [
    "detect_pod_number", "verify_router", "reset_device", "quick_connect",
    "config_group_associate", "assign_license", "set_variables",
    "deploy_config_group", "generate_bootstrap", "copy_bootstrap",
    "controller_mode_enable", "verify_online", "redeploy_config_group",
    "verify_border_spine", "verify_leaf1", "verify_leaf2", "connectivity_test",
    "route_verification", "cdfmc_check", "ad_time_sync", "ad_verify",
    "scc_reset_check", "meraki_cleanup",
]

PIPELINE_SOFT_FAIL = {
    "detect_pod_number", "controller_mode_enable", "verify_online",
    "redeploy_config_group", "verify_border_spine", "verify_leaf1",
    "verify_leaf2", "connectivity_test", "route_verification",
    "cdfmc_check", "ad_time_sync", "ad_verify", "scc_reset_check", "meraki_cleanup",
}


def _peak_rss_mb() -> float:
    """Total RSS of this host's Chromium processes, in MB.

    Logged around the Duo phase so the first multi-POD event replaces the
    measured-once estimate above with a real number.
    """
    try:
        out = subprocess.run(["pgrep", "-f", "chromium|Chromium|headless_shell"],
                             capture_output=True, text=True, timeout=10).stdout.split()
        if not out:
            return 0.0
        ps = subprocess.run(["ps", "-o", "rss=", "-p", ",".join(out)],
                            capture_output=True, text=True, timeout=10).stdout.split()
        return sum(int(x) for x in ps) / 1024
    except Exception:
        return 0.0


def _wait_for_pipeline(pod_id: str, log_fn, timeout_s: int = 5400) -> tuple:
    """Block until the pipeline container for this POD has exited, then judge it.

    Timing comes from the CONTAINER, not the step rows. Step rows persist between
    runs, so on any re-run they are already terminal the moment the container
    starts — the first version of this returned "pipeline finished (21/21)" one
    second after launching it, and Duo began while the pipeline was still
    executing. Both phases touch AD and SCC, so overlapping them is not merely
    an inaccurate log line.

    The container is authoritative for "is it still going": it exits when
    onboard.py returns, and it also exits if the pipeline dies, so the deadline
    is a backstop rather than the primary signal. Outcome is then read from the
    step rows.

    Returns (ok, detail). ok is False only on a HARD failure (a failed step not
    in PIPELINE_SOFT_FAIL) or on timeout.
    """
    name = f"pipeline-{pod_id}"
    deadline = time.time() + timeout_s
    last_note = 0.0
    seen_running = False
    appear_by = time.time() + 90        # grace for the container to show up

    while time.time() < deadline:
        try:
            r = subprocess.run(["docker", "inspect", name, "--format",
                                "{{.State.Status}}"],
                               capture_output=True, text=True, timeout=15)
            state = r.stdout.strip() if r.returncode == 0 else "gone"
        except Exception as e:
            log_fn(f"could not inspect {name} ({e}) — retrying")
            state = "unknown"

        if state in ("running", "created", "restarting"):
            seen_running = True
        elif state in ("exited", "dead", "gone"):
            # `docker compose up -d` returns before the container is
            # inspectable, so "gone" at the very start means "not yet", not
            # "already finished" — treating it as finished would reintroduce the
            # instant-completion bug in a new form.
            if seen_running:
                break
            if time.time() > appear_by:
                return False, f"{name} never appeared within 90s of launch"

        if time.time() - last_note > 120:
            conn = _db()
            try:
                done = conn.execute(
                    "SELECT COUNT(*) FROM pipeline_steps WHERE pod_id=? "
                    "AND status IN ('completed','skipped')", (pod_id,)).fetchone()[0]
            except sqlite3.Error:
                done = "?"
            finally:
                conn.close()
            log_fn(f"pipeline running — {done}/{len(PIPELINE_STEP_NAMES)} steps done")
            last_note = time.time()
        time.sleep(10)
    else:
        return False, f"pipeline did not finish within {timeout_s // 60} min"

    # Container is done — now judge the outcome from the rows.
    conn = _db()
    try:
        rows = {r["step_name"]: r["status"] for r in conn.execute(
            "SELECT step_name, status FROM pipeline_steps WHERE pod_id=?", (pod_id,))}
    except sqlite3.Error:
        rows = {}
    finally:
        conn.close()

    hard = [n for n, st in rows.items()
            if st == "failed" and n not in PIPELINE_SOFT_FAIL]
    if hard:
        return False, f"pipeline hard-failed at {', '.join(hard)}"

    # Steps can legitimately finish WITHOUT a row. onboard.py `continue`s past the
    # 11 SDWAN_STEPS when SD-WAN is already online, and past anything already
    # completed, writing nothing in either case. Requiring a row per step made
    # this reject the normal rebuild case: POD-17 came back 10/21 accounted for
    # (21 - 11 skipped SD-WAN steps) on a pipeline that had done everything asked
    # of it, and the optional cards were skipped over a healthy run.
    #
    # The container exiting is the completion signal; the rows only decide
    # whether anything FAILED.
    terminal = [n for n in PIPELINE_STEP_NAMES
                if rows.get(n) in ("completed", "skipped", "failed")]
    soft = [n for n, st in rows.items() if st == "failed"]
    if not rows:
        return False, "pipeline container exited without recording a single step"
    return True, (f"pipeline finished ({len(terminal)} step(s) recorded"
                  + (f", {len(soft)} soft-failed" if soft else "")
                  + f"; {len(PIPELINE_STEP_NAMES) - len(terminal)} skipped without a row)")


def _start_pipeline_container(pod_id: str) -> tuple:
    """Launch the pipeline compose service for one POD. Returns (ok, message)."""
    import tempfile
    from docker.generate import generate_compose, read_db
    pods = read_db(status_filter=("pending", "available", "ready", "running",
                                  "in_progress", ""))
    p = next((x for x in pods if x["pod_id"] == pod_id), None)
    if not p:
        return False, f"POD {pod_id} not found in DB"
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False)
    tmp.write(generate_compose(p))
    tmp.close()
    try:
        r = subprocess.run(
            ["docker", "compose", "-p", pod_id.lower(), "-f", tmp.name,
             "up", "-d", "pipeline"],
            capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return False, (r.stderr[:300] or r.stdout[:300])
        return True, "pipeline started"
    finally:
        os.unlink(tmp.name)


def _run_full_automation(pod_id: str, addons: list, skip_preflight: bool = False):
    """pipeline -> Duo -> ISE, honouring the agreed failure policy.

    Soft-failed pipeline steps do not stop the chain; a hard failure does.
    A Duo failure does NOT stop ISE — the two are independent.
    """
    def _log(m):
        log(pod_id, f"[full] {m}")

    _log(f"starting: pipeline{''.join(' + ' + a for a in addons)}")
    _warn_if_image_stale(pod_id)
    # Every run goes through here, so one call covers pipeline + Duo + ISE.
    _dns_preflight(pod_id, _log)
    # Gate on exactly the phases this run was asked for: a pipeline-only run
    # must not be blocked because AD1 is down.
    _phases = ["pipeline"] + list(addons)
    _pf_d = {}
    _pf_ok, _pf_msg = _preflight_gate(pod_id, _phases, _log,
                                      allow_override=skip_preflight,
                                      detail=_pf_d)
    _preflight_remember(pod_id, _pf_ok, _pf_msg, _phases, _pf_d.get("degraded"), _pf_d.get("dash_fail", ""))
    if not _pf_ok:
        # Should not normally be reached: the endpoint gates first so the
        # operator gets a 409 they can act on, rather than a POST that reports
        # "started" and then aborts in a background thread where the only trace
        # is a log line.
        _log(f"ABORTED before starting: {_pf_msg}")
        return

    ok, msg = _start_pipeline_container(pod_id)
    _log(msg)
    if not ok:
        _log("ABORTED — pipeline would not start")
        return

    ok, msg = _wait_for_pipeline(pod_id, _log)
    _log(msg)
    if not ok:
        _log("ABORTED — optional cards skipped because the pipeline did not succeed")
        return

    _late = _one_lab_duo_conflict(pod_id, addons)   # scc_org is known only now, after cdfmc_check
    if _late:
        _log(f"Duo card skipped: {_late}")
        addons = [a for a in addons if a != "duo"]
    if "duo" in addons:
        # Host-side Playwright: hold a slot for the whole card.
        with _duo_slot(_log):
            # Sample the peak DURING the card, not before it. Reading RSS on the
            # way in reports 0 MB, because Playwright has not launched yet —
            # useless for sizing DUO_MAX_CONCURRENT, which is the whole reason
            # for measuring.
            _peak = {"mb": 0.0}
            _stop_sampling = threading.Event()

            def _sample():
                while not _stop_sampling.wait(15):
                    _peak["mb"] = max(_peak["mb"], _peak_rss_mb())

            _sampler = threading.Thread(target=_sample, daemon=True)
            _sampler.start()
            try:
                _log("Duo card starting")
                import duo_automation as _da
                d_ok, d_msg = _da.duo_run_card(
                    pod_id, str(DB_PATH), from_step=0,
                    log=lambda m: log(pod_id, f"[duo] {m}"))
                _log(f"Duo {'OK' if d_ok else 'FAILED'}: {d_msg}")
            except Exception as e:
                _log(f"Duo exception: {e}")
            finally:
                _stop_sampling.set()
                _peak["mb"] = max(_peak["mb"], _peak_rss_mb())
                _log(f"peak host Chromium RSS during Duo: {_peak['mb']:.0f} MB "
                     f"(all Chromium on this host, so with N concurrent this is "
                     f"the combined figure)")

    if "duoscc" in addons:
        # Host-side Playwright like the duo card: same slot, same cap.
        if pod_id in _DUO_SCC_INFLIGHT:
            _log("DUO-SCC skipped: already running on this POD from its tab")
        else:
            _DUO_SCC_INFLIGHT.add(pod_id)
            try:
                with _duo_slot(_log):
                    _log("DUO-SCC card starting")
                    import duo_scc as _ds
                    s_ok, s_msg = _ds.run_card(pod_id, str(DB_PATH), from_step=0,
                                               log=lambda m: log(pod_id, f"[duo-scc] {m}"))
                    _log(f"DUO-SCC {'OK' if s_ok else 'FAILED'}: {s_msg}")
            except Exception as e:  # thread top level: log it, keep going to ISE
                _log(f"DUO-SCC exception: {type(e).__name__}: {e}")
            finally:
                _DUO_SCC_INFLIGHT.discard(pod_id)

    if "ise" in addons:
        # Partly container-side, but NOT free of host browsers: steps 2, 4 and 5
        # call _host_scc_integrate / _host_cdfmc_integrate / _host_sgt_verify,
        # which each drive Chromium on this Mac and are bounded by nothing. The
        # Duo semaphore is the only host-browser cap in the system.
        _log("ISE card starting")
        proc = subprocess.Popen([
            "docker", "run", "--rm",
            "--network", f"container:vpn-{pod_id}",
            "-e", f"POD_ID={pod_id}",
            "-e", "DB_PATH=/pipeline/host-data/pod_state.db",
            # by name: values come from this process (loaded from .env at
            # startup), for the ise_meraki_integration step
            "-e", "MERAKI_API_KEY", "-e", "LAB_PASS",
            "-v", f"{os.path.abspath(DATA_DIR / 'data')}:/pipeline/host-data",
            "--entrypoint", "python3",
            "pod-automator:latest", "-u", "-c",
            f"import sys; sys.path.insert(0,'/pipeline'); "
            f"from ise_integrations import ise_run_card, ise_ensure_table; "
            f"ise_ensure_table('/pipeline/host-data/pod_state.db'); "
            f"ok, r = ise_run_card('{pod_id}', '/pipeline/host-data/pod_state.db', "
            f"    log=print, from_step=0); "
            f"print(('OK' if ok else 'FAIL') + ': ' + str(r))"
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log(pod_id, f"[ise] {line}")
        proc.wait()
        _log(f"ISE card finished (rc={proc.returncode})")

    _log("full automation complete")


@app.route("/api/run-pod-full/<pod_id>", methods=["POST"])
def api_run_pod_full(pod_id):
    """Run the pipeline plus whichever optional cards were requested.

    POST {"addons": ["duo","ise"]} — omitted means read pods.run_addons.
    The selection is recorded so the combined view and the readiness check
    judge this POD against what was actually asked for.
    """
    data = request.get_json(silent=True) or {}
    if "addons" in data:
        try:
            addons = _clean_addons(data.get("addons"))
        except ValueError as e:
            return jsonify({"status": "error", "message": str(e)}), 400
    else:
        conn = _db()
        try:
            row = conn.execute("SELECT run_addons FROM pods WHERE pod_id=?",
                               (pod_id,)).fetchone()
            addons = [a for a in ((row["run_addons"] if row else "") or "").split(",") if a]
        finally:
            conn.close()

    _why = _one_lab_duo_conflict(pod_id, addons)
    if _why:
        return jsonify({"status": "error", "message": _why}), 409

    if "duoscc" in addons:
        import duo_scc as _ds
        _why = _ds.duo_card_conflict(pod_id, str(DB_PATH))
        # A POD from a fresh event has no scc_org until the pipeline's cdfmc_check fills it, so its org
        # cannot be checked yet: let it through; DUO-SCC's own scope_check refuses later if the org is not set up.
        if not _why and _pod_scc_org(pod_id):
            try:
                _ds.load_org(_ds.org_for_pod(pod_id, str(DB_PATH)))
            except (LookupError, FileNotFoundError, PermissionError, ValueError) as e:
                _why = f"DUO-SCC not set up for {pod_id}: {e}"
        if _why:
            return jsonify({"status": "error", "message": _why}), 409

    if "addons" in data:   # record only a selection that was accepted
        conn = _db()
        try:
            conn.execute("UPDATE pods SET run_addons=? WHERE pod_id=?",
                         (",".join(addons), pod_id))
            conn.commit()
        finally:
            conn.close()

    # Gate HERE, not only inside the thread, so a block comes back as a 409 the
    # operator can see and override instead of a "started" that quietly aborts.
    _skip = bool(data.get("skip_preflight") or request.args.get("skip_preflight"))
    if not _skip:
        _pf_d = {}
        _pf_ok, _pf_msg = _preflight_gate(pod_id, ["pipeline"] + addons,
                                          detail=_pf_d)
        _preflight_remember(pod_id, _pf_ok, _pf_msg, ["pipeline"] + addons,
                            _pf_d.get("degraded"), _pf_d.get("dash_fail", ""))
        if not _pf_ok:
            return jsonify({"status": "error", "preflight": "blocked",
                            "message": _pf_msg}), 409

    threading.Thread(target=_run_full_automation,
                     args=(pod_id, addons, _skip), daemon=True).start()
    return jsonify({"status": "ok", "pod_id": pod_id, "addons": addons,
                    "overridden": _skip,
                    "message": f"Started pipeline"
                               + "".join(f" + {_ADDON_TITLE.get(a, a.upper())}" for a in addons)
                               + f" for {pod_id}"
                               + (" — pre-check OVERRIDDEN" if _skip else "")})


@app.route("/api/run-all", methods=["POST"])
def run_all():
    """Run pipeline containers for all PODs with connected VPNs."""
    import subprocess, os, tempfile
    from docker.generate import generate_compose, read_db
    pods = read_db(status_filter=("pending", "available", "running", "in_progress", ""))
    if not pods:
        return jsonify({"status": "error", "message": "No PODs found in DB"})
    # Pre-check every POD first (in parallel — each can take ~30s over WinRM)
    # and start only the ones that pass; this endpoint used to start them all
    # unchecked. ?skip_preflight=1 starts everything, as before.
    blocked = []
    if not request.args.get("skip_preflight"):
        from concurrent.futures import ThreadPoolExecutor

        def _chk(pod):
            _d = {}
            ok, msg = _preflight_gate(pod["pod_id"], ["pipeline"], detail=_d)
            _preflight_remember(pod["pod_id"], ok, msg, ["pipeline"],
                                _d.get("degraded"), _d.get("dash_fail", ""))
            return pod, ok, msg, _d.get("dash_fail", "")
        with ThreadPoolExecutor(max_workers=8) as ex:
            checked = list(ex.map(_chk, pods))
        blocked = [(p["pod_id"], df) for p, ok, msg, df in checked if not ok]
        pods = [p for p, ok, msg, df in checked if ok]
    results = [f"{pid} BLOCKED by pre-check"
               + (" (dashboard automation FAILED)" if df else "") for pid, df in blocked]
    for p in pods:
        pod_id = p["pod_id"]
        compose = generate_compose(p)
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False)
        tmp.write(compose)
        tmp.close()
        try:
            r = subprocess.run(
                ["docker", "compose", "-p", pod_id.lower(), "-f", tmp.name, "up", "-d", "pipeline"],
                capture_output=True, text=True, timeout=30
            )
            if r.returncode == 0:
                results.append(f"{pod_id} started")
            else:
                results.append(f"{pod_id} error: {(r.stderr or r.stdout)[:100]}")
        finally:
            os.unlink(tmp.name)
    return jsonify({"status": "ok", "blocked": [b[0] for b in blocked],
                    "message": "; ".join(results) if results else "No PODs processed"})

@app.route("/api/vpn/disconnect/<pod_id>", methods=["POST"])
def api_vpn_disconnect(pod_id):
    import subprocess
    dp_id = pod_id.lower()
    r = subprocess.run(
        ["docker", "compose", "-p", dp_id, "ps", "--format=json"],
        capture_output=True, text=True, timeout=8
    )
    if r.returncode == 0 and r.stdout.strip():
        subprocess.run(
            ["docker", "compose", "-p", dp_id, "stop", "vpn"],
            capture_output=True, timeout=30
        )
        return jsonify({"status": "ok", "message": "Docker VPN stopped"})
    return jsonify({"status": "error", "message": f"No Docker stack found for {pod_id}"})

@app.route("/api/vpn-connect-all", methods=["POST"])
def vpn_connect_all():
    """Connect all POD VPNs (Docker stacks, VPN containers only)."""
    import subprocess
    try:
        r = subprocess.run(
            [sys.executable, "docker/generate.py", "--db", "--up", "--vpn-only"],
            capture_output=True, text=True, timeout=300,
            cwd=os.path.dirname(os.path.abspath(__file__))
        )
        return jsonify({
            "status": "ok" if r.returncode == 0 else "error",
            "output": (r.stdout + r.stderr)[:2000]
        })
    except subprocess.TimeoutExpired:
        return jsonify({"status": "error", "output": "Timed out after 300s"})
    except Exception as e:
        return jsonify({"status": "error", "output": str(e)[:500]})

@app.route("/api/full-reset", methods=["POST"])
def full_reset():
    """Full reset: stop every POD's containers, wipe all session data from the
    DB, and delete SCC session files.  Leaves a clean slate for the next lab
    session.  Keeps org_credentials, global_config, knowledge_base and
    upgrade_config (persistent config, not session data).

    This VERIFIES the outcome and reports honestly. The previous version always
    returned {"status": "ok", "message": "Full reset complete"} regardless of
    what failed, and the front end only ever printed that message -- so a wipe
    that died on a locked database looked identical to a clean reset, and the
    PODs simply stayed on the dashboard with no indication why.
    """
    _steps, _errors = [], []

    # ── 1. Card work first. A Duo card runs in THIS process and an ISE card in
    #       its own container; either one still running will happily write its
    #       step rows back after the tables are emptied.
    try:
        _live = [p for p, t in list(_runners.items()) if t.is_alive()]
    except Exception:
        _live = []
    if _live:
        _errors.append(f"pipeline thread(s) still running for {_live} — their rows "
                       f"may reappear after the wipe; stop them and reset again")
    if _DUO_INFLIGHT:
        _errors.append(f"Duo card still running for {sorted(_DUO_INFLIGHT)} — it "
                       f"writes duo_steps rows in this process and will re-create "
                       f"them after the wipe")
    if _DUO_SCC_INFLIGHT:
        _errors.append(f"DUO-SCC card still running for {sorted(_DUO_SCC_INFLIGHT)} — "
                       f"it writes duo_scc_steps rows in this process and will "
                       f"re-create them after the wipe")

    # ── 1b. Fault Lab: revert every live Meraki fault while the pods table can
    #        still map each POD to its org. Failed reverts keep their records.
    _fl_steps, _fl_errors = _faultlab_teardown()
    _steps.extend(_fl_steps)
    _errors.extend(_fl_errors)

    # ── 2. Per-POD teardown, each with its own timeout ────────────────────────
    # Read the ids straight from the table. This used to go through
    # generate.read_db(), which is a VALIDATING loader for launching PODs: its
    # default status filter is ("pending","available","ready",""), excluding
    # running / in_progress / completed / failed -- exactly the PODs that have
    # been used and most need tearing down -- and it also silently skips any POD
    # whose VPN credentials are missing. Neither condition has anything to do
    # with whether a POD has containers to remove.
    try:
        _c0 = _db()
        try:
            _pods = [r["pod_id"] for r in
                     _c0.execute("SELECT pod_id FROM pods ORDER BY pod_id")]
        finally:
            _c0.close()
    except Exception as _e:
        _pods = []
        _errors.append(f"could not list PODs to tear down: {str(_e)[:120]}")
    if not _pods:
        # Derive the list from docker instead. A locked or unreadable DB used to
        # mean NO per-POD teardown ran at all, which is the worst combination:
        # the tables get emptied while every compose network and volume stays
        # behind, with nothing left in the DB to say they exist.
        try:
            import subprocess as _sp0
            _names = _sp0.run(["docker", "ps", "-a", "--format", "{{.Names}}"],
                              capture_output=True, text=True,
                              timeout=15).stdout.split()
            _derived = set()
            for _n in _names:
                for _pre in ("vpn-", "pipeline-"):
                    if _n.startswith(_pre) and _n[len(_pre):].startswith("POD-"):
                        _derived.add(_n[len(_pre):])
            if _derived:
                _pods = sorted(_derived)
                _steps.append(f"POD list derived from containers: {_pods}")
        except Exception as _de:
            _errors.append(f"could not derive PODs from docker: {str(_de)[:110]}")
    _steps.append(f"tearing down: {_pods or 'no POD rows'}")
    for _pid in _pods:
        _steps.extend(_stop_pod_containers(_pid))

    # ── 3. Orphans from PODs already gone from the DB ─────────────────────────
    import subprocess as _sp
    for _pat in ("vpn-POD-", "pipeline-POD-", "winrm-proxy-pod-"):
        try:
            _ps = _sp.run(["docker", "ps", "-a", "--format", "{{.Names}}",
                           f"--filter=name={_pat}"],
                          capture_output=True, text=True, timeout=15)
            for _cn in [c.strip() for c in _ps.stdout.splitlines() if c.strip()]:
                _sp.run(["docker", "rm", "-f", _cn], capture_output=True, timeout=20)
                _steps.append(f"orphan removed: {_cn}")
        except Exception as _e:
            _errors.append(f"orphan scan ({_pat}): {str(_e)[:100]}")

    # ── 4. Wipe session tables ────────────────────────────────────────────────
    _tables = ("pods",) + SESSION_TABLES
    try:
        _conn = _db()
        _wiped, _missing, _failed = _wipe_tables(_conn, _tables)
        _conn.commit()
        _conn.close()
        _steps.append(f"db wiped: {', '.join(_wiped) or 'nothing'}")
        if _missing:
            # Not an error: sda_steps and fabric_steps are created lazily by the
            # fabric cards, so an install that has never run them has no such
            # table and therefore no rows to delete.
            _steps.append(f"not present in this DB (nothing to wipe): "
                          f"{', '.join(_missing)}")
        for _f in _failed:
            _errors.append(f"DB WIPE FAILED for {_f[:150]}")
    except Exception as _e:
        # The failure that used to be silent. A locked DB lands here.
        _errors.append(f"DB WIPE FAILED: {str(_e)[:160]}")

    # ── 5. Verify, rather than assume ─────────────────────────────────────────
    try:
        _conn = _db()
        _left = _count_rows(_conn, _tables)
        _conn.close()
        _dirty = {t: n for t, n in _left.items() if n}
        if _dirty:
            _errors.append(f"rows SURVIVED the wipe: {_dirty}")
        else:
            _steps.append("verified: all session tables empty")
    except Exception as _e:
        _errors.append(f"could not verify the wipe: {str(_e)[:120]}")

    try:
        _still = _sp.run(["docker", "ps", "-a", "--format", "{{.Names}}"],
                         capture_output=True, text=True, timeout=15).stdout.split()
        _pod_left = [c for c in _still
                     if c.startswith(("vpn-POD-", "pipeline-POD-", "winrm-proxy-pod-"))]
        if _pod_left:
            _errors.append(f"containers SURVIVED the reset: {_pod_left}")
        else:
            _steps.append("verified: no POD containers remain")
    except Exception as _e:
        _errors.append(f"could not verify containers: {str(_e)[:120]}")

    # ── 6. SCC session files ──────────────────────────────────────────────────
    _removed = []
    for _sf in (Path(__file__).parent / "data").glob("scc_session_POD-*.json"):
        try:
            _sf.unlink()
            _removed.append(_sf.name)
        except Exception as _e:
            _errors.append(f"could not delete {_sf.name}: {str(_e)[:80]}")
    if _removed:
        _steps.append(f"session files deleted: {', '.join(_removed)}")

    _ok = not _errors
    return jsonify({
        "status": "ok" if _ok else "error",
        "message": ("Full reset complete and verified — clean slate for next session"
                    if _ok else
                    "FULL RESET DID NOT FULLY COMPLETE: " + " | ".join(_errors)),
        "errors": _errors,
        "steps": _steps,
    }), (200 if _ok else 500)


@app.route("/api/docker-status")
def docker_status():
    import subprocess
    try:
        r = subprocess.run(
            [sys.executable, "docker/generate.py", "--db", "--status"],
            capture_output=True, text=True, timeout=30,
            cwd=os.path.dirname(os.path.abspath(__file__))
        )
        return jsonify({
            "status": "ok",
            "output": (r.stdout + r.stderr)[:2000]
        })
    except Exception as e:
        return jsonify({"status": "error", "output": str(e)[:500]})

@app.route("/api/pipeline-status/<pod_id>")
def pipeline_status(pod_id):
    running = pod_id in _runners and _runners[pod_id].is_alive()
    return jsonify({"running": running})

# ---- HTML template ----
DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>POD Automator — Dashboard</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
         background: #0a1628; color: #e0e6ed; padding: 20px; }
  h1 { color: #02c8ff; font-size: 24px; margin-bottom: 4px; display: inline; }
  .subtitle { color: #8899aa; margin-bottom: 20px; font-size: 13px; }

  .upload-section { background: #112240; border-radius: 8px; padding: 16px; margin-bottom: 20px; }
  .upload-section h3 { color: #02c8ff; font-size: 14px; margin-bottom: 10px; }

  .elapsed-timer { font-size: 13px; color: #00e68a; font-weight: normal; margin-left: 12px; }
  .timer-label { color: #667788; margin-right: 4px; }
  .upload-zone { border: 2px dashed #1a2d4a; border-radius: 6px; padding: 20px; text-align: center;
                  cursor: pointer; transition: border-color 0.2s; }
  .upload-zone:hover { border-color: #02c8ff; }
  .upload-zone.dragover { border-color: #00e68a; background: #0a1f3d; }
  .upload-zone input[type=file] { display: none; }
  .org-card { background:#0d1e30; border:1px solid #1a3a5a; border-radius:6px; padding:10px 12px; cursor:pointer; transition:border-color 0.15s,background 0.15s; }
  .org-card:hover { border-color:#02c8ff; }
  .org-card.selected { border-color:#02c8ff; background:#0a1f3a; }
  .upload-zone .hint { color: #667788; font-size: 12px; margin-top: 6px; }
  .upload-result { margin-top: 8px; font-size: 13px; }

  .summary { display: flex; gap: 16px; margin-bottom: 20px; }
  .stat-card { background: #112240; border-radius: 8px; padding: 14px 20px; flex: 1; }
  .stat-card .num { font-size: 28px; font-weight: bold; }
  .stat-card .label { font-size: 11px; color: #8899aa; text-transform: uppercase; }
  .stat-card.green .num { color: #00e68a; }
  .stat-card.red .num { color: #ff4757; }
  .stat-card.yellow .num { color: #ffa502; }

  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; padding: 8px; background: #112240;
       color: #8899aa; font-weight: 600; text-transform: uppercase; font-size: 11px;
       position: sticky; top: 0; }
  th[data-col]:hover { color: #02c8ff; background: #162a45; }
  .sort-icon { font-size: 10px; opacity: 0.6; margin-left: 3px; }
  td { padding: 8px; border-bottom: 1px solid #1a2d4a; }
  tr:hover td { background: #1a2d4a; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; }
  .badge.pass { background: #003d2a; color: #00e68a; }
  .badge.fail { background: #3d0000; color: #ff4757; }
  .badge.pending { background: #3d0000; color: #ff4444; }
  .badge.running { background: #3d2200; color: #ffa500; }
  .badge.skipped { background: #3d2200; color: #ffa502; }
  .badge.warn { background: #3d2200; color: #ffa502; }
  .badge.degraded { background: #3d1c00; color: #ff8c1a; }
  .pod-id { font-weight: 600; color: #02c8ff; cursor: pointer; }
  .pod-id:hover { text-decoration: underline; }
  .notes { max-width: 140px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
           color: #8899aa; font-size: 12px; }
  .device-col { text-align: center; }
  .refresh-btn { color: #02c8ff; cursor: pointer; font-size: 13px; margin-left: 12px; }
  .auto-refresh { margin-left: 16px; font-size: 12px; color: #667788; }

  .btn-start { background: #00e68a; color: #003d2a; border: none; border-radius: 4px;
               padding: 4px 12px; font-size: 12px; font-weight: 600; cursor: pointer; }
  .btn-start:hover { background: #00ff9a; }
  .btn-start:disabled { background: #1a2d4a; color: #667788; cursor: not-allowed; }
  .btn-start.running { background: #02c8ff; color: #001f3d; }
  .btn-start-all { background: #02c8ff; color: #001f3d; border: none; border-radius: 6px;
                   padding: 8px 20px; font-size: 14px; font-weight: 700; cursor: pointer; }
  .btn-start-all:hover { background: #00d4ff; }
  .btn-start-all:disabled { background: #1a2d4a; color: #667788; cursor: not-allowed; }
  .btn-start-all.running { animation: pulse 1.5s infinite; }
  .btn-reconnect { background: #1a2d4a; color: #02c8ff; border: 1px solid #02c8ff; border-radius: 4px;
                   padding: 4px 10px; font-size: 11px; font-weight: 600; cursor: pointer; }
  .btn-reconnect:hover { background: #02c8ff; color: #001f3d; }
  .btn-reconnect:disabled { opacity: 0.4; cursor: not-allowed; }
  @keyframes pulse { 0% { opacity: 1; } 50% { opacity: 0.6; } 100% { opacity: 1; } }

  .progress-mini { width: 60px; height: 12px; background: #0a1628; border-radius: 4px; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 6px; }
  .progress-mini-fill { height: 100%; border-radius: 4px; transition: width 0.5s ease; }

  .detail-panel { display: none; margin-top: 20px; }
  .detail-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
  .detail-header h3 { color: #02c8ff; font-size: 16px; }
  .detail-tabs { display: flex; gap: 4px; margin-bottom: 12px; }
  .tab-btn { background: #112240; color: #8899aa; border: none; border-radius: 4px 4px 0 0;
             padding: 6px 14px; font-size: 12px; cursor: pointer; }
  .tab-btn.active { background: #1a2d4a; color: #02c8ff; }
  .tab-content { display: none; background: #112240; border-radius: 0 8px 8px 8px; padding: 16px; min-height: 300px; }
  .tab-content.active { display: block; }

  /* Compact multi-POD view: one row per POD, one dot per pipeline step. At 20+
     PODs the full table does not fit on screen, and the detail panel only shows
     one POD at a time. */
  .sum-row { display:flex; align-items:center; gap:10px; padding:6px 10px; border-radius:6px;
             background:#112240; margin-bottom:4px; cursor:pointer; }
  .sum-row:hover { background:#16305c; }
  /* Sized so a full "+ Duo + ISE" run (38 dots + 2 phase dividers) still fits
     on one line at a 1280px viewport: measured 896px of content in a 662px box
     before this, which silently truncated the run at about dot 28. */
  .sum-pod { width:150px; font-size:12px; font-weight:700; color:#00bceb; flex-shrink:0;
             white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .sum-dots { display:flex; gap:6px; flex:1; min-width:0; flex-wrap:nowrap;
              overflow:hidden; align-items:center; }
  /* Each phase is its own tinted block with an inline caption, so the three
     stages of a "+ Duo + ISE" run read as distinct groups rather than one
     undifferentiated string of 38 dots. */
  /* Instant, readable tooltip for the summary dots. The native title=
     attribute works but waits ~1s and renders the raw step name. */
  .sum-tip { position:fixed; z-index:9999; pointer-events:none; display:none;
             background:#0a1628; border:1px solid #2a4a72; border-radius:6px;
             padding:7px 10px; font-size:11.5px; line-height:1.5;
             color:#dbe5f0; box-shadow:0 6px 18px rgba(0,0,0,.55);
             max-width:320px; white-space:normal; }
  .sum-tip .tt-step { color:#00bceb; font-weight:700; }
  .sum-tip .tt-phase { color:#7d8fa3; }
  .sum-tip .tt-status { font-weight:700; }
  .sum-dot { cursor:help; }

  .sum-ph { display:flex; align-items:center; gap:4px; padding:2px 5px;
            border-radius:5px; flex-shrink:0; }
  .sum-ph-lbl { font-size:9px; font-weight:700; letter-spacing:.3px;
                text-transform:uppercase; white-space:nowrap; opacity:.85; }
  .sum-ph-pipeline { background:rgba(0,188,235,.10);  border:1px solid rgba(0,188,235,.30); }
  .sum-ph-pipeline .sum-ph-lbl { color:#00bceb; }
  .sum-ph-duo      { background:rgba(124,92,255,.12); border:1px solid rgba(124,92,255,.35); }
  .sum-ph-duo .sum-ph-lbl { color:#b39ddb; }
  .sum-ph-ise      { background:rgba(255,165,2,.10);  border:1px solid rgba(255,165,2,.30); }
  .sum-ph-ise .sum-ph-lbl { color:#ffa502; }
  .sum-ph-duo-scc   { background:rgba(124,92,255,.12); border:1px solid rgba(124,92,255,.35); }
  .sum-ph-duo-scc .sum-ph-lbl { color:#b39ddb; }
  .sum-dot { width:12px; height:12px; border-radius:50%; flex-shrink:0;
             display:flex; align-items:center; justify-content:center;
             font-size:7px; font-weight:700; line-height:1; }
  .sum-meta { font-size:11px; color:#8899aa; white-space:nowrap; flex-shrink:0; }
  .sum-step { font-size:11px; color:#02c8ff; white-space:nowrap; overflow:hidden;
              text-overflow:ellipsis; flex:0 1 250px; min-width:110px;
              text-align:right; padding-right:6px; }
  .sum-pct { font-size:11px; font-weight:700; color:#e8eef7; width:38px; text-align:right;
             flex-shrink:0; }

  /* Resource gauges. Each bar fills against an ESTIMATED SAFE ceiling (served
     by /api/resources), marked by the dashed line — so the question answered is
     "how much headroom is left", not "what is the raw total". */
  .res-panel { margin-left:auto; display:flex; align-items:flex-end;
               justify-content:space-around; gap:6px;
               width:min(620px, 36vw); min-width:360px; height:108px;
               background:#0d1b32; border:1px solid #1c2f52; border-radius:8px;
               padding:8px 18px 10px 18px; box-sizing:border-box; }
  /* On a wide display, lift it out of the flow: the toolbar row keeps its
     natural button height instead of stretching to the panel's, and the panel
     drops into the empty block to the right of the view-toggle row. Below this
     width it stays in normal flow and simply wraps, so it can never overlap. */
  /* Engage the absolute layout only when the toolbar genuinely has room for
     BOTH. Reserving space the row does not have just moves the problem: at a
     620px reservation it wrapped the last button onto a second line instead of
     overlapping it. With "Reset All SCC Orgs" removed the buttons measure
     1046px, so 1046 + 640 reserved + margins fits from ~1730px up; below that
     the panel returns to normal flow on its own line. */
  @media (min-width: 1730px) {
    /* top:-10px centres it in the band between the stat tiles and the POD
       table: measured 20px of clearance above and 0 below at top:0.
       padding-right on the row RESERVES the panel's column so the buttons can
       never run underneath it — absolute positioning alone overlapped the
       "Reset All SCC Orgs" button on any viewport under ~1859px. */
    /* The band between the stat tiles and the POD table measures 112px and the
       gauge stack needs ~108px, so a 108px box centres with 2px clearance top
       and bottom — no overhang onto the table, nothing escaping the box. */
    .res-panel { position:absolute; right:0; top:-18px; margin:0; }
    .toolbar-row { padding-right:640px; }
  }
  .rv { display:flex; flex-direction:column; align-items:center; gap:3px;
        cursor:default; flex:1; min-width:0; }
  .rv-track { position:relative; width:32px; height:44px; background:#0a1628;
              border:1px solid #1c2f52; border-radius:4px; overflow:hidden; }
  .rv-fill { position:absolute; left:0; right:0; bottom:0; border-radius:3px;
             transition:height .4s ease; }
  .rv-max { position:absolute; left:-1px; right:-1px; height:0;
            border-top:1px dashed #ff6b7a; }
  .rv-val { font-size:15px; font-weight:700; color:#e8eef7; line-height:1; }
  .rv-lbl { font-size:11.5px; color:#cdd6e0; font-weight:600; white-space:nowrap;
            overflow:hidden; text-overflow:ellipsis; max-width:100%; }
  .rv-sub { font-size:10.5px; color:#7d8fa3; white-space:nowrap; }

  .card-time { font-size:11px; font-weight:400; color:#7d8fa3; margin-left:8px;
              white-space:nowrap; }
  .card-time-run { color:#02c8ff; }

  .pipeline-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(130px, 1fr)); gap: 8px; }
  .step-card { background: #0a1628; border-radius: 6px; padding: 10px; text-align: center; }
  .step-card .step-num { font-size: 11px; color: #667788; }
  .step-card .step-name { font-size: 12px; margin: 4px 0; font-weight: 600; }
  .step-card .step-result { font-size: 10px; color: #667788; word-break: break-all; max-height: 40px; overflow: hidden; }
  .step-dur { font-size: 11px; color: #02c8ff; margin-top: 4px; }
  .step-reboot-bar-bg { background: #0f2236; border-radius: 4px; height: 5px; margin-top: 6px; overflow: hidden; }
  .step-reboot-bar-fill { height: 5px; border-radius: 4px; background: linear-gradient(90deg, #00bceb, #00e68a); transition: width 1s linear; }
  .step-reboot-eta { font-size: 10px; color: #667788; margin-top: 3px; }
  .elapsed-timer { font-size: 13px; color: #00e68a; font-weight: normal; margin-left: 12px; }
  .timer-label { color: #667788; margin-right: 4px; }

  .progress-wrap { background: #0a1628; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
  .progress-bar-bg { background: #1a2d4a; border-radius: 6px; height: 18px; overflow: hidden; position: relative; }
  .progress-bar-fill { background: linear-gradient(90deg, #02c8ff, #00e68a); height: 100%; border-radius: 6px;
                       transition: width 0.5s ease; width: 0%; }
  .progress-text { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center;
                   font-size: 11px; font-weight: 700; color: #fff; text-shadow: 0 1px 2px rgba(0,0,0,0.5); }
  .progress-label { font-size: 12px; color: #8899aa; margin-bottom: 6px; }

  .switch-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 10px; }
  .switch-card.cedge-full { grid-column: 1 / -1; }
  .switch-card { background: #0a1628; border-radius: 8px; padding: 12px; border: 1px solid #1a2d4a; display: flex; flex-direction: column; }
  .switch-card.fail { border-color: #3d0000; }
  .switch-card.pass { border-color: #003d2a; }
  .switch-card.warn { border-color: #3d2200; }
  .switch-card-title { display: flex; align-items: center; gap: 6px; margin-bottom: 8px; }
  .switch-card-title .role-tag { font-size: 10px; font-weight: 700; text-transform: uppercase;
                                  letter-spacing: 0.5px; padding: 1px 6px; border-radius: 3px; }
  .switch-card-title .role-tag.border { background: #1a0a3d; color: #a855f7; }
  .switch-card-title .role-tag.leaf { background: #0a2a1a; color: #22c55e; }
  .switch-card-title .role-tag.cc { background: #0a1a3d; color: #3b82f6; }
  .switch-card-title .role-tag.cedge { background: #1a1a0a; color: #f59e0b; }
  .switch-card-title .device-name { color: #e0e6ed; font-size: 13px; font-weight: 600; cursor: pointer; }
  .switch-card-title .device-name:hover { color: #60a5fa; text-decoration: underline; }
  .toast { position: fixed; bottom: 30px; left: 50%; transform: translateX(-50%); background: #1a2332; color: #e0e6ed; padding: 10px 20px; border-radius: 8px; border: 1px solid #2a3a4a; font-size: 12px; z-index: 9999; opacity: 0; transition: opacity 0.3s; pointer-events: none; }
  .toast.show { opacity: 1; }
  .switch-card-title .device-model { color: #667788; font-size: 10px; margin-left: auto; }
  .switch-bar { height: 4px; background: #1a2d4a; border-radius: 2px; margin-bottom: 8px; overflow: hidden; }
  .switch-bar-fill { height: 100%; border-radius: 2px; transition: width 0.5s; }
  .switch-check { display: flex; justify-content: space-between; align-items: center;
                   padding: 3px 0; font-size: 11px; border-bottom: 1px solid #112240; }
  .switch-check:last-child { border-bottom: none; }
  .switch-check .check-label { color: #c0c8d0; }
  .switch-check .check-label .check-icon { margin-right: 4px; font-size: 12px; }
  .switch-check .check-result { font-weight: 600; font-size: 10px; max-width: 50%; text-align: right;
                                 overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .check-pass { color: #00e68a; }
  .check-fail { color: #ff4757; }
  .check-na { color: #445566; }
  .switch-grid-empty { color: #8899aa; font-size: 13px; text-align: center; padding: 40px; }

  .log-box { background: #0a1628; border-radius: 6px; padding: 12px; max-height: 400px; overflow-y: auto;
             font-family: 'SF Mono', 'Menlo', monospace; font-size: 12px; line-height: 1.5; }
  .log-box .log-line { color: #8899aa; }
  .log-box .log-line.ok { color: #00e68a; }
  .log-box .log-line.err { color: #ff4757; }
  .log-box .log-line.info { color: #02c8ff; }
  .log-time { color: #445566; margin-right: 8px; }
  .close-btn { color: #ff4757; cursor: pointer; font-size: 13px; margin-left: 12px; }
</style>
</head>
<body>
  <h1>POD Automator</h1>
  <span class="refresh-btn" onclick="location.reload()">&#x21bb; Refresh</span>
  <span class="auto-refresh">(auto 5s)</span>

   <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:20px;">

    <!-- CSV Upload -->
    <div class="upload-section" style="margin-bottom:0;">
      <h3>Upload Event CSV</h3>
      <div class="upload-zone" id="upload-zone" onclick="document.getElementById('file-input').click()"
           ondragover="this.classList.add('dragover'); event.preventDefault()"
           ondragleave="this.classList.remove('dragover')"
           ondrop="event.preventDefault(); handleFile(event.dataTransfer.files[0])">
        <div style="font-size:12px;">Click or drop CSV here</div>
        <div class="hint">EventsDetails.csv from dCloud</div>
        <input type="file" id="file-input" accept=".csv" onchange="handleFile(this.files[0])">
      </div>
      <div style="display:flex;gap:6px;align-items:center;margin-top:6px;font-size:11px;color:#8899aa;">
        <label for="start-pod-input" title="Raw dCloud exports have no POD column: sessions are numbered from here in session-ID order. Session IDs starting with 1 get the RTP VPN, 4 or 5 the SJC VPN.">Start at POD #</label>
        <input id="start-pod-input" type="number" min="1" value="1" style="width:56px;background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
        <button onclick="toggleAddPodForm()" style="margin-left:auto;padding:4px 8px;background:#0d1e30;border:1px solid #02c8ff;color:#02c8ff;border-radius:4px;cursor:pointer;font-size:11px;">+ Add Single POD</button>
      </div>
      <div style="margin-top:6px;">
        <button onclick="oneseatOpen()" title="Send POD number, session ID and PseudoCo org (no passwords or keys) to the One Lab proctor console, where you can create an event from them" style="width:100%;padding:4px 8px;background:#0d1e30;border:1px solid #f5a623;color:#f5a623;border-radius:4px;cursor:pointer;font-size:11px;">&#8599; Send PODs to proctor console</button>
      </div>
      <div id="oneseat-panel" style="display:none;margin-top:8px;border-top:1px solid #1a3a5a;padding-top:8px;font-size:11px;">
        <div style="display:flex;gap:6px;align-items:center;margin-bottom:6px;color:#8899aa;">
          <span>Tick PODs (only those with a PseudoCo org can be sent)</span>
          <a href="#" onclick="oneseatAll(true);return false;" style="margin-left:auto;color:#02c8ff;">all</a>
          <a href="#" onclick="oneseatAll(false);return false;" style="color:#02c8ff;">none</a>
        </div>
        <div id="oneseat-list" style="max-height:180px;overflow:auto;display:grid;grid-template-columns:1fr 1fr;gap:2px 8px;"></div>
        <div style="display:flex;gap:6px;align-items:center;margin-top:6px;">
          <label style="color:#8899aa;">Event ID</label>
          <input id="oneseat-ev" placeholder="dCloud Event Id" style="width:120px;padding:3px 6px;background:#0a1628;border:1px solid #445566;color:#c9d1d9;border-radius:4px;font-size:11px;">
          <span style="color:#556677;">blank only for a single POD (gets a random ID)</span>
        </div>
        <div style="display:flex;gap:6px;align-items:center;margin-top:6px;">
          <span id="oneseat-msg" style="flex:1;color:#8899aa;"></span>
          <button onclick="oneseatCsv()" style="padding:4px 10px;background:#0d1e30;border:1px solid #445566;color:#c9d1d9;border-radius:4px;cursor:pointer;font-size:11px;">Seats CSV</button>
          <button onclick="oneseatSend()" style="padding:4px 10px;background:#0d1e30;border:1px solid #f5a623;color:#f5a623;border-radius:4px;cursor:pointer;font-size:11px;">Send</button>
        </div>
      </div>
      <div id="add-pod-form" style="display:none;margin-top:8px;border-top:1px solid #1a3a5a;padding-top:8px;">
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;">
          <input id="ap-pod" type="number" min="1" placeholder="POD # *" style="background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
          <input id="ap-session" type="text" placeholder="Session ID *" oninput="apUpdateVpnHint()" style="background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
          <input id="ap-user" type="text" placeholder="VPN Username *" autocomplete="off" style="background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
          <input id="ap-pass" type="text" placeholder="VPN Password *" autocomplete="off" style="background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
          <input id="ap-host" type="text" placeholder="VPN host (auto from Session ID)" style="grid-column:1 / span 2;background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
          <input id="ap-serial" type="text" placeholder="Router serial (optional)" style="background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
          <input id="ap-assigned" type="text" placeholder="Assigned to (optional)" style="background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
        </div>
        <div style="display:flex;gap:6px;align-items:center;margin-top:6px;">
          <span id="ap-vpn-hint" style="font-size:10px;color:#667788;flex:1;"></span>
          <button onclick="toggleAddPodForm()" style="padding:4px 10px;background:#0d1e30;border:1px solid #445566;color:#c9d1d9;border-radius:4px;cursor:pointer;font-size:11px;">Cancel</button>
          <button onclick="submitAddPod()" style="padding:4px 10px;background:#0d1e30;border:1px solid #00e68a;color:#00e68a;border-radius:4px;cursor:pointer;font-size:11px;">Add POD</button>
        </div>
      </div>
      <div class="upload-result" id="upload-result"></div>
    </div>

    <!-- Knowledge Base card -->
    <div class="upload-section" style="margin-bottom:0;cursor:pointer;" id="kb-top-card" onclick="openKbPanel()">
      <h3 style="display:flex;align-items:center;justify-content:space-between;">
        <span>&#128218; Knowledge Base</span>
        <span id="kb-top-count" style="font-size:11px;color:#445566;background:#0d1e30;border:1px solid #1a3a5a;border-radius:10px;padding:1px 8px;">...</span>
      </h3>
      <div style="font-size:11px;color:#667788;margin-bottom:8px;line-height:1.5;">
        Shared proctor KB — troubleshooting notes &amp; pipeline fixes, synced across all installs.
      </div>
      <div id="kb-top-recent" style="font-size:11px;color:#445566;">Loading...</div>
      <div style="margin-top:8px;display:flex;gap:6px;">
        <button onclick="event.stopPropagation();openKbPanel(true)"
          style="flex:1;padding:5px 0;background:#0d1e30;border:1px solid #02c8ff;color:#02c8ff;border-radius:4px;cursor:pointer;font-size:11px;">+ New Article</button>
        <button onclick="event.stopPropagation();openKbPanel()"
          style="flex:1;padding:5px 0;background:#0d1e30;border:1px solid #445566;color:#c9d1d9;border-radius:4px;cursor:pointer;font-size:11px;">Search</button>
      </div>
    </div>

    <!-- Switch Image -->
    <div class="upload-section" style="margin-bottom:0;" id="upgrade-config-section">
      <h3>Switch Image (C9300)</h3>
      <div style="display:flex;gap:6px;align-items:center;margin-bottom:6px;">
        <input id="switch-golden-input" type="text" placeholder="Golden e.g. 17.12.1"
          style="flex:1;background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
        <button onclick="setGoldenVersion('switch')"
          style="padding:4px 8px;background:#1a2a3a;border:1px solid #02c8ff;color:#02c8ff;border-radius:4px;cursor:pointer;font-size:11px;">Set</button>
      </div>
      <div class="upload-zone" style="padding:8px;" onclick="document.getElementById('switch-bin-input').click()"
           ondragover="this.classList.add('dragover');event.preventDefault()"
           ondragleave="this.classList.remove('dragover')"
           ondrop="event.preventDefault();uploadImage(event.dataTransfer.files[0],'switch')">
        <div style="font-size:11px">Click or drop switch .bin here</div>
        <input type="file" id="switch-bin-input" accept=".bin" onchange="uploadImage(this.files[0],'switch')" style="display:none">
      </div>
      <div id="switch-image-status" style="font-size:11px;color:#667788;margin-top:4px;"></div>
    </div>

    <!-- Router Image -->
    <div class="upload-section" style="margin-bottom:0;">
      <h3>Router Image (C8231-G2)</h3>
      <div style="display:flex;gap:6px;align-items:center;margin-bottom:6px;">
        <input id="router-golden-input" type="text" placeholder="Golden e.g. 17.18.2"
          style="flex:1;background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:4px 6px;font-size:11px;">
        <button onclick="setGoldenVersion('router')"
          style="padding:4px 8px;background:#1a2a3a;border:1px solid #02c8ff;color:#02c8ff;border-radius:4px;cursor:pointer;font-size:11px;">Set</button>
      </div>
      <div class="upload-zone" style="padding:8px;" onclick="document.getElementById('router-bin-input').click()"
           ondragover="this.classList.add('dragover');event.preventDefault()"
           ondragleave="this.classList.remove('dragover')"
           ondrop="event.preventDefault();uploadImage(event.dataTransfer.files[0],'router')">
        <div style="font-size:11px">Click or drop router .bin here</div>
        <input type="file" id="router-bin-input" accept=".bin" onchange="uploadImage(this.files[0],'router')" style="display:none">
      </div>
      <div id="router-image-status" style="font-size:11px;color:#667788;margin-top:4px;"></div>
    </div>

   </div>

   <!-- Org Credentials -->
   <div class="upload-section" id="org-creds-section" style="margin-bottom:20px;padding:0;">
     <!-- Collapsed header (always visible) -->
     <div id="org-creds-header" onclick="toggleOrgCreds()" style="display:flex;align-items:center;justify-content:space-between;padding:12px 16px;cursor:pointer;user-select:none;">
       <div style="display:flex;align-items:center;gap:10px;">
         <span id="org-creds-chevron" style="font-size:12px;color:#445566;transition:transform 0.2s;">&#9654;</span>
         <h3 style="margin:0;">Org Credentials</h3>
         <span id="org-creds-count" style="font-size:11px;color:#445566;background:#0d1e30;border:1px solid #1a3a5a;border-radius:10px;padding:1px 8px;"></span>
       </div>
       <span style="font-size:11px;color:#445566;">click to expand</span>
     </div>
      <!-- Expandable body -->
      <div id="org-creds-body" style="display:none;padding:0 16px 16px 16px;border-top:1px solid #1a2d4a;">
        <div style="display:flex;align-items:center;justify-content:flex-end;gap:8px;padding:10px 0 8px 0;">
         <a href="/api/org-credentials/export.csv" download style="padding:5px 12px;background:#0d1e30;border:1px solid #00e68a;color:#00e68a;border-radius:4px;cursor:pointer;font-size:11px;text-decoration:none;">&#8595; Export CSV</a>
         <label style="padding:5px 12px;background:#0d1e30;border:1px solid #ffa502;color:#ffa502;border-radius:4px;cursor:pointer;font-size:11px;">
           &#8593; Import CSV
           <input type="file" accept=".csv" style="display:none;" onchange="importOrgCsv(this)">
         </label>
         <span id="org-import-status" style="font-size:11px;color:#667788;"></span>
         <button onclick="orgCredsNew()" style="padding:5px 12px;background:#0d1e30;border:1px solid #02c8ff;color:#02c8ff;border-radius:4px;cursor:pointer;font-size:11px;">+ New Org</button>
       </div>
       <div id="org-creds-list" style="margin-bottom:10px;"></div>
       <div id="org-new-row" style="display:none;margin-bottom:10px;">
         <div style="display:flex;gap:8px;align-items:center;">
           <input id="org-num-input" type="text" placeholder="Org number e.g. 5001"
             style="background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:5px 8px;font-size:12px;width:150px;">
           <button onclick="loadOrgCreds(document.getElementById('org-num-input').value.trim())"
             style="padding:5px 10px;background:#0d1e30;border:1px solid #02c8ff;color:#02c8ff;border-radius:4px;cursor:pointer;font-size:11px;">Create / Load</button>
           <button onclick="document.getElementById('org-new-row').style.display='none'"
             style="padding:5px 10px;background:transparent;border:1px solid #334455;color:#667788;border-radius:4px;cursor:pointer;font-size:11px;">Cancel</button>
         </div>
       </div>
       <div id="org-creds-form" style="display:none;"></div>
     </div>
   </div>

   <!-- Automator Keys: the automator's way into the orgs under our IdP (DUO-SCC now, more cards later) -->
   <div class="upload-section" id="automator-keys-section" style="margin-bottom:20px;padding:0;">
     <div id="ak-header" onclick="toggleAutomatorKeys()" style="display:flex;align-items:center;justify-content:space-between;padding:12px 16px;cursor:pointer;user-select:none;">
       <div style="display:flex;align-items:center;gap:10px;">
         <span id="ak-chevron" style="font-size:12px;color:#445566;transition:transform 0.2s;">&#9654;</span>
         <h3 style="margin:0;">Automator Keys</h3>
         <span id="ak-count" style="font-size:11px;color:#445566;background:#0d1e30;border:1px solid #1a3a5a;border-radius:10px;padding:1px 8px;">checking&hellip;</span>
       </div>
       <span id="ak-hint" style="font-size:11px;color:#445566;">click to expand</span>
     </div>
     <div id="ak-body" style="display:none;padding:12px 16px 16px 16px;border-top:1px solid #1a2d4a;font-size:12px;color:#8899aa;">
       <div id="ak-status" style="margin-bottom:10px;"></div>
       <div id="ak-orgs" style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;"></div>
       <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
         <input type="file" id="ak-file" accept=".olab,application/json" style="font-size:12px;color:#cdd6e0;">
         <input type="password" id="ak-pass" placeholder="Bundle passphrase" autocomplete="off" style="background:#0a1625;border:1px solid #1a3a5a;color:#e0e8f0;border-radius:4px;padding:5px 8px;font-size:12px;">
         <button id="ak-import-btn" onclick="importAutomatorBundle()" style="padding:5px 12px;background:#0d1e30;border:1px solid #02c8ff;color:#02c8ff;border-radius:4px;cursor:pointer;font-size:11px;">&#8593; Import bundle</button>
       </div>
       <div style="margin-top:8px;color:#667788;line-height:1.5;">
         The lead proctor exports the bundle on their Mac (<code>uv run python3 automator_bundle.py export &lt;file&gt;</code>) and sends the file and the passphrase by different channels.
         Import here from this Mac&#39;s own browser (http://localhost:5050). Keys stay in <code>~/.one_lab_automator</code> (owner-only); the passphrase is not stored.
         Used by DUO-SCC today; other cards will use it once they switch off iDAC.
       </div>
     </div>
   </div>

   <div class="summary" id="summary"></div>

   <div class="toolbar-row" style="margin-bottom:12px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;position:relative;">
     <button class="btn-start-all" id="btn-check-update" onclick="checkForUpdates()" style="background:#1a3a1a;border:1px solid #22c55e;color:#22c55e;">&#8593; Check for Updates</button>
      <button class="btn-start-all" id="btn-vpn-all" onclick="connectAllVpn()">&#9654; Connect All VPN</button>
     <select id="run-all-mode" title="What to run for every POD" onchange="applyRunAllMode(this)" style="background:#0a1628;border:1px solid #7c3aed;color:#b39ddb;border-radius:5px;padding:5px 7px;font-size:12px;">
       <option value="">Pipeline only</option>
       <option value="duo">+ Duo</option>
       <option value="ise">+ ISE</option>
       <option value="duo,ise">+ Duo + ISE</option>
       <option value="duoscc">+ DUO-SCC</option>
       <option value="duoscc,ise">+ DUO-SCC + ISE</option>
     </select>
     <button class="btn-start-all" id="btn-run-all" onclick="runAllPods()" style="background:#7c3aed;color:#fff;">&#9654; Run All POD Automation</button>
      <button class="btn-start-all" id="btn-full-reset" onclick="fullReset()" style="background:#7f1d1d;border-color:#ef4444;color:#fca5a5;">&#9888; Full Reset</button>
     <button class="btn-start-all" onclick="openLabPdfPicker()" title="Choose which PODs get lab detail cards" style="background:#0d4f6e;border-color:#00bceb;color:#00bceb;">&#128196; Generate Lab Details</button>
     <button class="btn-start-all" id="btn-patch-start" onclick="startPatch()" title="Start Patch, the virtual proctor: checks the Webex bot, archives the last event's tickets, pulls the latest fixes, then opens your proctor session in Claude" style="background:#3b2a0b;border-color:#fbab18;color:#fbab18;">&#x1FA79; Start Patch</button>
     <span id="patch-status" style="font-size:12px;color:#667788;"></span>
      <span id="scc-refresh-global-status" style="font-size:12px;color:#667788;"></span>
     <span id="docker-status" style="font-size:12px;color:#667788;"></span>
     <!-- Resource panel: fills the empty block to the right of the buttons.
          In normal flow (not absolutely positioned) so it can never overlap
          the toolbar when the window is narrowed — it wraps instead. -->
     <div id="res-inline" class="res-panel"></div>
   </div>


   </div>

  <div style="display:flex;gap:8px;align-items:center;margin-bottom:10px;">
    <button id="btn-view-full" class="btn-start-all" onclick="setPodView('full')"
            style="background:#1a2d4a;border-color:#02c8ff;color:#02c8ff;">&#9776; Full table</button>
    <button id="btn-view-summary" class="btn-start-all" onclick="setPodView('summary')"
            style="background:#2d3f50;border-color:#445566;color:#cdd6e0;">&#9636; Summary</button>
    <button id="btn-view-board" class="btn-start-all" onclick="setPodView('board')"
            title="Proctor Board: every student ticket from Patch and which proctor owns it"
            style="background:#2d3f50;border-color:#445566;color:#cdd6e0;">&#x1F3AB; Tickets</button>
    <span style="font-size:11px;color:#667788;">Summary shows every POD's pipeline as dots &mdash; click a row for detail</span>
  </div>

  <div id="pod-summary" style="display:none;"></div>
  <div id="pod-board" style="display:none;">
    <iframe id="pod-board-frame" src="about:blank" title="Proctor Board"
            style="width:100%;height:82vh;border:1px solid #1a2d4a;border-radius:8px;background:#0a1220;"></iframe>
  </div>

  <table id="pod-table">
    <thead>
      <tr id="sort-header">
        <th data-col="pod" style="cursor:pointer;user-select:none" title="Sort by POD number">POD <span id="pod-sort-icon">⇅</span></th>
        <th>Assigned</th>
        <th data-col="session" style="cursor:pointer;user-select:none" title="Sort by session number">Session <span id="session-sort-icon">⇅</span></th>
        <th data-col="status" style="cursor:pointer;user-select:none" title="Sort by status: READY, then WARN, then everything else">Status <span id="status-sort-icon">⇅</span></th>
        <th>VPN</th>
        <th>Serial</th>
        <th>SD-WAN</th>
         <th title="Duo card: green when every step completed">DUO</th>
         <th title="ISE card: green when every step completed">ISE</th>
         <th>SCC Org</th>
         <th>Pipeline</th>
         <th>Actions</th>
         <th>Notes</th>
       </tr>
    </thead>
    <tbody id="pod-rows"></tbody>
  </table>

  <div class="detail-panel" id="detail-panel">
    <div class="detail-header">
      <h3><span id="detail-pod-id" data-pod-id=""></span> <span id="elapsed-timer" class="elapsed-timer"></span></h3>
      <span class="close-btn" onclick="closeDetail()">&#x2715; Close</span>
    </div>
    <div class="progress-wrap" id="progress-wrap">
      <div class="progress-label"><span id="progress-label-text">Pipeline progress</span></div>
      <div class="progress-bar-bg">
        <div class="progress-bar-fill" id="progress-bar-fill"></div>
        <div class="progress-text"><span id="progress-text">0%</span></div>
      </div>
    </div>
     <div class="detail-tabs">
       <!-- Order follows the lab workflow. EVPN / SDA Fabric sit at the end
            because they are branch-specific and come after the core run; the
            Knowledge Base tab was removed because the KB card on the home page
            already serves it. -->
       <button class="tab-btn active" onclick="switchTab(this, 'steps')">Pipeline Steps</button>
       <button class="tab-btn" onclick="switchTab(this, 'logs')">Live Logs</button>
       <button class="tab-btn" onclick="switchTab(this, 'switches')">Switches / Routes</button>
       <button class="tab-btn" onclick="switchTab(this, 'cdfmc')">cdFMC</button>
       <button class="tab-btn" onclick="switchTab(this, 'ad')">AD Verify</button>
       <button class="tab-btn" onclick="switchTab(this, 'scc')">SCC Reset</button>
       <button class="tab-btn" onclick="switchTab(this, 'duo')">&#x1F512; Duo</button>
       <button class="tab-btn" onclick="switchTab(this, 'duoscc')" title="Persistent Duo inside the PseudoCo SCC org (One Lab). Never on the same POD as the Duo card.">&#x1F510; DUO-SCC</button>
       <button class="tab-btn" onclick="switchTab(this, 'ise')">&#x1F4F6; ISE</button>
       <button class="tab-btn" onclick="switchTab(this, 'baseconfig')">&#8635; Base Config Reset</button>
       <button class="tab-btn" onclick="switchTab(this, 'upgrade')">Upgrade</button>
       <button class="tab-btn" onclick="switchTab(this, 'fabric')">EVPN Fabric</button>
       <button class="tab-btn" onclick="switchTab(this, 'sda')">SDA Fabric</button>
       <button class="tab-btn" onclick="switchTab(this, 'cloudfabric')">&#x2601; Cloud Fabric</button>
       <button class="tab-btn" onclick="switchTab(this, 'faultlab')">&#x26A0; Fault Lab</button>
     </div>
    <div class="tab-content active" id="tab-steps">
      <div class="pipeline-grid" id="pipeline-grid"></div>
      <div id="addon-phases"></div>
    </div>
    <div class="tab-content" id="tab-logs">
      <div class="log-box" id="log-box">Waiting for logs...</div>
    </div>
    <div class="tab-content" id="tab-switches">
      <div id="toast" class="toast"></div>
      <div class="switch-grid" id="switch-grid">
        <div style="color:#667788;font-size:13px;">Select a POD to load switch verification results</div>
      </div>
    </div>
     <div class="tab-content" id="tab-cdfmc">
       <div id="cdfmc-actions" style="display:none;margin-bottom:10px;padding:0 16px;gap:8px;">
         <button id="cdfmc-recheck-btn" class="btn-reconnect">⟳ Re-check</button>
         <button id="cdfmc-redeploy-btn" class="btn-reconnect" style="color:#ff4757;border-color:#ff4757;">⚠ Reset &amp; Redeploy</button>
       </div>
       <div id="cdfmc-grid" style="padding:16px;">
         <div style="color:#667788;font-size:13px;">Select a POD to load cdFMC status</div>
       </div>
     </div>
     <div class="tab-content" id="tab-ad">
       <div id="ad-actions" style="display:none;margin-bottom:10px;padding:0 16px;gap:8px;">
         <button id="ad-recheck-btn" class="btn-reconnect">⟳ Re-check</button>
         <button id="ad-rerun-btn" class="btn-reconnect" style="color:#ff4757;border-color:#ff4757;">⚠ Re-run AD Automation</button>
       </div>
      <div id="ad-grid" style="padding:16px;">
          <div style="color:#667788;font-size:13px;">Select a POD to load AD verification status</div>
        </div>
      </div>
      <div class="tab-content" id="tab-fabric">
       <div id="fabric-grid" style="padding:16px;min-height:260px;">
         <div style="color:#667788;font-size:13px;">Select a POD to load EVPN Fabric status</div>
       </div>
       <div id="catc-tile-container" style="padding:0 16px 16px;"></div>
     </div>

     <div class="tab-content" id="tab-sda">
       <div id="sda-grid" style="padding:16px;min-height:260px;">
         <div style="color:#667788;font-size:13px;">Select a POD to manage SDA Fabric</div>
       </div>
     </div>

     <div class="tab-content" id="tab-cloudfabric">
       <div id="cloudfabric-grid" style="padding:16px;min-height:260px;">
         <div style="color:#667788;font-size:13px;">Select a POD to manage the Cloud Fabric</div>
       </div>
       <!-- Sibling of #cloudfabric-grid on purpose, as the Duo and ISE cards do it:
            the grid's innerHTML is replaced on every poll, which would wipe the log. -->
       <div id="cloudfabric-log-wrap" style="padding:0 16px 16px;display:none;">
         <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
           <span style="font-size:12px;font-weight:600;color:#cdd6e0;">Live log</span>
           <span>
             <label style="font-size:11px;color:#8899aa;cursor:pointer;">
               <input type="checkbox" id="cloudfabric-log-follow" checked style="vertical-align:middle;"> follow
             </label>
             <button id="cloudfabric-log-clear" style="background:#1c2733;color:#cdd6e0;border:none;padding:2px 9px;border-radius:3px;cursor:pointer;font-size:11px;margin-left:8px;">Clear</button>
           </span>
         </div>
         <pre id="cloudfabric-log" style="background:#0d1117;border:1px solid #1c2733;border-radius:6px;padding:10px 12px;margin:0;max-height:260px;overflow:auto;font-size:11px;line-height:1.5;color:#9fb0c0;white-space:pre-wrap;word-break:break-word;"></pre>
       </div>
     </div>

     <div class="tab-content" id="tab-faultlab">
       <div id="faultlab-panel" style="padding:16px;min-height:260px;">
         <div style="color:#667788;font-size:13px;">Select a POD to use the Fault Lab</div>
       </div>
     </div>

       <div class="tab-content" id="tab-duo">
         <div id="duo-grid" style="padding:16px;min-height:260px;">
           <div style="color:#667788;font-size:13px;">Select a POD to manage Duo integration</div>
         </div>
         <!-- Sibling of #duo-grid on purpose: renderDuoGrid replaces that
              element's innerHTML on every poll, which would wipe the log and
              reset the scroll position mid-run. -->
         <div id="duo-log-wrap" style="padding:0 16px 16px;display:none;">
           <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
             <span style="font-size:12px;font-weight:600;color:#cdd6e0;">Live log</span>
             <span>
               <label style="font-size:11px;color:#8899aa;cursor:pointer;">
                 <input type="checkbox" id="duo-log-follow" checked style="vertical-align:middle;"> follow
               </label>
               <button id="duo-log-clear" style="background:#1c2733;color:#cdd6e0;border:none;padding:2px 9px;border-radius:3px;cursor:pointer;font-size:11px;margin-left:8px;">Clear</button>
             </span>
           </div>
           <pre id="duo-log" style="background:#0d1117;border:1px solid #1c2733;border-radius:6px;padding:10px 12px;margin:0;max-height:260px;overflow:auto;font-size:11px;line-height:1.5;color:#9fb0c0;white-space:pre-wrap;word-break:break-word;"></pre>
         </div>
       </div>

       <div class="tab-content" id="tab-duoscc">
         <div id="duoscc-grid" style="padding:16px;min-height:220px;">
           <div style="color:#667788;font-size:13px;">Select a POD to bind its PseudoCo org's persistent Duo</div>
         </div>
         <div id="duoscc-log-wrap" style="padding:0 16px 16px;display:none;">
           <div style="font-size:12px;font-weight:600;color:#cdd6e0;margin-bottom:6px;">Live log</div>
           <pre id="duoscc-log" style="background:#0d1117;border:1px solid #1c2733;border-radius:6px;padding:10px 12px;margin:0;max-height:260px;overflow:auto;font-size:11px;line-height:1.5;color:#9fb0c0;white-space:pre-wrap;word-break:break-word;"></pre>
         </div>
       </div>

       <div class="tab-content" id="tab-ise">
         <div id="ise-grid" style="padding:16px;min-height:260px;">
           <div style="color:#667788;font-size:13px;">Select a POD to manage ISE integrations</div>
         </div>
         <!-- Sibling of #ise-grid on purpose, exactly as the Duo card does it:
              renderIseGrid replaces that element's innerHTML on every poll, which
              would wipe the log and reset the scroll position mid-run. -->
         <div id="ise-log-wrap" style="padding:0 16px 16px;display:none;">
           <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
             <span style="font-size:12px;font-weight:600;color:#cdd6e0;">Live log</span>
             <span>
               <label style="font-size:11px;color:#8899aa;cursor:pointer;">
                 <input type="checkbox" id="ise-log-follow" checked style="vertical-align:middle;"> follow
               </label>
               <button id="ise-log-clear" style="background:#1c2733;color:#cdd6e0;border:none;padding:2px 9px;border-radius:3px;cursor:pointer;font-size:11px;margin-left:8px;">Clear</button>
             </span>
           </div>
           <pre id="ise-log" style="background:#0d1117;border:1px solid #1c2733;border-radius:6px;padding:10px 12px;margin:0;max-height:260px;overflow:auto;font-size:11px;line-height:1.5;color:#9fb0c0;white-space:pre-wrap;word-break:break-word;"></pre>
         </div>
       </div>

      <div class="tab-content" id="tab-scc">
        <div id="scc-actions" style="display:none;margin-bottom:10px;">
          <button id="scc-recheck-btn" class="btn-reconnect" onclick="sccRecheckCurrent()">&#x21bb; Re-check Auto</button>
        </div>
        <div id="scc-grid" style="min-height:260px;">
          <div style="color:#667788;font-size:13px;">Select a POD to load SCC reset checklist</div>
        </div>
      </div>

    <div class="tab-content" id="tab-baseconfig">
      <div id="baseconfig-grid" style="padding:16px;min-height:260px;">
        <div style="color:#667788;font-size:13px;">Select a POD to manage base configs</div>
      </div>
    </div>

    <div class="tab-content" id="tab-upgrade">
      <div id="upgrade-grid" style="padding:16px;">
        <div style="color:#667788;font-size:13px;">Select a POD to load upgrade status</div>
      </div>
    </div>

   </div>

<!-- ── Standalone KB Modal (top-level, always accessible) ─────────────────── -->
<div id="faultlab-class-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.80);z-index:10000;align-items:flex-start;justify-content:center;padding-top:40px;overflow-y:auto;">
  <div style="background:#0d1117;border:1px solid #30363d;border-radius:10px;width:min(1240px,96vw);margin:0 auto 40px auto;position:relative;">
    <div style="display:flex;align-items:center;justify-content:space-between;padding:14px 20px;border-bottom:1px solid #21262d;">
      <span style="font-size:16px;font-weight:700;color:#ffa502;">&#9888; Fault Lab &mdash; Class Scenarios</span>
      <button onclick="closeFaultLabClass()" style="background:none;border:none;color:#667788;font-size:20px;cursor:pointer;line-height:1;">&times;</button>
    </div>
    <div id="faultlab-class-body" style="padding:16px 20px 20px 20px;min-height:300px;"></div>
  </div>
</div>

<div id="kb-standalone-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.80);z-index:10000;align-items:flex-start;justify-content:center;padding-top:48px;overflow-y:auto;">
  <div style="background:#0d1117;border:1px solid #30363d;border-radius:10px;width:min(820px,95vw);margin:0 auto 48px auto;position:relative;">
    <div style="display:flex;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid #21262d;">
      <span style="font-size:16px;font-weight:700;color:#00bceb;">&#128218; Proctor Knowledge Base</span>
      <button onclick="closeKbModal()" style="background:none;border:none;color:#667788;font-size:20px;cursor:pointer;line-height:1;">&times;</button>
    </div>
    <div id="kb-standalone-grid" style="padding:20px;min-height:300px;">
      <div style="color:#667788;font-size:13px;">Loading...</div>
    </div>
  </div>
</div>

<!-- ── KB Token Setup Modal ────────────────────────────────────────────────── -->
<div id="labpdf-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.80);z-index:10000;align-items:center;justify-content:center;">
  <div style="background:#0d1e30;border:1px solid #00bceb;border-radius:10px;padding:22px;width:min(560px,94vw);max-height:86vh;display:flex;flex-direction:column;gap:10px;">
    <div style="font-size:15px;font-weight:700;color:#00bceb;">&#128196; Generate Lab Details</div>
    <div style="font-size:12px;color:#8899aa;">Tick the PODs to print cards for. Untick any to exclude them.</div>
    <div style="display:flex;gap:8px;align-items:center;font-size:12px;">
      <label style="color:#e0e6ed;cursor:pointer;"><input type="checkbox" id="labpdf-all" checked onchange="labPdfToggleAll(this.checked)"> All PODs</label>
      <span id="labpdf-count" style="margin-left:auto;color:#8899aa;"></span>
    </div>
    <div id="labpdf-list" style="overflow-y:auto;border:1px solid #2a3a4a;border-radius:6px;padding:6px 10px;display:grid;grid-template-columns:1fr 1fr;gap:2px 14px;font-size:12px;"></div>
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button class="btn-start-all" onclick="closeLabPdfPicker()" style="background:#1a2332;border-color:#445566;color:#8899aa;">Cancel</button>
      <button class="btn-start-all" id="labpdf-go" onclick="generateLabPdf()" style="background:#0d4f6e;border-color:#00bceb;color:#00bceb;">Generate PDF</button>
    </div>
  </div>
</div>
<div id="kb-token-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.85);z-index:10200;align-items:center;justify-content:center;">
  <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;padding:28px 28px 24px;width:min(480px,92vw);">
    <div style="font-size:15px;font-weight:700;color:#00bceb;margin-bottom:6px;">&#128273; Shared KB Token Required</div>
    <div style="font-size:12px;color:#8899aa;margin-bottom:18px;line-height:1.6;">
      To contribute articles to the shared KB, you need a GitHub Personal Access Token
      with <code style="background:#0d1117;padding:1px 5px;border-radius:3px;">public_repo</code> scope.<br><br>
      Enter the token your proctor lead gave you. It will be saved locally and never shared.
    </div>
    <input id="kb-token-input" type="password"
      placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
      style="width:100%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:9px 12px;border-radius:4px;font-size:13px;font-family:monospace;box-sizing:border-box;margin-bottom:10px;">
    <div id="kb-token-error" style="color:#e74c3c;font-size:11px;min-height:16px;margin-bottom:10px;"></div>
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button onclick="document.getElementById('kb-token-modal').style.display='none'"
        style="background:#21262d;color:#c9d1d9;border:1px solid #30363d;padding:7px 16px;border-radius:4px;cursor:pointer;">Cancel</button>
      <button id="kb-token-save-btn" onclick="kbSaveToken()"
        style="background:#00bceb;color:#000;border:none;padding:7px 20px;border-radius:4px;cursor:pointer;font-weight:700;">Save &amp; Contribute</button>
    </div>
  </div>
</div>

<script>
// Median step durations measured from this deployment's own history
// (/api/step-timings). Refreshed on load so estimates track reality as more
// runs accumulate, instead of drifting away from a hardcoded table.
window.STEP_SECS = {pipeline: {}, duo: {}};
(async () => {
  try {
    const r = await fetch('/api/step-timings');
    if (r.ok) window.STEP_SECS = await r.json();
  } catch (e) { /* estimates simply stay hidden */ }
})();

const PIPELINE_ORDER = [
  "detect_pod_number",
  "verify_router",
  "reset_device",
  "quick_connect",
  "config_group_associate",
  "assign_license",
  "set_variables",
  "deploy_config_group",
  "generate_bootstrap",
  "copy_bootstrap",
  "controller_mode_enable",
  "verify_online",
  "redeploy_config_group",
  "verify_border_spine",
  "verify_leaf1",
  "verify_leaf2",
  "connectivity_test",
  "route_verification",
  "cdfmc_check",
  "ad_time_sync",
  "ad_verify",
  "scc_reset_check",
  "meraki_cleanup",
];

// ---- One Lab proctor console: send POD / session / org (never credentials)
async function oneseatOpen() {
  const panel = document.getElementById('oneseat-panel');
  if (panel.style.display !== 'none') { panel.style.display = 'none'; return; }
  panel.style.display = '';
  const msg = document.getElementById('oneseat-msg');
  msg.textContent = 'Loading...';
  const d = await (await fetch('/api/oneseat/pods')).json();
  document.getElementById('oneseat-list').innerHTML = d.pods.map(p =>
    '<label style="color:' + (p.org ? '#c9d1d9' : '#556677') + '"><input type="checkbox" class="oneseat-cb" value="' + escHtml(p.pod_id) + '"' +
    (p.org ? ' checked' : ' disabled') + '> POD ' + escHtml(p.pod || '?') + (p.site ? ' ' + escHtml(p.site.toUpperCase()) : '') +
    ' · ' + (p.org ? escHtml(p.org) : 'no org yet') + (p.event_id ? ' <span style="color:#8899aa">· ev ' + escHtml(p.event_id) + '</span>' : '') + '</label>').join('') || '<span style="color:#8899aa">No PODs loaded.</span>';
  const evs = [...new Set(d.pods.filter(p => p.org && p.event_id).map(p => p.event_id))];
  document.getElementById('oneseat-ev').value = evs.length === 1 ? evs[0] : '';
  msg.innerHTML = d.token_set ? '' : '<span style="color:#ffa502">No import token yet: run arm.sh import-token</span>';
}
function oneseatAll(on) { document.querySelectorAll('.oneseat-cb:not([disabled])').forEach(c => c.checked = on); }
function oneseatPicked() { return [...document.querySelectorAll('.oneseat-cb:checked')].map(c => c.value); }
function oneseatCsv() { location.href = '/api/oneseat/seats.csv?pods=' + encodeURIComponent(oneseatPicked().join(',')); }
async function oneseatSend() {
  const ids = oneseatPicked(), msg = document.getElementById('oneseat-msg');
  if (!ids.length) { msg.textContent = 'Tick at least one POD.'; return; }
  msg.textContent = 'Sending...';
  const r = await fetch('/api/oneseat/send', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ pod_ids: ids, event_id: document.getElementById('oneseat-ev').value.trim() }) });
  const d = await r.json();
  msg.innerHTML = d.error ? '<span style="color:#ff4757">' + escHtml(d.error) + '</span>'
    : '<span style="color:#00e68a">Sent ' + d.sent + ' PODs to event ' + escHtml(d.event_id || '') + '. Create or add to the event in the proctor console.</span>';
}

async function handleFile(file) {
  if (!file) return;
  const result = document.getElementById('upload-result');
  result.innerHTML = 'Uploading...';

  const fd = new FormData();
  fd.append('file', file);
  fd.append('start_pod', document.getElementById('start-pod-input').value || '1');
  const r = await fetch('/api/upload-event', { method: 'POST', body: fd });
  const data = await r.json();
  document.getElementById('file-input').value = '';  // allow re-selecting the same file

  if (data.error) {
    result.innerHTML = '<span style="color:#ff4757">Error: ' + escHtml(data.error) + '</span>';
  } else {
    const site = h => /-rtp-/.test(h) ? 'RTP' : /-sjc-/.test(h) ? 'SJC' : '?';
    const list = (data.pods || []).map(p => escHtml(p.pod_id) + ' ' + escHtml(p.session_id) + ' ' + site(p.vpn_host)).join(', ');
    const warn = (data.warnings || []).map(w => '<br><span style="color:#ffa502">' + escHtml(w) + '</span>').join('');
    result.innerHTML = '<span style="color:#00e68a">Imported ' + data.pods_created + ' PODs' + (list ? ': ' + list : '') + '</span>' + warn;
    load();
  }
}

function _apSite(sessionId) {
  const c = (sessionId || '').trim().charAt(0);
  return c === '1' ? 'rtp' : (c === '4' || c === '5') ? 'sjc' : '';
}

function apUpdateVpnHint() {
  const site = _apSite(document.getElementById('ap-session').value);
  const host = document.getElementById('ap-host');
  host.placeholder = site ? 'dcloud-' + site + '-anyconnect.cisco.com (auto)' : 'VPN host (auto from Session ID)';
  document.getElementById('ap-vpn-hint').textContent = site ? 'VPN: ' + site.toUpperCase() : '';
}

function toggleAddPodForm() {
  const f = document.getElementById('add-pod-form');
  f.style.display = f.style.display === 'none' ? 'block' : 'none';
  if (f.style.display === 'block') document.getElementById('ap-pod').focus();
}

async function submitAddPod() {
  const v = id => document.getElementById(id).value.trim();
  const body = {
    pod_number: v('ap-pod'), session_id: v('ap-session'), vpn_user: v('ap-user'),
    vpn_pass: v('ap-pass'), vpn_host: v('ap-host'), router_serial: v('ap-serial'),
    assigned_to: v('ap-assigned'),
  };
  const podId = 'POD-' + parseInt(body.pod_number, 10);
  if ((window._lastPods || []).some(p => p.pod_id === podId)
      && !confirm(podId + ' already exists. Replace it? Its pipeline, Duo and ISE card state will be cleared.')) return;
  const result = document.getElementById('upload-result');
  const r = await fetch('/api/add-pod', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await r.json();
  if (data.error) {
    result.innerHTML = '<span style="color:#ff4757">Error: ' + escHtml(data.error) + '</span>';
    return;
  }
  result.innerHTML = '<span style="color:#00e68a">Added ' + escHtml(data.pod_id) + ' (' + escHtml(data.vpn_host) + ')</span>';
  ['ap-pod','ap-session','ap-user','ap-pass','ap-host','ap-serial','ap-assigned'].forEach(id => document.getElementById(id).value = '');
  apUpdateVpnHint();
  document.getElementById('add-pod-form').style.display = 'none';
  load();
}

// ── Generate Lab Details picker ──────────────────────────────────────────────
// Every POD starts ticked (= the old print-everything behaviour); untick to
// exclude, or clear "All PODs" and tick one event's set.
function _labPdfLabel(p) {
  const num = p.pod_number ? 'POD-' + p.pod_number + (p.pod_site ? ' ' + p.pod_site : '') : p.pod_id;
  return num + (p.pod_number ? ' (ID:' + p.pod_id.replace('POD-', '') + ')' : '')
       + (p.session_id ? ' · ' + p.session_id : '')
       + (p.assigned_to ? ' · ' + p.assigned_to : '');
}
function openLabPdfPicker() {
  const pods = sortPods(window._lastPods || []);
  const list = document.getElementById('labpdf-list');
  list.innerHTML = pods.map(p =>
      '<label style="color:#e0e6ed;cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">'
    + '<input type="checkbox" class="labpdf-cb" value="' + escHtml(p.pod_id) + '" checked> '
    + escHtml(_labPdfLabel(p)) + '</label>').join('')
    || '<span style="color:#667788;">No PODs loaded yet.</span>';
  list.querySelectorAll('.labpdf-cb').forEach(cb => cb.addEventListener('change', labPdfCount));
  document.getElementById('labpdf-all').checked = true;
  labPdfCount();
  document.getElementById('labpdf-modal').style.display = 'flex';
}
function closeLabPdfPicker() {
  document.getElementById('labpdf-modal').style.display = 'none';
}
function labPdfToggleAll(on) {
  document.querySelectorAll('.labpdf-cb').forEach(cb => { cb.checked = on; });
  labPdfCount();
}
function labPdfCount() {
  const all = document.querySelectorAll('.labpdf-cb');
  const sel = document.querySelectorAll('.labpdf-cb:checked');
  document.getElementById('labpdf-all').checked = all.length > 0 && sel.length === all.length;
  document.getElementById('labpdf-count').textContent = sel.length + ' of ' + all.length + ' selected';
  document.getElementById('labpdf-go').disabled = sel.length === 0;
}
function generateLabPdf() {
  const all = document.querySelectorAll('.labpdf-cb');
  const sel = Array.from(document.querySelectorAll('.labpdf-cb:checked')).map(cb => cb.value);
  if (!sel.length) return;
  // All ticked = no filter, so a POD added after the picker opened is not lost.
  window.location.href = '/api/generate-lab-pdf'
    + (sel.length === all.length ? '' : '?pods=' + encodeURIComponent(sel.join(',')));
  closeLabPdfPicker();
}

async function load() {
  const r = await fetch('/api/pods');
  const pods = await r.json();
  window._lastPods = pods;  // cache for detail panel POD# display
  renderStats(pods);
  renderTable(pods);
  updateSortHeaders();
  if (!document.getElementById('sort-header').dataset.bound) {
    document.getElementById('sort-header').dataset.bound = '1';
    document.querySelectorAll('#sort-header th[data-col]').forEach(th => {
      th.addEventListener('click', () => {
        const col = th.dataset.col;
        // Clicking the active column flips direction; a new column starts ascending.
        if (sortField === col) sortDir = sortDir === 'asc' ? 'desc' : 'asc';
        else { sortField = col; sortDir = 'asc'; }
        updateSortHeaders();
        renderTable(pods);
      });
    });
    updateSortHeaders();
  }
  const detailEl = document.getElementById('detail-pod-id');
  const detailId = detailEl ? detailEl.dataset.podId : '';
  if (detailId) {
    // Only refresh the active tab to avoid re-rendering all tabs and causing page jumps
    const activeTab = document.querySelector('.tab-btn.active');
    const tabName = activeTab ? activeTab.getAttribute('onclick').match(/switchTab\\(this,\\s*'(\\w+)'\\)/)?.[1] : null;
     if (tabName === 'steps' || tabName === 'pipeline' || !tabName) loadSteps(detailId);
     else if (tabName === 'switches')  loadSwitches(detailId);
     else if (tabName === 'cdfmc')     loadCdfmc(detailId);
     else if (tabName === 'ad')        loadAd(detailId);
     else if (tabName === 'upgrade')   loadUpgrade(detailId);
     else if (tabName === 'fabric')    loadFabricStatus(detailId);
     else if (tabName === 'sda')       loadSdaStatus(detailId);
     else if (tabName === 'cloudfabric') loadCloudFabricStatus(detailId);
     else if (tabName === 'faultlab')  loadFaultLab(detailId);
     else if (tabName === 'duo')       loadDuoStatus(detailId);
     else if (tabName === 'duoscc')    loadDuoSccStatus(detailId);
     else if (tabName === 'ise')       loadIseStatus(detailId);
     else if (tabName === 'scc')       { if (!window._sccResetRunning) loadSccChecklist(detailId); }
     else if (tabName === 'baseconfig') loadBaseConfig(detailId);
     // logs tab has its own 2s poller; kb tab is static
  }
  loadSccGlobalStatus();
  refreshResources();   // inline toolbar readout, main 5s cadence
}

async function loadSccGlobalStatus() {
  // Don't overwrite the status span while a refresh is actively running
  if (_sccRefreshPoller) return;
  const statusEl = document.getElementById('scc-refresh-global-status');
  if (!statusEl) return;
  try {
    const sr = await fetch('/api/scc/session-status');
    const sd = await sr.json();
    const entries = Object.entries(sd);
    if (entries.length === 0) {
      // Nothing to say: iDAC logs in on demand, so "no stored sessions" is the
      // normal state and the line was pure noise. Space reclaimed for the live
      // log + resources panels below.
      statusEl.textContent = '';
      return;
    }
    const SESSION_TTL_H = 12;
    // Evaluate each session individually — one stale orphan shouldn't poison fresh ones
    const fresh   = entries.filter(([,s]) => (s.age_hours ?? 99) < 4);
    const valid   = entries.filter(([,s]) => (s.age_hours ?? 99) < SESSION_TTL_H);
    const total   = entries.length;
    // Use the FRESHEST session age for the "how long ago" display
    const minAge  = Math.min(...entries.map(([,s]) => s.age_hours ?? 99));
    const hoursLeft = Math.max(0, SESSION_TTL_H - minAge).toFixed(0);
    if (fresh.length > 0) {
      statusEl.style.color = '#00e68a';
      statusEl.textContent = '\u2713 ' + fresh.length + '/' + total + ' session(s) fresh'
        + ' (' + minAge.toFixed(1) + 'h ago) \u2014 ' + hoursLeft + 'h remaining';
    } else if (valid.length > 0) {
      const oldestValid = Math.max(...valid.map(([,s]) => s.age_hours ?? 99));
      statusEl.style.color = '#f0a500';
      statusEl.textContent = '\u26a0 ' + valid.length + '/' + total + ' session(s) valid but aging \u2014 refresh soon';
    } else {
      statusEl.style.color = '#ff4757';
      statusEl.textContent = '\u26a0 All sessions expired \u2014 refresh now';
    }
  } catch(e) {}
}


function isFullyReady(p) {
  // All pipeline steps completed (not skipped) + sdwan online
  const phases = PIPELINE_ORDER;
  for (let i = 0; i < phases.length; i++) {
    if (p[phases[i]] !== 'completed') return false;
  }
  return p.sdwan_online === 'yes';
}

function hasSkippedSteps(p) {
  return PIPELINE_ORDER.some(k => p[k] === 'skipped');
}

// ── Compact multi-POD summary ────────────────────────────────────────────────
// At 20+ PODs the full table runs off screen and the detail panel only shows one
// POD at a time. This gives one row per POD: a dot per pipeline step, elapsed
// time, and a remaining estimate from the measured per-step medians already in
// window.STEP_SECS. Clicking a row opens the existing detail view.
let _podView = 'full';
let _sumPollId = null;

function setPodView(mode) {
  _podView = mode;
  const table = document.getElementById('pod-table');
  const sum   = document.getElementById('pod-summary');
  const bf    = document.getElementById('btn-view-full');
  const bs    = document.getElementById('btn-view-summary');
  const bb    = document.getElementById('btn-view-board');
  const board = document.getElementById('pod-board');
  const frame = document.getElementById('pod-board-frame');
  const on  = 'background:#1a2d4a;border-color:#02c8ff;color:#02c8ff;';
  const off = 'background:#2d3f50;border-color:#445566;color:#cdd6e0;';
  // The board polls on its own inside the iframe: load it only while it is shown.
  board.style.display = mode === 'board' ? 'block' : 'none';
  bb.style.cssText = mode === 'board' ? on : off;
  if (mode === 'board') {
    table.style.display = 'none';  sum.style.display = 'none';
    bf.style.cssText = off; bs.style.cssText = off;
    if (_sumPollId) { clearInterval(_sumPollId); _sumPollId = null; }
    if (!frame.src.endsWith('/board')) frame.src = '/board';
    return;
  }
  if (frame.src !== 'about:blank') frame.src = 'about:blank';
  if (mode === 'summary') {
    table.style.display = 'none';  sum.style.display = 'block';
    bs.style.cssText = on; bf.style.cssText = off;
    renderPodSummary();
    if (!_sumPollId) _sumPollId = setInterval(renderPodSummary, 5000);
  } else {
    table.style.display = '';      sum.style.display = 'none';
    bf.style.cssText = on; bs.style.cssText = off;
    if (_sumPollId) { clearInterval(_sumPollId); _sumPollId = null; }
  }
}

function _sumDotColor(st) {
  if (st === 'completed') return '#00e68a';
  if (st === 'skipped')   return '#ffa502';   // soft-fail / warn — expected on lab hardware
  if (st === 'failed')    return '#ff4757';
  if (st === 'running')   return '#02c8ff';
  return '#2d3f50';                            // not reached yet
}

// Number colour that stays legible on each dot fill: dark ink on the bright
// states, muted grey on the dim "not reached yet" fill.
// Percentage colour follows the WORST state in the run, so a green 100% can
// never sit on top of a failed or degraded step.
// Human-readable step name. ISE ships real labels; pipeline and Duo do not,
// so their raw names are prettified (detect_pod_number -> Detect Pod Number).
// Built without regex escapes on purpose: this JS lives inside a Python string,
// where a lone backslash is eaten before the browser ever sees it.
function _stepLabel(x) {
  const raw = String(x.name || '');
  const bare = raw.indexOf(': ') >= 0 ? raw.split(': ').slice(1).join(': ') : raw;
  // const declarations do not become window properties, so reference it
  // directly behind a typeof guard rather than via window.
  const known = (typeof ISE_STEP_LABELS !== 'undefined' ? ISE_STEP_LABELS : {})[bare];
  if (known) return known;
  return bare.split('_').filter(Boolean)
             .map(w => w.charAt(0).toUpperCase() + w.slice(1))
             .join(' ');
}

function _sumTipEl() {
  let el = document.getElementById('sum-tip');
  if (!el) {
    el = document.createElement('div');
    el.id = 'sum-tip';
    el.className = 'sum-tip';
    document.body.appendChild(el);
  }
  return el;
}

// Delegated so it keeps working after the 5s repaint replaces every dot.
function _wireSummaryTips() {
  const host = document.getElementById('pod-summary');
  if (!host || host._tipsWired) return;
  host._tipsWired = true;
  host.addEventListener('mouseover', (e) => {
    const d = e.target.closest ? e.target.closest('.sum-dot') : null;
    if (!d) return;
    const tip = _sumTipEl();
    const colour = d.dataset.status.indexOf('degraded') === 0 ? '#ff4757'
                 : d.dataset.status === 'failed'    ? '#ff4757'
                 : d.dataset.status === 'completed' ? '#00e68a'
                 : d.dataset.status === 'running'   ? '#02c8ff'
                 : d.dataset.status === 'skipped'   ? '#ffa502' : '#8899aa';
    tip.innerHTML =
        '<span class="tt-step">Step ' + d.dataset.n + ' of ' + d.dataset.total + '</span>'
      + ' <span class="tt-phase">&middot; ' + d.dataset.phase + '</span><br>'
      + escHtml(d.dataset.label) + '<br>'
      + '<span class="tt-status" style="color:' + colour + '">'
      + escHtml(d.dataset.status) + '</span>';
    tip.style.display = 'block';
    const r = d.getBoundingClientRect();
    const tr = tip.getBoundingClientRect();
    let left = r.left + r.width / 2 - tr.width / 2;
    left = Math.max(8, Math.min(left, window.innerWidth - tr.width - 8));
    let top = r.top - tr.height - 8;
    if (top < 8) top = r.bottom + 8;          // flip under the dot near the top
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
  });
  host.addEventListener('mouseout', (e) => {
    const d = e.target.closest ? e.target.closest('.sum-dot') : null;
    if (d) _sumTipEl().style.display = 'none';
  });
}

function _sumPctColor(p) {
  const st = p.steps || [];
  if (p.failed || st.some(z => z.status === 'failed')) return '#ff4757';
  if (st.some(z => z.soft)) return '#ff6b7a';
  if (st.some(z => z.status === 'skipped')) return '#ffa502';
  if (p.total && p.done === p.total) return '#00e68a';
  return '#e8eef7';
}

function _sumDotInk(st) {
  return (st === 'completed' || st === 'skipped' || st === 'failed' || st === 'running')
    ? '#06131f' : '#7d8fa3';
}

function _fmtDur(secs) {
  if (secs == null || secs < 0) return '';
  const m = Math.floor(secs / 60), sec = Math.floor(secs % 60);
  return m >= 60 ? Math.floor(m / 60) + 'h' + (m % 60) + 'm' : (m > 0 ? m + 'm' + sec + 's' : sec + 's');
}

// ── Resource gauges (toolbar panel) ─────────────────────────────────────────
// Bars fill against the SAFE ceiling from /api/resources; the dashed line is
// that ceiling, drawn at 80% of the track so an overshoot is still visible.
// Green / amber at 75% of safe / red at or over it. Detail is in the tooltip.
function _rvGauge(label, sub, valTxt, used, safe, tip) {
  const pctOfSafe = safe > 0 ? (used / safe) * 100 : 0;
  const colour = pctOfSafe >= 100 ? '#ff4757'
               : (pctOfSafe >= 75 ? '#ffa502' : '#00e68a');
  const scale = 0.8;
  const fillH = Math.max(used > 0 ? 3 : 0, Math.min(100, Math.round(pctOfSafe * scale)));
  return '<span class="rv" title="' + escHtml(tip) + '">'
       + '<span class="rv-val" style="color:' + colour + '">' + escHtml(valTxt) + '</span>'
       + '<span class="rv-track">'
       + '<span class="rv-fill" style="height:' + fillH + '%;background:' + colour + '"></span>'
       + '<span class="rv-max" style="bottom:' + Math.round(scale * 100) + '%"></span>'
       + '</span>'
       + '<span class="rv-lbl">' + escHtml(label) + '</span>'
       + '<span class="rv-sub">' + escHtml(sub) + '</span></span>';
}

async function refreshResources() {
  const box = document.getElementById('res-inline');
  if (!box) return;
  let d;
  try { d = await (await fetch('/api/resources')).json(); } catch (e) { return; }
  const sf = d.safe || {};
  const gb = mb => (mb / 1024).toFixed(1);

  const macFree = Math.max(0, d.host.total_mb - d.host.used_mb);
  const dkrFree = Math.max(0, d.docker.limit_mb - d.docker.used_mb);
  const podsLeft = Math.max(0, (sf.pipelines || 0) - d.pods.pipelines);
  // Duo slot occupancy comes from the semaphore's own counter, not from
  // counting browsers: the browser count includes scc_reset_check and the ISE
  // host steps, which no semaphore bounds.
  const dslHeld = d.browsers.duo_slots_held || 0;
  const dslMax  = d.browsers.duo_slots_max || 5;

  const html =
      _rvGauge('Mac Memory', gb(macFree) + ' GB free',
               Math.round(d.host.used_mb / (d.host.total_mb || 1) * 100) + '%',
               d.host.used_mb, sf.host_mb || d.host.total_mb,
               'Mac memory: ' + gb(d.host.used_mb) + ' of ' + gb(d.host.total_mb)
               + ' GB used, ' + gb(macFree) + ' GB free. Safe max '
               + gb(sf.host_mb || 0) + ' GB (85% of physical) — past that macOS swaps.')
    + _rvGauge('Docker Memory', gb(dkrFree) + ' GB free',
               Math.round(d.docker.used_mb / (d.docker.limit_mb || 1) * 100) + '%',
               d.docker.used_mb, sf.docker_mb || d.docker.limit_mb || 1,
               'Docker: ' + gb(d.docker.used_mb) + ' of ' + gb(d.docker.limit_mb)
               + ' GB allocated to Docker Desktop, ' + gb(dkrFree) + ' GB free. Safe max '
               + gb(sf.docker_mb || 0) + ' GB (85%) — past that containers are OOM-killed. '
               + d.docker.containers + ' containers, ' + d.docker.cpu + '% cpu.')
    + _rvGauge('Running PODs', podsLeft + ' more OK',
               String(d.pods.pipelines), d.pods.pipelines, sf.pipelines || 8,
               'Pipeline containers running: ' + d.pods.pipelines + ' of ~'
               + (sf.pipelines || 8) + ' safe (Docker allocation / ~400MB each, an '
               + 'estimate). ' + d.pods.vpns + ' VPN containers up.')
    + _rvGauge('Duo Slots', (dslMax - dslHeld) + ' free',
               dslHeld + '/' + dslMax, dslHeld, dslMax,
               'Duo cards holding a slot: ' + dslHeld + ' of ' + dslMax
               + ' (DUO_MAX_CONCURRENT). This is the only host-browser cap in '
               + 'the system — scc_reset_check and ISE steps 2, 4 and 5 also '
               + 'drive host browsers and are not counted against it.')
    + _rvGauge('Host Browsers', gb(d.browsers.mem_mb) + ' GB',
               String(d.browsers.count), d.browsers.count,
               Math.max(d.browsers.count, dslMax),
               'Every host-side Playwright browser: ' + d.browsers.count
               + ', using ' + gb(d.browsers.mem_mb) + ' GB. Legitimately '
               + 'exceeds the Duo cap when a reset or ISE step is also running. '
               + 'Container browsers count under Docker.')
    + _rvGauge('CPU Load', d.host.cpus + ' cores',
               String(d.host.load1), d.host.load1, sf.load || d.host.cpus || 1,
               '1-minute load average ' + d.host.load1 + ' across ' + d.host.cpus
               + ' CPUs. Safe max is one per core.');

  if (box._sig !== html) { box.innerHTML = html; box._sig = html; }
}

// Status rank for the SUMMARY payload, which is a different shape from
// /api/pods: it carries done/total/failed/running and a soft flag per step,
// with no `status` column and no session. Ordered so ascending reads
// best-first, matching the full table where READY sorts to the top.
function summaryRank(p) {
  // A warning is EITHER the soft flag or a 'skipped' status. The endpoint sets
  // soft only when the stored result begins with "[soft-fail]", which is the
  // ISE card's prefix; a pipeline soft-fail is recorded as status 'skipped'
  // with a "WARN:" prefix and so carries soft=false. Looking only at soft
  // ranked POD-18 -- complete with redeploy_config_group skipped -- the same
  // as a clean POD-17, which made the two tie and left the order unchanged in
  // both directions. This now matches _sumPctColor and the table's WARN badge,
  // both of which already treat any skipped step as a warning.
  const soft     = (p.steps || []).some(s => s.soft || s.status === 'skipped');
  const complete = p.total > 0 && p.done >= p.total;
  if (p.failed)          return 4;   // hard failure — wants attention
  if (complete && !soft) return 0;   // done clean
  if (complete && soft)  return 1;   // done with warnings
  if (p.running)         return 2;   // mid-run
  return 3;                          // partial or not started
}

function sumPodNum(p) {
  if (typeof p.pod_number === 'number') return p.pod_number;
  const m = String(p.pod_id || '').match(/(\\d+)$/);
  return m ? parseInt(m[1], 10) : 9999;
}

function sortSummary(list) {
  const dir = sortDir === 'desc' ? -1 : 1;
  // pipeline-summary now carries session_id, so a session sort (set here or
  // carried over from the full table) orders by it, blanks last.
  const useStatus = sortField === 'status';
  const useSession = sortField === 'session';
  return [...list].sort((a, b) => {
    const d = useStatus  ? summaryRank(a) - summaryRank(b)
            : useSession ? sessionNum(a) - sessionNum(b)
                         : sumPodNum(a) - sumPodNum(b);
    if (d !== 0) return d * dir;
    return sumPodNum(a) - sumPodNum(b);   // ties always read in POD order
  });
}

async function renderPodSummary() {
  const host = document.getElementById('pod-summary');
  if (!host || _podView !== 'summary') return;
  let pods;
  try { pods = await (await fetch('/api/pipeline-summary')).json(); }
  catch (e) { return; }

  const tmap = (window.STEP_SECS || {}).pipeline || {};
  pods = sortSummary(pods);
  const html = pods.map(p => {
    // Group the dots into tinted per-phase blocks with inline captions.
    // Short captions: the per-phase tint already carries the identity, and the
    // full names cost ~215px, which is what pushed 38 dots past the row width.
    const PH_NAME = {pipeline: 'Pipeline', duo: 'Duo', ise: 'ISE'};
    const PH_FULL = {pipeline: 'Main Pipeline', duo: 'Duo / Secure Access',
                     ise: 'ISE Integrations'};
    const groups = [];
    p.steps.forEach((x, i) => {
      const ph = x.phase || 'pipeline';
      if (!groups.length || groups[groups.length - 1].phase !== ph) {
        groups.push({phase: ph, items: []});
      }
      groups[groups.length - 1].items.push({x: x, n: i + 1});
    });
    const _dotColour = (x) => x.soft ? '#ff4757' : _sumDotColor(x.status);
    const dots = groups.map(g =>
      '<span class="sum-ph sum-ph-' + g.phase + '">'
      + '<span class="sum-ph-lbl">' + escHtml(PH_NAME[g.phase] || g.phase) + '</span>'
      + g.items.map(it =>
          '<span class="sum-dot" style="background:' + _dotColour(it.x)
          + ';color:' + _sumDotInk(it.x.soft ? 'failed' : it.x.status) + '"'
          + ' data-n="' + it.n + '" data-total="' + p.total + '"'
          + ' data-phase="' + escHtml(PH_FULL[g.phase] || g.phase) + '"'
          + ' data-label="' + escHtml(_stepLabel(it.x)) + '"'
          + ' data-status="' + escHtml(it.x.soft ? 'degraded (soft-fail)'
                                                 : (it.x.status || 'not started')) + '"'
          + '>' + it.n + '</span>').join('')
      + '</span>').join('');

    // Elapsed freezes once nothing is running, so an idle POD stops counting up.
    const start = parseStamp(p.started_at);
    const end   = p.ended_at ? parseStamp(p.ended_at) : null;
    const elapsed = start ? Math.floor(((end || Date.now()) - start) / 1000) : null;

    // Remaining = sum of medians for steps not yet done. Only meaningful mid-run.
    let remain = 0;
    p.steps.forEach(x => {
      if (x.status !== 'completed' && x.status !== 'skipped' && x.status !== 'failed') {
        remain += (tmap[x.name] || 0);
      }
    });

    const pct = p.total ? Math.round((p.done / p.total) * 100) : 0;

    const meta = [
      p.done + '/' + p.total,
      elapsed != null ? _fmtDur(elapsed) : '',
      (p.running && remain > 0) ? '~' + _fmtDur(remain) + ' left' : '',
    ].filter(Boolean).join(' · ');

    // One-line description of where this POD actually is: which phase, the
    // step's position inside that phase and overall, and its name.
    const PH_SHORT = {pipeline: 'Pipeline', duo: 'Duo', ise: 'ISE'};
    let stepTxt;
    if (p.running) {
      let idx = -1;
      for (let i = 0; i < p.steps.length; i++) {
        if (p.steps[i].status === 'running') { idx = i; break; }
      }
      const cur = idx >= 0 ? p.steps[idx] : null;
      const ph = cur ? (cur.phase || 'pipeline') : 'pipeline';
      const inPhase = p.steps.filter(z => (z.phase || 'pipeline') === ph);
      const posInPhase = cur ? inPhase.indexOf(cur) + 1 : 0;
      const bare = String(p.running).replace(/^(duo|ise):\\s*/, '').replace(/_/g, ' ');
      stepTxt = (PH_SHORT[ph] || ph) + ' ' + posInPhase + '/' + inPhase.length
              + ' · ' + bare + '  (' + (idx + 1) + '/' + p.total + ')';
    } else if (p.failed) {
      const bad = p.steps.filter(z => z.status === 'failed')[0];
      stepTxt = bad
        ? 'failed at ' + String(bad.name).replace(/_/g, ' ')
        : 'failed';
    } else if (p.done === p.total && p.total) {
      // "done" counts skipped rows, so a soft-failed step used to read as
      // "all N steps complete / 100%" over a real gap. Name the gap instead.
      const soft = p.steps.filter(z => z.soft).length;
      const skipped = p.steps.filter(z => z.status === 'skipped' && !z.soft).length;
      if (soft) {
        stepTxt = 'complete — ' + soft + ' degraded'
                + (skipped ? ', ' + skipped + ' skipped' : '');
      } else if (skipped) {
        stepTxt = 'complete — ' + skipped + ' skipped';
      } else {
        stepTxt = 'all ' + p.total + ' steps complete';
      }
    } else if (!p.done) {
      stepTxt = 'not started';
    } else {
      stepTxt = 'idle at ' + p.done + '/' + p.total;
    }

    const addons = p.run_addons ? ' <span style="color:#b39ddb">+' +
      escHtml(p.run_addons.toUpperCase().replace('DUOSCC', 'DUO-SCC').replace(',', ' +')) + '</span>' : '';

    // Same POD label as the full table: the AD-confirmed POD number on top and
    // the dashboard's own row id underneath. This view used to print the raw
    // pod_id ("POD-1") while the full table showed "POD-13 / ID:1" for the same
    // machine, so the two views disagreed about what a POD was called even
    // though pipeline-summary has returned pod_number all along and the column
    // sort (sumPodNum) was already ordering by it.
    // Falls back to pod_id when the number is not confirmed yet, because
    // detect_pod_number is a soft-fail step and may never fill it in.
    const podLabel = p.pod_number
      ? '<span style="color:#00bceb;font-weight:700">POD-'
        + escHtml(String(p.pod_number))
        + (p.pod_site ? '<span style="color:#6f8">&nbsp;' + escHtml(p.pod_site) + '</span>' : '')
        + '</span>' + addons
        + '<br><span style="color:#445566;font-size:10px;font-weight:400">ID:'
        + escHtml(p.pod_id.replace('POD-', '')) + '</span>'
      : escHtml(p.pod_id) + addons;
    // Session number under the label: it is what dCloud tickets are filed
    // against, so it has to be readable without switching to the full table.
    const sessLine = p.session_id
      ? '<br><span style="color:#8899aa;font-size:10px;font-weight:400"'
        + ' title="dCloud session">Session ' + escHtml(String(p.session_id)) + '</span>'
      : '';
    const dashLine = p.dash_fail
      ? '<br><span title="' + escHtml(p.dash_fail) + '" style="color:#fff;background:#c0392b;'
        + 'display:inline-block;white-space:normal;overflow:visible;line-height:1.25;margin-top:2px;'
        + 'font-size:9px;font-weight:700;border-radius:3px;padding:1px 3px;">'
        + '✕ DASHBOARD AUTOMATION FAILED</span>'
      : '';

    return `<div class="sum-row" onclick="showPipeline('${p.pod_id}')">`
      + '<div class="sum-pod">' + podLabel + sessLine + dashLine + '</div>'
      + '<div class="sum-dots">' + dots + '</div>'
      + '<div class="sum-step">' + escHtml(stepTxt) + '</div>'
      + '<div class="sum-pct" style="color:' + _sumPctColor(p) + '">' + pct + '%</div>'
      + '<div class="sum-meta">' + meta + '</div></div>';
  }).join('');

  // Sort header. Distinct icon ids from the table's: the table's <thead> is
  // still in the DOM while this view is showing, and duplicate element ids
  // would make getElementById return whichever came first.
  const _ic = (col) => sortField === col ? (sortDir === 'asc' ? '↑' : '↓') : '⇅';
  const _op = (col) => sortField === col ? '1' : '0.35';
  const hdr = '<div class="sum-row" style="background:#0d1b2e;font-size:11px;'
    + 'color:#8899aa;text-transform:uppercase;letter-spacing:.5px;cursor:default;">'
    + '<div class="sum-pod" data-sumcol="pod" style="cursor:pointer;user-select:none"'
    + ' title="Sort by POD number">POD <span id="sum-pod-sort-icon"'
    + ' style="opacity:' + _op('pod') + '">' + _ic('pod') + '</span>'
    + ' · <span data-sumcol="session" title="Sort by dCloud session number">Session'
    + ' <span style="opacity:' + _op('session') + '">' + _ic('session') + '</span></span></div>'
    + '<div class="sum-dots"></div>'
    + '<div class="sum-step" data-sumcol="status" style="cursor:pointer;user-select:none"'
    + ' title="Sort by status: done, then done-with-warnings, then running,'
    + ' then partial, then failed">Status <span id="sum-status-sort-icon"'
    + ' style="opacity:' + _op('status') + '">' + _ic('status') + '</span></div>'
    + '<div class="sum-pct"></div><div class="sum-meta"></div></div>';

  const full = hdr + html;
  if (host._sig !== full) { host.innerHTML = full; host._sig = full; }

  // Delegated once on the host, so re-rendering the list cannot pile up
  // duplicate listeners.
  if (!host.dataset.sortBound) {
    host.dataset.sortBound = '1';
    host.addEventListener('click', (ev) => {
      const el = ev.target.closest('[data-sumcol]');
      if (!el) return;
      ev.stopPropagation();
      const col = el.dataset.sumcol;
      if (sortField === col) sortDir = sortDir === 'asc' ? 'desc' : 'asc';
      else { sortField = col; sortDir = 'asc'; }
      updateSortHeaders();
      host._sig = null;            // force a redraw in the new order
      renderPodSummary();
    });
  }
  _wireSummaryTips();
}

function renderStats(pods) {
  const total = pods.length;
  const fullyReady  = pods.filter(p => isFullyReady(p)).length;
  const sdwanOk     = pods.filter(p => p.sdwan_online === 'yes').length;
  const duoOk       = pods.filter(p => p.duo_configured === 'yes').length;
  const iseOk       = pods.filter(p => p.ise_configured === 'yes').length;
  // Derive running/partial/pending from step data (p.status stays 'pending' during run)
  const running = pods.filter(p => PIPELINE_ORDER.some(k => p[k] === 'running')).length;
  const partial = pods.filter(p => !isFullyReady(p) && p.sdwan_online === 'yes').length;
  const pending = pods.filter(p => p.status === 'pending' && !PIPELINE_ORDER.some(k => p[k] === 'running') && p.sdwan_online !== 'yes').length;

  document.getElementById('summary').innerHTML =
    '<div class="stat-card green"><div class="num">' + fullyReady + '</div><div class="label">Fully Ready</div></div>' +
    '<div class="stat-card" style="border-left:3px solid #00e68a"><div class="num">' + sdwanOk + '</div><div class="label">SD-WAN Online</div></div>' +
    '<div class="stat-card" style="border-left:3px solid #b39ddb"><div class="num">' + duoOk + '</div><div class="label">Duo Configured</div></div>' +
    '<div class="stat-card" style="border-left:3px solid #ffb74d"><div class="num">' + iseOk + '</div><div class="label">ISE Integrated</div></div>' +
    '<div class="stat-card yellow"><div class="num">' + running + '</div><div class="label">Running</div></div>' +
    '<div class="stat-card" style="border-left:3px solid #02c8ff"><div class="num">' + partial + '</div><div class="label">Partial</div></div>' +
    '<div class="stat-card red"><div class="num">' + pending + '</div><div class="label">Pending</div></div>' +
    '<div class="stat-card"><div class="num">' + total + '</div><div class="label">Total</div></div>' +
    // Fault Lab lives in this row on purpose: a section of its own pushed the
    // dashboard past one screen. Clicking it opens the class panel overlay.
    '<div class="stat-card" id="faultlab-tile" onclick="openFaultLabClass()" title="Active Fault Lab faults. Click to inject or revert faults across PODs" ' +
      'style="border-left:3px solid #ffa502;cursor:pointer;"><div class="num" style="color:#ffa502;">' +
      (window._flActiveCount || 0) + '</div><div class="label">&#9888; Fault Lab</div></div>';
}

// Dot colour for the DUO / ISE columns. Three states, not two: a card that has
// never been run is grey, because showing it red is indistinguishable from a
// card that ran and failed — and these two cards sit outside the core pipeline,
// so "not run yet" is the normal state for most PODs.
// Degraded = the card carried on past a problem worth reporting: a stepped-over
// '[soft-fail]' skip, or a 'completed' step whose own text says WARN (e.g.
// duplicate must-have SGTs). Mirrors Python's _GREEN_BUT_WRONG. Shown ORANGE,
// so it is not mistaken for a hard failure (red) or "part-way" (amber).
const DEGRADED_ORANGE = '#ff8c1a';
function stepIsDegraded(st, res) {
  res = res || '';
  if (st === 'skipped')   return res.indexOf('[soft-fail]') === 0;
  if (st === 'completed') return /WARN|instance pending|NOT VERIFIED/.test(res);
  return false;
}

function cardDot(configured, failed, done, degraded, hardFailed) {
  if (configured === 'yes') return '#00e68a';   // every step completed
  if (degraded && !hardFailed) return DEGRADED_ORANGE;   // degraded, nothing actually failed
  if (failed)               return '#ff4757';   // ran and failed
  if (done > 0)             return '#ffa502';   // part-way through
  return '#445566';                             // never run
}

function cardTip(name, configured, failed, done, total, degraded, detail) {
  // Goes inside title="...": escape here, because the page's later escHtml
  // definition (the div/textContent one) does not escape quotes.
  const attr = s => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;')
                             .replace(/</g, '&lt;').replace(/>/g, '&gt;');
  if (configured === 'yes') return name + ' configured (' + done + '/' + total + ' steps)';
  if (degraded && detail)   return attr(name + ' degraded (' + degraded + ' step(s)) — ' + detail);
  if (degraded)             return name + ' degraded: ' + degraded + ' step(s) stepped over after failing';
  if (failed)               return name + ' failed (' + done + '/' + total + ' steps completed)';
  if (done > 0)             return name + ' partial: ' + done + '/' + total + ' steps';
  return name + ' not run';
}

function badge(val, yesLabel) {
  if (val === 'yes') return '<span class="badge pass">' + (yesLabel || 'Ready') + '</span>';
  if (val === 'no')  return '<span class="badge fail">FAIL</span>';
  if (val === 'waiting') return '<span class="badge running">Waiting</span>';
  return '<span class="badge pending">?</span>';
}

// Mirrors Python's SOFT_FAIL_STEPS in onboard.py — kept in sync manually
const SOFT_FAIL_STEPS = new Set([
  'detect_pod_number','controller_mode_enable','verify_online','redeploy_config_group',
  'verify_border_spine','verify_leaf1','verify_leaf2','connectivity_test',
  'route_verification','cdfmc_check','ad_time_sync','ad_verify','scc_reset_check','meraki_cleanup',
]);

function pipelineBadge(val, result, name) {
  if (val === 'completed') {
    // Soft-fail step that completed but has FAIL in result → show as warning
    if (SOFT_FAIL_STEPS.has(name) && result && result.includes('FAIL')) {
      return '<span class="badge warn">Warn</span>';
    }
    return '<span class="badge pass">Done</span>';
  }
  if (val === 'running')   return '<span class="badge running">Run</span>';
  if (val === 'failed')    return '<span class="badge fail">Fail</span>';
  if (val === 'skipped') {
    // A deliberate skip ("SD-WAN already online", "already completed") is
    // done, not a warning. Only flip to green when the result text actually
    // says so and isn't a stepped-over soft-fail (onboard.py's SOFT_FAIL_STEPS
    // path prefixes those "WARN:") — callers that don't pass a result string
    // keep the old amber Skip badge rather than being guessed at.
    if (result && result.indexOf('WARN:') !== 0) {
      return '<span class="badge pass">Done</span>';
    }
    return '<span class="badge skipped">Skip</span>';
  }
  return '<span class="badge pending">Pending</span>';
}

function pipelinePhase(p) {
  // Totals must follow the RUN TYPE. A POD launched as "+ Duo + ISE" is 38
  // steps (21 + 12 + 5); counting only PIPELINE_ORDER made such a run read
  // "21/21 done" while 17 steps were still outstanding.
  const phases = PIPELINE_ORDER;
  const addonTotal = p.addon_total || 0;
  const addonDone  = p.addon_done  || 0;
  const total = phases.length + addonTotal;
  let done = 0, skipped = 0;
  for (let i = 0; i < phases.length; i++) {
    const v = p[phases[i]];
    if (v === 'completed') done++;
    if (v === 'skipped')   { done++; skipped++; }
    if (v === 'running') return { pct: Math.round(done / total * 100), text: (i+1) + '/' + total + ' running', state: 'running', skipped };
    if (v === 'failed')  return { pct: Math.round(done / total * 100), text: (i+1) + '/' + total + ' failed',  state: 'failed',  skipped };
  }
  done += addonDone;
  const pct = Math.round(done / total * 100);
  if (p.addon_running) {
    return { pct, text: done + '/' + total + ' running', state: 'running', skipped };
  }
  if (done === total && skipped === 0) return { pct, text: total + '/' + total + ' done', state: 'done', skipped: 0 };
  if (done === total && skipped > 0)  return { pct, text: total + '/' + total + ' (' + skipped + ' warn)', state: 'warn', skipped };
  return { pct, text: (done + 1) + '/' + total + ' pending', state: 'pending', skipped };
}

// ── Sort state ───────────────────────────────────────────────────
// Default is POD, ascending, and NUMERIC. There used to be no default at all:
// sortPods returned the list untouched, which meant the API's own order,
// `ORDER BY pod_id` -- lexical -- so POD-1, POD-10, POD-17, POD-2.
let sortField = 'pod';      // 'pod' | 'session' | 'status'
let sortDir   = 'asc';      // 'asc' | 'desc'

function statusRank(p) {
  if (p.status !== 'ready') return 2;  // pending
  const hasSkipped = PIPELINE_ORDER.some(k => p[k] === 'skipped');
  if (hasSkipped) return 1;            // ready but warn
  return 0;                            // fully ready
}

function podNum(p) {
  const m = (p.pod_id || '').match(/(\\d+)$/);
  return m ? parseInt(m[1]) : 9999;
}

function sessionNum(p) {
  // Sort numerically, and keep blanks at the bottom either way rather than
  // letting an empty session sort as 0 and head the list.
  const m = String(p.session_id || '').match(/(\\d+)/);
  return m ? parseInt(m[1], 10) : Number.MAX_SAFE_INTEGER;
}

// Preflight badge next to the VPN dot.
//
// ALWAYS shows its age. A bare green tick would repeat the failure this whole
// check exists to catch: on 2026-09-10 the VPN dot was green and healthy for
// 43 minutes while AD1, ISE and Catalyst Center were all unreachable. A check
// is evidence about the moment it ran and nothing else, so a stale pass is
// drawn differently from a fresh one.
const PREFLIGHT_STALE_S = 15 * 60;

function preflightBadge(p) {
  const pf = p.preflight;
  if (!pf || pf.ok === null || pf.ok === undefined) {
    return '<span class="pf-badge" data-pod="' + p.pod_id + '" title="Lab pre-checks have not run for this POD. Click to check now."'
         + ' style="cursor:pointer;font-size:9px;color:#667788;border:1px solid #334455;border-radius:3px;padding:0 3px;margin-left:4px;">? not checked</span>';
  }
  const ageS = Math.max(0, Math.round(Date.now() / 1000 - (pf.at || 0)));
  const ageTxt = ageS < 90 ? ageS + 's'
               : ageS < 5400 ? Math.round(ageS / 60) + 'm'
               : Math.round(ageS / 3600) + 'h';
  const stale = ageS > PREFLIGHT_STALE_S;

  // The WORD is the label; the age appears only once it matters. A fresh pass
  // reads "passed" and nothing else, but a stale one shows its age and turns
  // amber, because a check is evidence about the moment it ran -- on
  // 2026-09-10 the VPN dot was green and healthy for 43 minutes while AD1, ISE
  // and Catalyst Center were all unreachable. The exact age is always in the
  // tooltip regardless.
  // Green means the lab is actually healthy -- NOT merely that the run is
  // allowed to start. Those are different questions, and showing the second as
  // a green "passed" is how POD-1 displayed a clean pre-check with three of its
  // six hosts unreachable. A degraded pass is amber and says how many are down,
  // because the run will start and then lose the steps that needed them.
  // Dashboard automation failure gets its own unmistakable label, shown even
  // when the run was overridden: the POD is unusable for students without it.
  if (pf.dash_fail) {
    return '<span class="pf-badge" data-pod="' + p.pod_id + '" title="' + escHtml(pf.dash_fail
         + ' · checked ' + ageTxt + ' ago · Click to re-check now.') + '"'
         + ' style="cursor:pointer;font-size:9px;font-weight:700;color:#fff;background:#c0392b;'
         + 'border:1px solid #ff4757;border-radius:3px;padding:0 4px;margin-left:4px;white-space:nowrap;">'
         + '✕ DASHBOARD AUTOMATION FAILED</span>';
  }
  const down = pf.degraded ? 'some hosts down' : '';
  const label = !pf.ok      ? '✕ failed'
              : pf.degraded ? '⚠ passed, degraded' + (stale ? ' · ' + ageTxt : '')
              : stale       ? '✓ passed · ' + ageTxt
                            : '✓ passed';
  const amber  = stale || pf.degraded;
  const color  = !pf.ok ? '#ff4757' : amber ? '#ffa502' : '#00e68a';
  const border = !pf.ok ? '#ff475755' : amber ? '#ffa50255' : '#00e68a55';
  const what   = (pf.phases || []).join('+') || 'lab';
  const tip = (!pf.ok ? 'Lab pre-checks FAILED'
              : pf.degraded ? 'Lab pre-checks passed but the lab is DEGRADED'
                            : 'Lab pre-checks passed')
            + ' (' + what + ') ' + ageTxt + ' ago'
            + (stale && pf.ok ? ' — old enough that the lab may have changed since' : '')
            + ' · ' + (pf.message || '') + ' · Click to re-check now.';
  return '<span class="pf-badge" data-pod="' + p.pod_id + '" title="' + escHtml(tip) + '"'
       + ' style="cursor:pointer;font-size:9px;color:' + color + ';border:1px solid ' + border
       + ';border-radius:3px;padding:0 3px;margin-left:4px;white-space:nowrap;">' + label + '</span>';
}

function sortPods(pods) {
  const dir = sortDir === 'desc' ? -1 : 1;
  const NO_SESSION = Number.MAX_SAFE_INTEGER;
  return [...pods].sort((a, b) => {
    let d;
    if (sortField === 'status') {
      d = statusRank(a) - statusRank(b);
    } else if (sortField === 'session') {
      const na = sessionNum(a), nb = sessionNum(b);
      // A POD with no session has MISSING data -- it is not a very large or a
      // very small session. Keep those at the bottom in BOTH directions,
      // outside the direction multiplier, rather than letting them lead the
      // list the moment you sort descending.
      if ((na === NO_SESSION) !== (nb === NO_SESSION)) {
        return na === NO_SESSION ? 1 : -1;
      }
      d = na - nb;
    } else {
      d = podNum(a) - podNum(b);
    }
    if (d !== 0) return d * dir;
    // Break every tie by POD number, ALWAYS ascending, so a status group reads
    // in POD order. Status sorting used to `return 0` here, which left equal
    // status PODs in the API's lexical order -- one of the two reasons status
    // sorting looked broken.
    return podNum(a) - podNum(b);
  });
}

function updateSortHeaders() {
  // Both views share sortField/sortDir, so switching between them keeps the
  // order you chose. The summary has no session data; sortSummary() falls back
  // to POD in that case.
  ['pod', 'session', 'status', 'sum-pod', 'sum-status'].forEach(id => {
    const icon = document.getElementById(id + '-sort-icon');
    if (!icon) return;
    const col = id.replace('sum-', '');
    const active = sortField === col;
    icon.textContent = active ? (sortDir === 'asc' ? '↑' : '↓') : '⇅';
    icon.style.opacity = active ? '1' : '0.35';
  });
}

const _rowCache = {};  // podId -> last rendered HTML string
const _stepCache = {};  // podId+stepName -> last rendered HTML string

function renderTable(pods) {
  // Apply current sort
  const sorted = sortPods([...pods]);
  const tbody = document.getElementById('pod-rows');

  // ── Diff-based update — only replace rows that actually changed ──────────
  // This prevents the entire table from flashing/jumping every 5s when
  // multiple pipelines are running simultaneously.

  // Build a set of pod_ids in the new data
  const newIds = sorted.map(p => p.pod_id);

  // Remove rows for pods no longer present
  Array.from(tbody.querySelectorAll('tr[data-pod-id]')).forEach(tr => {
    if (!newIds.includes(tr.dataset.podId)) {
      tr.remove();
      delete _rowCache[tr.dataset.podId];
    }
  });

  sorted.forEach((p, idx) => {
    const pipe = pipelinePhase(p);
    const serial = p.router_serial || '-';
    const barColor = pipe.state === 'done' ? '#00e68a'
                   : pipe.state === 'warn' ? '#ffa502'
                   : pipe.state === 'failed' ? '#ff4757'
                   : pipe.state === 'running' ? '#02c8ff' : '#334455';
    const badgeClass = pipe.state === 'done' ? 'pass'
                     : pipe.state === 'warn' ? 'warn'
                     : pipe.state === 'failed' ? 'fail'
                     : pipe.state === 'running' ? 'running' : 'pending';
    const miniBar = pipe.pct > 0 ? '<div class="progress-mini"><div class="progress-mini-fill" style="width:' + pipe.pct + '%;background:' + barColor + '"></div></div>' : '';
    const pipeLabel = miniBar + '<span class="badge ' + badgeClass + '">' + pipe.text + '</span>';
    const vpn = p.vpn_status || 'disconnected';
    const vpnColor = vpn === 'connected' ? '#00e68a' : vpn === 'connecting' ? '#ffa502' : '#ff4757';
    const readyAll = isFullyReady(p);
    const hasWarn  = hasSkippedSteps(p);
    const readyBadge = readyAll && p.scc_all_confirmed ? '<span class="badge pass">READY</span>'
      : readyAll && !p.scc_all_confirmed ? '<span class="badge warn" title="SCC checklist incomplete">READY*</span>'
      : hasWarn && p.sdwan_online === 'yes' ? '<span class="badge warn">WARN</span>'
      : p.sdwan_online === 'yes'            ? '<span class="badge running">Partial</span>'
      : '<span class="badge pending">Pending</span>';

    const newHtml = `<tr data-pod-id="${p.pod_id}">
      <td class="pod-id" onclick="showPipeline('${p.pod_id}')">
        ${p.pod_number ? '<span style="color:#00bceb;font-weight:700" title="' + (p.pod_site ? 'site ' + escHtml(p.pod_site) + p.pod_number + ' — pod_number is not unique across sites' : 'no site recorded') + '">POD-' + p.pod_number + (p.pod_site ? '<span style="color:#6f8">&nbsp;' + escHtml(p.pod_site) + '</span>' : '') + '</span><br><span style="color:#445566;font-size:10px">ID:' + p.pod_id.replace('POD-','') + '</span>' : p.pod_id}
      </td>
      <td><input type="text" value="${p.assigned_to||''}" placeholder="CCO ID" style="background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:3px 7px;width:100px;font-size:12px;" onchange="saveAssigned('${p.pod_id}', this.value)" /></td>
      <td style="font-size:11px;color:#667788">${p.session_id || ''}</td>
      <td>${readyBadge}</td>
      <td style="text-align:center;white-space:nowrap"><span style="color:${vpnColor};font-size:18px;line-height:1" title="${p.vpn_detail || ''}">&#x25cf;</span>${preflightBadge(p)}</td>
      <td style="font-size:11px;color:#667788">${serial}</td>
      <td class="device-col" style="font-size:18px;line-height:1;color:${p.sdwan_online === 'yes' ? '#00e68a' : '#ff4757'}">&#x25cf;</td>
      <td class="device-col" style="font-size:18px;line-height:1;color:${cardDot(p.duo_configured, p.duo_failed, p.duo_done)}" title="${cardTip(p.duo_card_name || 'Duo', p.duo_configured, p.duo_failed, p.duo_done, p.duo_total, 0)}">&#x25cf;</td>
      <td class="device-col" style="font-size:18px;line-height:1;color:${cardDot(p.ise_configured, p.ise_failed, p.ise_done, p.ise_degraded, p.ise_hard_failed)}" title="${cardTip('ISE', p.ise_configured, p.ise_failed, p.ise_done, p.ise_total, p.ise_degraded, p.ise_degraded_detail)}">&#x25cf;</td>
      <td style="font-size:11px;color:#667788;max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${p.scc_org||''}">${p.scc_org ? '<span style="color:#02c8ff">&#x25cf;</span> ' + (p.scc_org.match(/pseudoco-(\\d+)--/) ? p.scc_org.match(/pseudoco-(\\d+)--/)[1] : p.scc_org) : '<span style="color:#667788">—</span>'}</td>
      <td>${pipeLabel}</td>
      <td style="display:flex;gap:4px;flex-wrap:wrap;">
        <button class="btn-start" onclick="connectVpn('${p.pod_id}')">Connect VPN</button>
         <select class="run-mode" data-pod="${p.pod_id}" data-saved="${p.run_addons||''}" onchange="saveRunAddons(this)" title="What to run when you press Run Automation" style="background:#0a1628;border:1px solid #7c3aed;color:#b39ddb;border-radius:4px;padding:3px 5px;font-size:11px;">
           <option value=""${(p.run_addons||'')===''?' selected':''}>Pipeline only</option>
           <option value="duo"${(p.run_addons||'')==='duo'?' selected':''}>+ Duo</option>
           <option value="ise"${(p.run_addons||'')==='ise'?' selected':''}>+ ISE</option>
           <option value="duo,ise"${(p.run_addons||'')==='duo,ise'?' selected':''}>+ Duo + ISE</option>
           <option value="duoscc"${(p.run_addons||'')==='duoscc'?' selected':''}>+ DUO-SCC</option>
           <option value="duoscc,ise"${(p.run_addons||'')==='duoscc,ise'?' selected':''}>+ DUO-SCC + ISE</option>
         </select>
         <button class="btn-reconnect" onclick="runPod('${p.pod_id}')" style="background:#7c3aed;border-color:#7c3aed;color:#fff;">&#9654; Run Automation</button>
         <button class="btn-reconnect" onclick="resetPipeline('${p.pod_id}')" style="background:#b45309;border-color:#b45309;color:#fff;" title="Clear all pipeline steps and logs so the pipeline can be re-run">&#8635; Reset Pipeline</button>
         <button class="btn-reconnect" onclick="reconnectVpn('${p.pod_id}')">Reconnect VPN</button>
         <button class="btn-reconnect" onclick="disconnectVpn('${p.pod_id}')" style="color:#ff4757;border-color:#ff4757;">Disconnect VPN</button>
         <button class="btn-reconnect" onclick="deletePod('${p.pod_id}')" style="color:#ff4757;border-color:#ff4757;background:#2a0a0a;" title="Delete POD from DB">&#x1F5D1;</button>
      </td>
      <td class="notes" title="${(p.notes||'').replace(/"/g,'&quot;')}">${p.notes || '-'}</td>
    </tr>`;

    // Only update this row if its content changed (skip if identical to avoid DOM thrash)
    const existing = tbody.querySelector('tr[data-pod-id="' + p.pod_id + '"]');
    if (!existing) {
      // New row — insert at correct sorted position
      const refRow = tbody.querySelectorAll('tr[data-pod-id]')[idx];
      const tmp = document.createElement('tbody');
      tmp.innerHTML = newHtml;
      const newTr = tmp.firstElementChild;
      if (refRow) tbody.insertBefore(newTr, refRow);
      else tbody.appendChild(newTr);
      _rowCache[p.pod_id] = newHtml;
    } else if (_rowCache[p.pod_id] !== newHtml) {
      // Row changed — replace it unless the user is mid-TEXT-ENTRY in this row.
      //
      // This used to skip on ANY focus inside the row, which froze the row for
      // as long as the run-mode dropdown kept focus after a change — and it
      // keeps focus right after being changed. Selecting "+ Duo + ISE" saved
      // fine and pipelinePhase() computed 1/38, but the cell went on showing
      // 1/21 because this branch returned before the row was rebuilt, so the
      // addon steps looked like they had not loaded.
      //
      // A committed <select> needs no protection: its change event has already
      // fired and persisted. Only a caret in a text field is worth keeping.
      const active = document.activeElement;
      const typing = active && existing.contains(active) &&
                     (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA' ||
                      active.isContentEditable);
      if (typing) {
        return;
      }
      const tmp = document.createElement('tbody');
      tmp.innerHTML = newHtml;
      tbody.replaceChild(tmp.firstElementChild, existing);
      _rowCache[p.pod_id] = newHtml;
    }
    // else: identical — no DOM update needed
  });

  // Reconcile the run-mode selects against the server, independently of the
  // row-diff cache above. Two paths let the DOM drift from the DB, and both
  // ended with the dropdown still showing "+ Duo + ISE" while pods.run_addons
  // was empty: the focus guard above skips a row WITHOUT updating _rowCache, and
  // a POD reset clears run_addons server-side while the rendered row keeps the
  // old value. Re-picking the value already displayed fires no change event at
  // all, so there was no way to re-assert it — the selection looked correct,
  // nothing was ever POSTed, and the summary and full table kept showing only
  // the 21 pipeline steps.
  //
  // Skip a select the user is actively using, so this cannot yank a choice out
  // from under an open dropdown.
  pods.forEach(p => {
    const sel = tbody.querySelector('select.run-mode[data-pod="' + p.pod_id + '"]');
    if (!sel || sel === document.activeElement) return;
    const server = p.run_addons || '';
    if (sel.value !== server || (sel.dataset.saved || '') !== server) {
      sel.value = server;
      sel.dataset.saved = server;
    }
  });

  // Re-check on click. Bound here rather than inline so the quoting stays sane.
  tbody.querySelectorAll('.pf-badge').forEach(el => {
    if (el.dataset.bound) return;
    el.dataset.bound = '1';
    el.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      const pod = el.dataset.pod;
      el.textContent = '…';
      try {
        await fetch('/api/preflight/' + pod, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ phases: ['pipeline', 'duo', 'ise'] }),
        });
      } catch (e) { /* load() below will show whatever the server has */ }
      await load();
    });
  });

  // Put the rows in the sorted order.
  //
  // The loop above only ever REPLACES an existing row in place; it never moves
  // one. Sorted position was applied solely to rows being inserted for the
  // first time, so clicking a header re-sorted the array and re-rendered the
  // contents while every already-present row stayed exactly where it was. That
  // is the other half of why status sorting looked broken.
  //
  // Reorder only when the DOM order actually differs, and never while a caret
  // is in a field inside the table -- moving a node blurs it, and the Assigned
  // cell is a text input that is edited in place.
  const _wantOrder = sorted.map(p => p.pod_id).join(',');
  const _haveOrder = Array.from(tbody.querySelectorAll('tr[data-pod-id]'))
    .map(tr => tr.dataset.podId).join(',');
  if (_wantOrder !== _haveOrder) {
    const _a = document.activeElement;
    const _typing = _a && tbody.contains(_a) &&
                    (_a.tagName === 'INPUT' || _a.tagName === 'TEXTAREA' ||
                     _a.isContentEditable);
    if (!_typing) {
      sorted.forEach(p => {
        const tr = tbody.querySelector('tr[data-pod-id="' + p.pod_id + '"]');
        if (tr) tbody.appendChild(tr);   // appendChild MOVES an existing node
      });
    }
  }
}

// Persist the per-POD choice immediately. The table re-renders on a 5s poll and
// rebuilds each row from p.run_addons, so a selection left only in the DOM would
// silently revert under the user.
//
// Only writes when the value differs from what the server last sent (stamped on
// data-saved at render time). Chrome restores form-control values across
// location.reload(), which was observed re-saving a stale selection: the user
// changes the mode away, reloads, and the restored control writes the old value
// back. Comparing against the server's value makes any spurious event a no-op,
// whatever caused it.
async function saveRunAddons(sel) {
  const podId = sel.dataset.pod;
  if (sel.value === (sel.dataset.saved || '')) return;
  const addons = sel.value ? sel.value.split(',') : [];
  try {
    const resp = await fetch('/api/pods/' + podId + '/run-addons', {
      method: 'POST', headers: {'Content-Type':'application/json'},
      body: JSON.stringify({addons})
    });
    if (!resp.ok) {
      // A refusal (e.g. + Duo on a One Lab org) says why; show it, don't just revert.
      const err = await resp.json().catch(() => null);
      if (err && err.message) alert(err.message);
      throw new Error('HTTP ' + resp.status);
    }
    // Trust the server's echo rather than sel.value. The 5s poll can re-render
    // this row while the request is in flight, which detaches this element — so
    // stamping sel.value onto a detached node silently lost the save.
    const data = await resp.json().catch(() => null);
    const saved = (data && typeof data.run_addons === 'string') ? data.run_addons : sel.value;
    sel.dataset.saved = saved;
    delete _rowCache[podId];           // force the row to rebuild from server truth

    // Re-FETCH rather than hand-patching the cache.
    //
    // This used to set p.run_addons on the cached pod object and leave it there.
    // But the step total is not computed from run_addons in the browser — the
    // SERVER derives addon_total / duo_total / ise_total and sends them. Patching
    // one field left the cache internally inconsistent:
    //
    //     _lastPods[POD-5].run_addons  = "duo,ise"   (patched)
    //     _lastPods[POD-5].addon_total = 0           (stale)
    //     pipelinePhase() -> 21 + 0 -> "1/21"
    //
    // so switching modes updated the server correctly every time while the cell
    // sat frozen at 1/21. load() refetches /api/pods, replaces _lastPods wholesale
    // and re-renders, so every derived field moves together.
    await load();
    renderPodSummary();                // and the summary now, not in 5s
  } catch (e) {
    console.warn('could not save run mode', e);
    // Put the control back to what the server last confirmed, so a failed save
    // cannot leave the UI claiming a mode that was never persisted.
    sel.value = sel.dataset.saved || '';
  }
}

function addonTitle(a) { return a === 'duoscc' ? 'DUO-SCC' : a.toUpperCase(); }

function selectedAddons(podId) {
  const sel = document.querySelector('select.run-mode[data-pod="' + podId + '"]');
  const v = sel ? sel.value : '';
  return v ? v.split(',') : [];
}

async function runPod(podId) {
  const status = document.getElementById('docker-status');
  const addons = selectedAddons(podId);
  // Pipeline-only keeps the original endpoint untouched — the default path is
  // the one that runs most often and should not change behaviour.
  const label = addons.length ? ' + ' + addons.map(addonTitle).join(' + ') : '';
  status.textContent = 'Running automation' + label + ' for ' + podId + '...';
  const post = (skip) => addons.length
    ? fetch('/api/run-pod-full/' + podId, {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({addons, skip_preflight: !!skip}) })
    : fetch('/api/run-pod/' + podId + (skip ? '?skip_preflight=1' : ''), { method: 'POST' });

  let r = await post(false);
  let data = await r.json();

  // A failed pre-check is a reason to ask, not a wall. The lab may be mid-boot,
  // or the operator may know the unreachable host is one this run does not
  // need, so offer to proceed rather than simply refusing.
  if (r.status === 409 && data.preflight === 'blocked') {
    const go = confirm('Lab pre-check FAILED for ' + podId + ':\\n\\n'
      + (data.message || 'unknown')
      + '\\n\\nRun anyway? Steps that need those hosts will fail.');
    if (!go) {
      status.textContent = 'Cancelled — pre-check failed for ' + podId;
      setTimeout(() => status.textContent = '', 8000);
      return;
    }
    status.textContent = 'Running automation for ' + podId + ' (pre-check overridden)...';
    r = await post(true);
    data = await r.json();
  }
  status.textContent = data.message || 'Done';
  setTimeout(() => status.textContent = '', 8000);
  load();
  if (data.status === 'ok') {
    // Open the detail panel and start polling pipeline cards immediately
    await showPipeline(podId);
    if (!stepPollId || stepPollPod !== podId) {
      if (stepPollId) clearInterval(stepPollId);
      stepPollPod = podId;
      stepPollId = setInterval(() => loadSteps(podId), 5000);
    }
  }
}

async function deletePod(podId) {
  if (!confirm('Delete ' + podId + '?\\n\\nThis will stop its containers and remove it from the dashboard.')) return;
  const status = document.getElementById('docker-status');
  status.textContent = 'Stopping containers for ' + podId + '...';
  const r = await fetch('/api/delete-pod/' + podId, { method: 'POST' });
  const data = await r.json();
  if (data.status === 'ok') {
    status.textContent = podId + ' deleted';
    setTimeout(() => status.textContent = '', 4000);
    load();
  } else {
    status.textContent = '';
    alert('Error: ' + (data.message || 'Unknown error'));
    if (data.steps) console.log('delete-pod steps:', data.steps);
  }
  await load();
}

async function resetPipeline(podId) {
  if (!confirm('Reset pipeline for ' + podId + '? This clears all step statuses and logs so the pipeline can be re-run from scratch.')) return;
  const status = document.getElementById('docker-status');
  status.textContent = 'Resetting pipeline for ' + podId + '...';
  const r = await fetch('/api/reset-pipeline/' + podId, { method: 'POST' });
  const data = await r.json();
  status.textContent = data.message || 'Done';
  setTimeout(() => status.textContent = '', 5000);
  load();
  // Refresh the detail panel if it's open for this POD
  const detailEl = document.getElementById('detail-pod-id');
  if (detailEl && detailEl.dataset.podId === podId) {
    loadSteps(podId);
    loadLogs(podId);
  }
}

async function saveAssigned(podId, value) {
  await fetch('/api/pod-assigned/' + podId, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({assigned_to: value})
  });
}

// The toolbar mode selector is a BULK SETTER, not just an argument to the Run
// All button.
//
// It had no onchange handler at all — its value was read once, inside
// runAllPods(), and nowhere else. So choosing "+ Duo + ISE" there changed
// nothing: not the per-POD run_addons, not the row, not the summary. The summary
// kept showing 0/21 next to a dropdown reading "+ Duo + ISE", which is a
// straightforward contradiction and reads as the step counts being broken again.
// Its own tooltip says "What to run for every POD", so apply it to every POD.
async function applyRunAllMode(sel) {
  const v = sel.value;
  const addons = v ? v.split(',') : [];
  const pods = (window._lastPods || []).map(p => p.pod_id);
  if (!pods.length) return;
  try {
    const resps = await Promise.all(pods.map(pid =>
      fetch('/api/pods/' + pid + '/run-addons', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({addons})
      })));
    const refused = [];
    for (const r of resps) {
      if (!r.ok) {
        const err = await r.json().catch(() => null);
        refused.push((err && err.message) || ('HTTP ' + r.status));
      }
    }
    if (refused.length) alert('Not applied to ' + refused.length + ' POD(s): ' + refused.join(' | '));
    // Same reason as saveRunAddons: addon_total is computed server-side, so
    // refetch rather than patching the cache.
    pods.forEach(pid => { delete _rowCache[pid]; });
    await load();
    renderPodSummary();
  } catch (e) {
    console.warn('could not apply run mode to all PODs', e);
  }
}

async function runAllPods() {
  const status = document.getElementById('docker-status');
  const sel = document.getElementById('run-all-mode');
  const v = sel ? sel.value : '';
  const addons = v ? v.split(',') : [];

  // Pipeline-only keeps the original bulk endpoint untouched.
  if (!addons.length) {
    status.textContent = 'Pre-checking every POD, then starting the ones that pass...';
    const r = await fetch('/api/run-all', { method: 'POST' });
    const data = await r.json();
    status.textContent = data.message || 'Done';
    if ((data.blocked || []).length) {
      alert('Not started — pre-check FAILED on ' + data.blocked.length + ' POD(s): '
        + data.blocked.join(', ') + '\\n\\nHover the red badge on each row for the reason. '
        + 'Fix it (or start a POD individually to override), then re-run.');
    }
    setTimeout(() => status.textContent = '', 20000);
    load();
    return;
  }

  const label = addons.map(addonTitle).join(' + ');
  const pods = (window._lastPods || []).map(p => p.pod_id);
  if (!pods.length) { status.textContent = 'No PODs loaded'; return; }
  if (!confirm('Run the pipeline + ' + label + ' on ' + pods.length + ' POD(s)?\\n\\n'
      + 'Pipelines run in parallel. Duo runs on this Mac and is limited to 5 at a '
      + 'time, so the Duo phase queues — expect roughly ' + Math.ceil(pods.length / 5)
      + ' x 25 min for that part.')) return;

  status.textContent = 'Starting pipeline + ' + label + ' on ' + pods.length + ' POD(s)...';
  // Fire them all; the server queues the Duo phase itself.
  // A 409 here is a failed pre-check; it used to be dropped, so the status
  // claimed every POD had started.
  const res = await Promise.all(pods.map(id => fetch('/api/run-pod-full/' + id, {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({addons})
  }).then(async r => { let d = {}; try { d = await r.json(); } catch (e) {}
      return {id, blocked: r.status === 409 && d.preflight === 'blocked',
              refused: (r.status === 409 && d.preflight !== 'blocked') || r.status === 400 ? (d.message || 'refused') : ''}; })
    .catch(() => ({id, blocked: false, refused: ''}))));
  const blocked = res.filter(x => x.blocked).map(x => x.id);
  const refused = res.filter(x => x.refused);
  status.textContent = 'Started on ' + (pods.length - blocked.length - refused.length) + ' POD(s) — Duo queues 5 at a time'
    + (blocked.length ? ' · BLOCKED by pre-check: ' + blocked.join(', ') : '')
    + (refused.length ? ' · NOT STARTED: ' + refused.map(x => x.id).join(', ') : '');
  if (refused.length) {
    alert('Not started on ' + refused.length + ' POD(s):\\n\\n'
      + refused.map(x => x.id + ': ' + x.refused).join('\\n'));
  }
  if (blocked.length) {
    alert('Not started — pre-check FAILED on ' + blocked.length + ' POD(s): '
      + blocked.join(', ') + '\\n\\nHover the red badge on each row for the reason. '
      + 'Fix it (or start a POD individually to override), then re-run.');
  }
  setTimeout(() => status.textContent = '', 20000);
  load();
}

async function connectVpn(podId) {
  const status = document.getElementById('docker-status');
  status.textContent = 'Connecting VPN for ' + podId + '...';
  const r = await fetch('/api/vpn-connect-pod/' + podId, { method: 'POST' });
  const data = await r.json();
  status.textContent = data.output.slice(0, 200);
  setTimeout(() => { if (status.textContent === data.output.slice(0,200)) status.textContent = ''; }, 8000);
  load();
}

async function reconnectVpn(podId) {
  const status = document.getElementById('docker-status');
  status.textContent = 'Reconnecting VPN for ' + podId + '...';
  const r = await fetch('/api/vpn/connect/' + podId, { method: 'POST' });
  const data = await r.json();
  status.textContent = data.message || data.output || 'Done';
  setTimeout(() => status.textContent = '', 5000);
  load();
}

async function disconnectVpn(podId) {
  const status = document.getElementById('docker-status');
  status.textContent = 'Disconnecting VPN for ' + podId + '...';
  const r = await fetch('/api/vpn/disconnect/' + podId, { method: 'POST' });
  const data = await r.json();
  status.textContent = data.message || data.output || 'Done';
  setTimeout(() => status.textContent = '', 5000);
  load();
}

let timerInterval = null;
let stepPollId = null;
// Which POD stepPollId is polling for. The `if (!stepPollId)` guards below
// meant the FIRST POD to start a poller kept it forever: switching to another
// POD painted the new one, then the stale interval repainted the old one 5s
// later, and the detail view visibly flipped between PODs. Only shows up once
// two PODs are running at the same time.
let stepPollPod = null;

function elapsedStr(ms) {
  if (ms < 0) return '';
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  const sec = s % 60;
  const min = m % 60;
  if (h > 0) return `${h}h ${min}m ${sec}s`;
  if (m > 0) return `${m}m ${sec}s`;
  return `${sec}s`;
}

// Parse a timestamp written by the backend. TWO formats exist and BOTH are UTC:
//   duo_steps      "2026-08-30T12:38:57Z"   ISO, parses correctly everywhere
//   pipeline_steps "2026-08-28 12:59:38"    sqlite datetime('now') — UTC, but
//                                           with NO timezone marker
// new Date() on the second reads it as LOCAL time (Chrome) or returns Invalid
// Date (Safari). Locally that is a 5-hour error, so any "elapsed since start"
// was wrong by the UTC offset. Durations happened to survive because both ends
// skewed equally and cancelled.
// Returns null rather than NaN so callers can decide what to show.
function parseStamp(v) {
  if (!v) return null;
  const s = String(v).trim();
  let iso = null;
  if (/^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$/.test(s)) {
    iso = s;                                   // already ISO/UTC
  } else if (/^\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}:\\d{2}$/.test(s)) {
    iso = s.replace(' ', 'T') + 'Z';           // naive -> explicit UTC
  } else {
    return null;
  }
  const t = new Date(iso).getTime();
  return isNaN(t) ? null : t;
}

// ── Consistent elapsed / time-remaining chip for every card ─────────────────
// One implementation so the pipeline, Duo, ISE, SCC and addon-phase cards all
// report progress the same way. `rows` is any array of step records carrying
// status/started_at/completed_at; `phaseKey` selects the measured medians from
// window.STEP_SECS (pipeline | duo | ise | scc).
function cardTimeChip(rows, phaseKey) {
  const med = (window.STEP_SECS || {})[phaseKey] || {};
  const list = (rows || []).filter(Boolean);
  if (!list.length) return '';

  // Elapsed is the SUM of per-step durations, not first-start-to-last-finish.
  // A card that has been re-run over the course of a day would otherwise report
  // the whole wall-clock span including the idle gaps between runs — the ISE
  // card read "2h 11m" for about 11 minutes of actual work.
  let spent = 0;
  let running = false, anyStarted = false;
  let remain = 0;
  list.forEach(r => {
    const st = r.status || '';
    const nm = r.name || r.step_name || '';
    if (st === 'running') running = true;
    const s0 = parseStamp(r.started_at);
    const e0 = parseStamp(r.completed_at);
    if (s0 !== null) anyStarted = true;
    if (s0 !== null && e0 !== null && e0 >= s0) spent += (e0 - s0);
    else if (s0 !== null && st === 'running') spent += Math.max(0, Date.now() - s0);
    if (st === 'running') {
      // Credit the time this step has already burned, the way the Duo card
      // did before this was shared — otherwise a step half-way through still
      // contributes its whole median and the estimate never falls.
      const est = med[nm] || 0;
      const rs = parseStamp(r.started_at);
      remain += Math.max(0, est - (rs ? Math.round((Date.now() - rs) / 1000) : 0));
    } else if (st !== 'completed' && st !== 'skipped' && st !== 'failed') {
      remain += (med[nm] || 0);
    }
  });

  const totalEst = Object.keys(med).length
    ? list.reduce((a, r) => a + (med[r.name || r.step_name] || 0), 0) : 0;

  if (!anyStarted) {
    return totalEst
      ? ' <span class="card-time">&#9201; ~' + elapsedStr(totalEst * 1000) + ' est</span>'
      : '';
  }

  const elapsed = Math.max(0, spent);

  let txt = '&#9201; ' + elapsedStr(elapsed) + ' elapsed';
  if (running && remain > 0) txt += ' &middot; ~' + elapsedStr(remain * 1000) + ' left';
  else if (!running && remain > 0) txt += ' &middot; paused';
  else if (!running) txt = '&#9201; ' + elapsedStr(elapsed) + ' total';
  const cls = running ? 'card-time card-time-run' : 'card-time';
  return ' <span class="' + cls + '">' + txt + '</span>';
}

function updateTimer(startTime) {
  const el = document.getElementById('elapsed-timer');
  if (!startTime) { el.innerHTML = ''; return; }
  const t0 = parseStamp(startTime);
  if (t0 === null) { el.innerHTML = ''; return; }
  const diff = Date.now() - t0;
  el.innerHTML = `<span class="timer-label">elapsed</span>${elapsedStr(diff)}`;
}

// Step results are arbitrary text from Python — tracebacks and reprs contain
// things like <HTTPConnection(host='...') at 0x124218ad0>. Injected raw, the
// browser reads that as an unknown tag, and a mid-tag truncation swallows
// every card rendered after it. Escape before interpolating.
function escHtml(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function formatDur(start, end) {
  if (!start) return '';
  const s = parseStamp(start);
  if (s === null) return '';
  const e = end ? parseStamp(end) : Date.now();
  if (e === null) return '';
  return elapsedStr(e - s);
}

async function showPipeline(podId) {
  // Kill any pollers that were running for a previously-open POD so their
  // async callbacks cannot write stale data into this panel after the switch.
  if (window._sdaPoller)    { clearInterval(window._sdaPoller);    window._sdaPoller    = null; }
  if (window._sdaCatcPoll)  { clearInterval(window._sdaCatcPoll);  window._sdaCatcPoll  = null; }
  if (window._fabricPoller) { clearInterval(window._fabricPoller); window._fabricPoller = null; }
  if (window._cfPoller)     { clearInterval(window._cfPoller);     window._cfPoller     = null; }
  if (window._duoPoller)    { clearInterval(window._duoPoller);    window._duoPoller    = null; }
  if (window._catcPoll)     { clearInterval(window._catcPoll);     window._catcPoll     = null; }
  if (window._switchRecheckPoller) { clearTimeout(window._switchRecheckPoller); window._switchRecheckPoller = null; }
  // Reset CatC tile so it re-initialises for the new POD
  const _ct = document.getElementById('catc-tile-container');
  if (_ct) { _ct._initialized = false; _ct._podId = null; }
  // Clear the SDA grid so it doesn't flash old-POD data before loadSdaStatus fires
  const _sg = document.getElementById('sda-grid');
  if (_sg) { _sg.innerHTML = '<div style="color:#667788;font-size:13px;">Loading...</div>'; _sg._lastHtml = null; _sg._lastPodId = null; }
  const _cg = document.getElementById('cloudfabric-grid');
  if (_cg) { _cg.innerHTML = '<div style="color:#667788;font-size:13px;">Loading...</div>'; _cg._lastHtml = null; _cg._lastPodId = null; }
  // Fault Lab: force a fresh shell (targets, selects) for the new POD
  if (window._flPoller) { clearInterval(window._flPoller); window._flPoller = null; }
  const _fp = document.getElementById('faultlab-panel');
  if (_fp) { _fp._podId = null; _fp.innerHTML = '<div style="color:#667788;font-size:13px;">Loading...</div>'; }

  const panel = document.getElementById('detail-panel');
  const podData = window._lastPods ? window._lastPods.find(p => p.pod_id === podId) : null;
  const podLabel = (podData && podData.pod_number)
    ? 'POD-' + podData.pod_number + ' (ID:' + podData.pod_id.replace('POD-','') + ')'
    : podId;
  const el = document.getElementById('detail-pod-id');
  el.textContent = podLabel;
  el.dataset.podId = podId;  // always store the real pod_id separately
  panel.style.display = 'block';

   loadSteps(podId);
   loadLogs(podId);
   loadSwitches(podId);
   loadCdfmc(podId);
   loadAd(podId);
   loadUpgrade(podId);
   loadSccChecklist(podId);
   loadFabricStatus(podId);
   loadBaseConfig(podId);

  // Elapsed timer is managed by loadSteps based on running state
  if (timerInterval) { clearInterval(timerInterval); timerInterval = null; }
}

// Render the optional Duo / ISE phases beneath the pipeline grid.
//
// Deliberately a separate section rather than extra entries in PIPELINE_ORDER.
// The pipeline grid diff-updates cards by index to stop them flashing on every
// 5s poll, and threading two variable-length phases through that is a good way
// to reintroduce the flashing it exists to prevent. This also keeps the
// pipeline progress bar meaning "the core pipeline", which is what the Ready
// column is judged on for PODs that never asked for the extra cards.
async function renderAddonPhases(podId) {
  const host = document.getElementById('addon-phases');
  if (!host) return;
  let data;
  try {
    data = await (await fetch('/api/pipeline-full/' + podId)).json();
  } catch (e) { host.innerHTML = ''; return; }

  // This is not awaited by loadSteps, so a response for a POD the user has since
  // navigated away from can land late and paint stale phases over the current
  // one. The grid records which POD it is showing — bail if that moved on.
  const grid = document.getElementById('pipeline-grid');
  if (grid && grid._podId && grid._podId !== podId) return;

  const extra = (data.phases || []).filter(ph => ph.key !== 'pipeline');
  if (!extra.length) {
    if (host.innerHTML !== '') { host.innerHTML = ''; host._sig = ''; }
    return;   // pipeline-only POD
  }

  const built = extra.map(ph => {
    const byName = {};
    (ph.steps || []).forEach(s => { byName[s.step_name] = s; });
    const order = (ph.order && ph.order.length) ? ph.order : (ph.steps || []).map(s => s.step_name);
    const done = order.filter(n => {
      const st = byName[n] && byName[n].status;
      return st === 'completed' || st === 'skipped';
    }).length;

    const cards = order.map((name, i) => {
      const st = byName[name] ? byName[name].status : 'pending';
      const res = (byName[name] && byName[name].result) ? byName[name].result : '';
      const label = (ph.labels && ph.labels[name]) ? ph.labels[name] : name.replace(/_/g, ' ');
      // A "skipped" row carrying [soft-fail] is a stepped-over failure, not a
      // deliberate skip — colour it as the degradation it is.
      const degraded = stepIsDegraded(st, res);
      const border = degraded ? 'border-left:3px solid ' + DEGRADED_ORANGE + ';'
                   : st === 'skipped' ? 'border-left:3px solid #ffa502;'
                   : st === 'failed'  ? 'border-left:3px solid #ff4757;' : '';
      const dur = formatDur(byName[name] && byName[name].started_at,
                            byName[name] && byName[name].completed_at);
      return '<div class="step-card" style="' + border + '">'
        + '<div class="step-num">' + ph.title + ' ' + (i + 1) + '/' + order.length + '</div>'
        + '<div class="step-name">' + escHtml(label) + '</div>'
        + (degraded ? '<span class="badge degraded">Degraded</span>' : pipelineBadge(st, res, name))
        + '<div class="step-result">' + escHtml(res.slice(0, 60)) + '</div>'
        + (dur ? '<div class="step-dur">' + dur + '</div>' : '')
        + '</div>';
    }).join('');

    const _phRows = order.map(n => Object.assign({name: n}, byName[n] || {}));
    return '<div style="margin-top:14px;">'
      + '<div style="font-size:12px;color:#02c8ff;font-weight:600;padding:4px 0;">'
      + escHtml(ph.title) + ' &mdash; ' + done + '/' + order.length
      + cardTimeChip(_phRows, ph.key) + '</div>'
      + '<div class="pipeline-grid">' + cards + '</div></div>';
  }).join('');

  // Only touch the DOM when the content actually changed. This runs on the 5s
  // poll, and an unconditional innerHTML assignment tore the whole section down
  // and rebuilt it every cycle — the section sits below the pipeline grid, so
  // the page height changed each time and the view visibly jumped. The pipeline
  // grid diff-updates its cards for exactly this reason; this was bypassing it.
  if (host._sig !== built) {
    host.innerHTML = built;
    host._sig = built;
  }
}

async function loadSteps(podId) {
  const r = await fetch('/api/pipeline/' + podId);
  const steps = await r.json();

  const total = PIPELINE_ORDER.length;
  const done    = steps.filter(s => s.status === 'completed' || s.status === 'skipped').length;
  const skipped = steps.filter(s => s.status === 'skipped').length;
  const running = steps.some(s => s.status === 'running');
  const SOFT_FAIL = SOFT_FAIL_STEPS;
  const hardFailed = steps.some(s => s.status === 'failed' && !SOFT_FAIL.has(s.step_name));
  const softFailed = steps.some(s => s.status === 'failed' && SOFT_FAIL.has(s.step_name));
  const allAccountedFor = steps.length > 0 && steps.every(s => s.status === 'completed' || s.status === 'skipped' || s.status === 'failed');
  const pct = Math.min(100, Math.round(done / total * 100));

  const firstStep = steps.length > 0 ? steps[0].started_at : null;
  // Only show elapsed timer while pipeline is actively running
  if (running) {
    updateTimer(firstStep);
    if (!timerInterval) {
      timerInterval = setInterval(() => updateTimer(firstStep), 1000);
    }
  } else {
    const el = document.getElementById('elapsed-timer');
    if (el) el.innerHTML = '';
    if (timerInterval) { clearInterval(timerInterval); timerInterval = null; }
  }

  // Progress bar
  const fill = document.getElementById('progress-bar-fill');
  const txt  = document.getElementById('progress-text');
  const lbl  = document.getElementById('progress-label-text');
  const barColor = hardFailed ? '#ff4757' : (softFailed && allAccountedFor && !running) ? '#ffa502' : running ? '#02c8ff' : done === total ? '#00e68a' : '#667788';
  if (fill) { fill.style.width = pct + '%'; fill.style.background = barColor; }
  if (txt)  txt.textContent = pct + '% (' + done + '/' + total + (skipped ? ', ' + skipped + ' warn' : '') + ')';
  // Overall time remaining, summed from measured medians for the steps that
  // have not finished. Only shown while running — a static estimate on an
  // idle card is noise.
  let remainSecs = 0;
  const tmap = (window.STEP_SECS || {}).pipeline || {};
  const stMap = {};
  steps.forEach(x => { stMap[x.step_name] = x.status; });
  PIPELINE_ORDER.forEach(k => {
    const st = stMap[k];
    if (st === 'running' || st === undefined || st === '' || st === 'pending') {
      remainSecs += (tmap[k] || 0);
    }
  });
  const remainTxt = (running && remainSecs > 0)
    ? ' \u2022 ~' + duoEta(remainSecs) + ' left' : '';
  if (lbl)  lbl.textContent = (hardFailed ? 'Failed at ' + done + '/' + total
                             : (softFailed && allAccountedFor && !running) ? 'Complete — check warnings'
                             : skipped > 0 && done === total ? 'Done with ' + skipped + ' warning(s)'
                             : running ? 'Running — ' + done + '/' + total
                             : done === total ? 'Complete!' : 'Pending — ' + done + '/' + total)
                             + remainTxt;

  // Estimated duration for controller_mode_enable (router reboot into SD-WAN mode)
  // Based on observed run 2026-05-20: 534s. Round up to 540s for comfort.
  const CTRL_MODE_EST_SECS = 540;

  renderAddonPhases(podId);   // no await — must not delay the pipeline grid

  const grid = document.getElementById('pipeline-grid');
  const switchingPod = grid._podId !== podId;

  // If switching to a different POD, replace all at once (no diff cascade)
  // If same POD, diff-update only changed cards to avoid flashing
  if (switchingPod) {
    grid.innerHTML = PIPELINE_ORDER.map((name, i) => {
      const step = steps.find(s => s.step_name === name);
      const st = step ? step.status : 'pending';
      const result = step && step.result ? step.result.slice(0, 60) : '';
      const idx = i + 1;
      const label = name.replace(/_/g, ' ');
      const duration = formatDur(step?.started_at, step?.completed_at);
      const durHtml = duration ? '<div class="step-dur">' + duration + '</div>' : '';
      const cardBorder = st === 'skipped' || (SOFT_FAIL_STEPS.has(name) && st === 'completed' && result && result.includes('FAIL')) ? 'border-left:3px solid #ffa502;' : st === 'failed' ? 'border-left:3px solid #ff4757;' : '';
      let rebootHtml = '';
      if (name === 'controller_mode_enable' && st === 'running' && step?.started_at) {
        const elapsedSec = Math.floor((Date.now() - (parseStamp(step.started_at) ?? Date.now())) / 1000);
        const pct = Math.min(99, Math.round(elapsedSec / CTRL_MODE_EST_SECS * 100));
        const remaining = Math.max(0, CTRL_MODE_EST_SECS - elapsedSec);
        const remStr = remaining > 0 ? '~' + Math.ceil(remaining / 60) + 'm remaining' : 'any moment now...';
        const elStr = elapsedSec >= 60 ? Math.floor(elapsedSec/60) + 'm ' + (elapsedSec%60) + 's elapsed' : elapsedSec + 's elapsed';
        rebootHtml = '<div class="step-dur" style="color:#ffa502">' + elStr + '</div>' +
          '<div class="step-reboot-bar-bg"><div class="step-reboot-bar-fill" style="width:' + pct + '%"></div></div>' +
          '<div class="step-reboot-eta">' + pct + '% &mdash; ' + remStr + '</div>';
      }
      return '<div class="step-card" style="' + cardBorder + '">' +
        '<div class="step-num">Phase ' + idx + '/' + total + '</div>' +
        '<div class="step-name">' + label + '</div>' +
        pipelineBadge(st, step?.result || '', name) +
        '<div class="step-result">' + escHtml(result) + '</div>' +
        durHtml + rebootHtml +
        '<span class="started-at" data-time="' + (step?.started_at || '') + '" style="display:none"></span>' +
        '</div>';
    }).join('');
    grid._podId = podId;
    // Clear step cache for old POD — stale keys would block updates on next view
    Object.keys(_stepCache).forEach(k => { if (!k.startsWith(podId + '|')) delete _stepCache[k]; });
  } else {
    // Same POD — diff-update only cards that changed to avoid flashing
    PIPELINE_ORDER.forEach((name, i) => {
      const step = steps.find(s => s.step_name === name);
      const st = step ? step.status : 'pending';
      const result = step && step.result ? step.result.slice(0, 60) : '';
      const idx = i + 1;
      const label = name.replace(/_/g, ' ');
      const duration = formatDur(step?.started_at, step?.completed_at);
      const durHtml = duration ? '<div class="step-dur">' + duration + '</div>' : '';
      const cardBorder = st === 'skipped' || (SOFT_FAIL_STEPS.has(name) && st === 'completed' && result && result.includes('FAIL')) ? 'border-left:3px solid #ffa502;' : st === 'failed' ? 'border-left:3px solid #ff4757;' : '';
      let rebootHtml = '';
      if (name === 'controller_mode_enable' && st === 'running' && step?.started_at) {
        const elapsedSec = Math.floor((Date.now() - (parseStamp(step.started_at) ?? Date.now())) / 1000);
        const pct = Math.min(99, Math.round(elapsedSec / CTRL_MODE_EST_SECS * 100));
        const remaining = Math.max(0, CTRL_MODE_EST_SECS - elapsedSec);
        const remStr = remaining > 0 ? '~' + Math.ceil(remaining / 60) + 'm remaining' : 'any moment now...';
        const elStr = elapsedSec >= 60 ? Math.floor(elapsedSec/60) + 'm ' + (elapsedSec%60) + 's elapsed' : elapsedSec + 's elapsed';
        rebootHtml = '<div class="step-dur" style="color:#ffa502">' + elStr + '</div>' +
          '<div class="step-reboot-bar-bg"><div class="step-reboot-bar-fill" style="width:' + pct + '%"></div></div>' +
          '<div class="step-reboot-eta">' + pct + '% &mdash; ' + remStr + '</div>';
      }
      const newCardHtml = '<div class="step-card" style="' + cardBorder + '">' +
        '<div class="step-num">Phase ' + idx + '/' + total + '</div>' +
        '<div class="step-name">' + label + '</div>' +
        pipelineBadge(st, step?.result || '', name) +
        '<div class="step-result">' + escHtml(result) + '</div>' +
        durHtml + rebootHtml +
        '<span class="started-at" data-time="' + (step?.started_at || '') + '" style="display:none"></span>' +
        '</div>';
      const cacheKey = podId + '|' + name;
      const existing = grid.children[i];
      if (!existing) {
        const tmp = document.createElement('div');
        tmp.innerHTML = newCardHtml;
        grid.appendChild(tmp.firstElementChild);
        _stepCache[cacheKey] = newCardHtml;
      } else if (_stepCache[cacheKey] !== newCardHtml) {
        const tmp = document.createElement('div');
        tmp.innerHTML = newCardHtml;
        grid.replaceChild(tmp.firstElementChild, existing);
        _stepCache[cacheKey] = newCardHtml;
      }
      // else: identical — no DOM update needed
    });
  }

  // Auto-poll steps while pipeline is running (keeps countdown live on any tab)
  if (running) {
    if (!stepPollId || stepPollPod !== podId) {
      if (stepPollId) clearInterval(stepPollId);
      stepPollPod = podId;
      stepPollId = setInterval(() => loadSteps(podId), 5000);
    }
  } else {
    if (stepPollId) { clearInterval(stepPollId); stepPollId = null; stepPollPod = null; }
  }
}

let logPollId = null;

async function loadLogs(podId) {
  if (logPollId) clearInterval(logPollId);

  const box = document.getElementById('log-box');
  const r = await fetch('/api/logs/' + podId);
  const logs = await r.json();
  box.innerHTML = logs.map(l => {
    const cls = l.log_line.includes('FAILED') || l.log_line.includes('ERROR') ? 'err'
              : l.log_line.includes('OK') ? 'ok'
              : l.log_line.includes('Running') || l.log_line.includes('Starting') ? 'info'
              : '';
    return `<div class="log-line ${cls}"><span class="log-time">${l.timestamp || ''}</span>${escHtml(l.log_line)}</div>`;
  }).join('') || '<div class="log-line">No logs yet</div>';
  box.scrollTop = box.scrollHeight;

  logPollId = setInterval(() => loadLogs(podId), 2000);
}

function roleClass(name) {
  if (name.includes('Border')) return 'border';
  if (name.includes('Leaf')) return 'leaf';
  if (name.includes('Catalyst')) return 'cc';
  if (name === 'Switch Connectivity') return 'cc';
  if (name.includes('CEDGE') || name.includes('Route')) return 'cedge';
  return '';
}

async function loadSwitches(podId) {
  const r = await fetch('/api/switches/' + podId);
  const data = await r.json();
  const grid = document.getElementById('switch-grid');

  if (!data || data.length === 0) {
    grid.innerHTML = '<div class="switch-grid-empty">No switch data for this POD</div>';
    return;
  }

  const hasFail = data.some(sw => (sw.checks || []).some(c => c.status === 'fail'));
  const allPass = data.every(sw => (sw.checks || []).every(c => c.status === 'pass'));

  const recheckBtn = `<button class="btn-reconnect" onclick="recheckSwitches('${podId}')" style="${hasFail ? 'background:#ff4757;border-color:#ff4757;color:#fff' : 'background:#1a2d4a;border-color:#667788;color:#8899aa'};">&#x21bb; Re-check</button>`;

  const totalChecks = data.reduce((s, sw) => s + (sw.checks || []).length, 0);
  const totalPass = data.reduce((s, sw) => s + (sw.passed || 0), 0);
  const totalFail = data.reduce((s, sw) => s + (sw.failed || 0), 0);
  const pct = totalChecks > 0 ? Math.round(totalPass / totalChecks * 100) : 0;

  const summaryHtml = `
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px;flex-wrap:wrap;">
      <div style="font-size:13px;font-weight:600;color:${allPass ? '#00e68a' : hasFail ? '#ff4757' : '#8899aa'}">
        ${allPass ? '✓ All passed' : hasFail ? ('✗ ' + totalFail + ' fail') : '— pending'}
      </div>
      <div style="flex:1;min-width:80px;">
        <div style="background:#1a2d4a;border-radius:3px;height:6px;overflow:hidden;">
          <div style="height:100%;width:${pct}%;background:${allPass ? '#00e68a' : hasFail ? '#ff4757' : '#445566'};border-radius:3px;transition:width 0.5s;"></div>
        </div>
      </div>
      <div style="font-size:11px;color:#667788;white-space:nowrap;">${totalPass}/${totalChecks}</div>
      ${recheckBtn}
    </div>`;

  grid.innerHTML = summaryHtml + data.map(sw => {
    const hasAnyFail = (sw.checks || []).some(c => c.status === 'fail');
    const allDevicePass = (sw.checks || []).every(c => c.status === 'pass');
    const devicePct = sw.total > 0 ? Math.round((sw.passed || 0) / sw.total * 100) : 0;
    const barColor = allDevicePass ? '#00e68a' : hasAnyFail ? '#ff4757' : '#445566';

    const checksHtml = (sw.checks || []).map(c => {
      const icon = c.status === 'pass' ? '✓' : c.status === 'fail' ? '✗' : '○';
      const iconColor = c.status === 'pass' ? '#00e68a' : c.status === 'fail' ? '#ff4757' : '#445566';
      return `<div class="switch-check">
        <span class="check-label"><span class="check-icon" style="color:${iconColor}">${icon}</span>${escHtml(c.label)}</span>
        <span class="check-result ${c.status === 'pass' ? 'check-pass' : c.status === 'fail' ? 'check-fail' : 'check-na'}">${escHtml(c.result)}</span>
      </div>`;
    }).join('');

    const roleLabel = sw.name === 'Catalyst Center' ? 'CC'
      : sw.name === 'Switch Connectivity' ? 'TEST'
      : (sw.name.includes('CEDGE') || sw.name.includes('Route')) ? 'CEDGE'
      : sw.name.includes('Border') ? 'Spine' : 'Leaf';

    const isRouteCard = sw.host === 'route_verification';
    const warnBadge = sw.step_status === 'completed' && sw.failed === 0 && sw.reloaded === 'yes'
      ? '<span class="badge warn" style="margin-left:8px">RELOADED</span>' : '';
    const manualRebootBtn = isRouteCard
      ? '<button class="btn-reconnect" id="route-test-btn-' + escHtml(podId) + '" '
          + 'style="margin-left:auto;font-size:10px;padding:2px 8px;" '
          + 'title="Reboot CEDGE and re-verify VRF 10 routes">Manual Reboot / Re-test</button>'
      : '';

    // Raw route table block — only shown on the CEDGE card when output is available
    let rawRoutesHtml = '';
    if (isRouteCard) {
      if (sw.raw_routes) {
        rawRoutesHtml = '<div style="margin-top:10px;font-size:10px;color:#7899aa;font-family:monospace;margin-bottom:4px;">show ip route vrf 10</div>'
          + '<pre style="margin:0;padding:10px;background:#0a1520;border:1px solid #1a2d4a;'
          + 'border-radius:4px;font-size:10px;color:#c8d8e8;white-space:pre-wrap;word-break:break-all;'
          + 'overflow-y:visible;">'
          + escHtml(sw.raw_routes)
          + '</pre>';
      } else if (sw.step_status === 'completed' || sw.step_status === 'failed') {
        // Route check ran but SSH to HQ CEDGE failed — show the raw result string as error
        const errText = (sw.checks || []).map(c => c.result).find(r => r && r !== 'pending' && r !== 'checking...') || 'SSH to HQ CEDGE failed — no route table captured';
        rawRoutesHtml = '<div style="margin-top:10px;padding:8px 10px;background:#1a0a0a;border:1px solid #3d0000;'
          + 'border-radius:4px;font-size:10px;color:#ff6b6b;">'
          + '⚠ show ip route vrf 10 unavailable — ' + escHtml(errText)
          + '</div>';
      }
    }

    const cardExtraClass = isRouteCard ? ' cedge-full' : '';
    return '<div class="switch-card' + cardExtraClass + ' ' + (allDevicePass ? 'pass' : hasAnyFail ? 'fail' : sw.step_status === 'skipped' ? 'warn' : '') + '">' +
      '<div class="switch-card-title">' +
        '<span class="role-tag ' + roleClass(sw.name) + '">' + roleLabel + '</span>' +
        '<span class="device-name"' + (sw.ip ? ' data-pod-id="' + escHtml(podId) + '" data-ip="' + escHtml(sw.ip) + '"' : '') + ' title="' + (sw.ip ? 'Click to open SSH terminal' : '') + '">' + escHtml(sw.name) + '</span>' +
        '<span class="device-model">' + escHtml(sw.model || '') + '</span>' +
        (sw.step_status === 'running' ? '<span class="badge" style="margin-left:auto;background:#02c8ff22;color:#02c8ff;border:1px solid #02c8ff55;">⟳ checking</span>' : '') +
        (sw.step_status === 'skipped' ? '<span class="badge warn" style="margin-left:auto">WARN</span>' : '') +
        warnBadge + manualRebootBtn +
      '</div>' +
      // Print the reason the SERVER derived from the actual result. This line
      // used to hardcode "switch unreachable during pipeline" for any skipped
      // status, so a switch that answered every check and merely failed a
      // version expectation was reported as unreachable.
      (sw.step_status === 'skipped' && sw.note ? '<div style="font-size:11px;color:#ffa502;margin-bottom:6px;">⚠ ' + escHtml(sw.note) + '</div>' : '') +
      '<div class="switch-bar"><div class="switch-bar-fill" style="width:' + devicePct + '%;background:' + barColor + '"></div></div>' +
      checksHtml +
      rawRoutesHtml +
      '</div>';
  }).join('');

  // Attach click handlers after innerHTML set (avoids inline onclick double-quote quoting issues)
  grid.querySelectorAll('.device-name[data-ip]').forEach(el => {
    el.addEventListener('click', () => openTerminal(el.dataset.podId, el.dataset.ip));
  });

  // Wire Manual Reboot / Re-test button for route verification card
  const testBtn = document.getElementById('route-test-btn-' + podId);
  if (testBtn) {
    testBtn.addEventListener('click', async () => {
      testBtn.disabled = true;
      testBtn.textContent = 'Rebooting...';
      try {
        const resp = await fetch('/api/routes/manual-retest/' + podId, { method: 'POST' });
        const j = await resp.json();
        if (j.status !== 'started') {
          alert('Manual reboot error: ' + (j.message || JSON.stringify(j)));
          testBtn.disabled = false; testBtn.textContent = 'Manual Reboot / Re-test'; return;
        }
      } catch(e) {
        alert('Manual reboot request failed: ' + e);
        testBtn.disabled = false; testBtn.textContent = 'Manual Reboot / Re-test'; return;
      }
      // Poll until route_verification is no longer running
      let polls = 0;
      async function pollRoute() {
        polls++;
        const r2 = await fetch('/api/pipeline/' + podId);
        const steps = await r2.json();
        const rv = steps.find(s => s.step_name === 'route_verification');
        await loadSwitches(podId);
        if (rv && rv.status === 'running' && polls < 120) {
          setTimeout(pollRoute, 5000);
        } else {
          testBtn.disabled = false; testBtn.textContent = 'Manual Reboot / Re-test';
        }
      }
      setTimeout(pollRoute, 3000);
    });
  }
}

async function openTerminal(podId, ip) {
  const t = document.getElementById('toast');
  if (t) { t.textContent = 'Opening Terminal...'; t.classList.add('show'); }
  try {
    await fetch('/api/ssh/terminal/' + podId + '/' + ip, { method: 'POST' });
  } catch(e) {}
  if (t) setTimeout(() => t.classList.remove('show'), 2000);
}

async function recheckSwitches(podId) {
  // Cancel any in-progress recheck poller (possibly for a different POD)
  if (window._switchRecheckPoller) { clearTimeout(window._switchRecheckPoller); window._switchRecheckPoller = null; }

  const resp = await fetch('/api/switches/recheck/' + podId, { method: 'POST' });
  const respJson = await resp.json().catch(() => ({}));
  if (!resp.ok || respJson.status === 'error') {
    alert('Re-check error: ' + (respJson.message || 'Unknown error'));
    return;
  }

  let attempts = 0;
  const maxAttempts = 50;  // 200s max

  async function doPoll() {
    window._switchRecheckPoller = null;
    attempts++;
    try {
      const switchNames = ['verify_border_spine','verify_leaf1','verify_leaf2','connectivity_test','route_verification'];
      const r2 = await fetch('/api/pipeline/' + podId);
      const steps = await r2.json();
      const switchSteps = steps.filter(s => switchNames.includes(s.step_name));
      const anyRunning = switchSteps.some(s => s.status === 'running');
      await loadSwitches(podId);
      loadSteps(podId);
      if (anyRunning && attempts < maxAttempts) {
        window._switchRecheckPoller = setTimeout(doPoll, 4000);
      }
    } catch(e) {
      loadSwitches(podId);
    }
  }

  window._switchRecheckPoller = setTimeout(doPoll, 2000);
}

async function loadCdfmc(podId) {
  if (window._cdfmcRechecking) return;  // don't interrupt an in-progress recheck
  const grid = document.getElementById('cdfmc-grid');
  if (!grid) return;

  // Wire static action buttons outside the grid
  const actionsDiv = document.getElementById('cdfmc-actions');
  if (actionsDiv) {
    actionsDiv.style.display = 'flex';
    const rb = document.getElementById('cdfmc-recheck-btn');
    if (rb) { rb.onclick = null; rb.onclick = () => recheckCdfmc(podId); }
    const db = document.getElementById('cdfmc-redeploy-btn');
    if (db) { db.onclick = null; db.onclick = () => redeployCdfmc(podId); }
  }

  const r = await fetch('/api/cdfmc/' + podId);
  const d = await r.json();
  const deployed = d.deployed;
  const ftd = d.ftd_status || '—';
  const scc = d.scc_org || '—';
  const stepStatus = d.step_status || 'pending';
  const stepResult = d.step_result || '';

  const statusColor = stepStatus === 'completed' ? '#00e68a' : stepStatus === 'failed' ? '#ff4757' : '#ffa502';
  const statusIcon  = stepStatus === 'completed' ? '✓' : stepStatus === 'failed' ? '✗' : '⟳';
  const deployedBadge = deployed === 'yes'
    ? '<span class="badge pass">Deployed</span>'
    : deployed === 'no'
    ? '<span class="badge fail">Not Deployed</span>'
    : '<span class="badge pending">Unknown</span>';

  grid.innerHTML = `
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:16px;">
      <span style="font-size:22px;color:${statusColor}">${statusIcon}</span>
      <span style="font-size:15px;font-weight:600;color:#e0e8f0">cdFMC / Terraform Automation</span>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:16px;">
      <div style="background:#0d1f2d;border-radius:8px;padding:14px;">
        <div style="font-size:11px;color:#667788;margin-bottom:6px;text-transform:uppercase;letter-spacing:.05em">Terraform Deploy</div>
        <div>${deployedBadge}</div>
      </div>
      <div style="background:#0d1f2d;border-radius:8px;padding:14px;">
        <div style="font-size:11px;color:#667788;margin-bottom:6px;text-transform:uppercase;letter-spacing:.05em">SCC Org</div>
        <div style="font-size:12px;color:#02c8ff;word-break:break-all">${scc}</div>
      </div>
    </div>
    <div style="background:#0d1f2d;border-radius:8px;padding:14px;margin-bottom:12px;">
      <div style="font-size:11px;color:#667788;margin-bottom:6px;text-transform:uppercase;letter-spacing:.05em">FTD Device Status</div>
      <div style="font-size:12px;color:#e0e8f0">${ftd}</div>
    </div>
    ${stepResult ? '<div style="background:#0a1520;border-radius:6px;padding:10px;font-size:11px;color:#667788;font-family:monospace;word-break:break-all">' + escHtml(stepResult) + '</div>' : ''}
  `;
}

async function recheckCdfmc(podId) {
  const grid = document.getElementById('cdfmc-grid');
  grid.innerHTML = '<div style="padding:20px;color:#ffa502;font-size:13px;">⟳ cdFMC re-check started — please wait...</div>';
  window._cdfmcRechecking = true;
  await fetch('/api/cdfmc/recheck/' + podId, { method: 'POST' });
  let polls = 0;
  const poller = setInterval(async () => {
    polls++;
    const r = await fetch('/api/cdfmc/' + podId);
    const d = await r.json();
    if (d.step_status !== 'running' || polls > 60) {
      clearInterval(poller);
      window._cdfmcRechecking = false;
      loadCdfmc(podId);
    } else {
      grid.innerHTML = '<div style="padding:20px;color:#ffa502;font-size:13px;">⟳ cdFMC re-check running — please wait... (' + (polls * 3) + 's)</div>';
    }
  }, 3000);
}

async function redeployCdfmc(podId) {
  if (!confirm('This will run cli.py reset then cli.py deploy on the automation PC (~15 min). Are you sure?')) return;
  const grid = document.getElementById('cdfmc-grid');
  grid.innerHTML = '<div style="padding:20px;color:#ff4757;font-size:13px;">⚠ Reset &amp; Redeploy started — check Live Logs tab for progress (~15 min)...</div>';
  const r = await fetch('/api/cdfmc/redeploy/' + podId, { method: 'POST' });
  const d = await r.json();
  if (d.status !== 'ok') {
    grid.innerHTML = '<div style="padding:20px;color:#ff4757;font-size:13px;">Error: ' + (d.message || 'unknown') + '</div>';
  }
}

async function loadAd(podId) {
  const grid = document.getElementById('ad-grid');
  if (!grid) return;
  const adActions = document.getElementById('ad-actions');
  if (adActions) {
    adActions.style.display = 'flex';
    const rb = document.getElementById('ad-recheck-btn');
    if (rb) { rb.onclick = null; rb.onclick = () => recheckAd(podId); }
    const rr = document.getElementById('ad-rerun-btn');
    if (rr) { rr.onclick = null; rr.onclick = () => rerunAd(podId); }
  }
  const r = await fetch('/api/ad/status/' + podId);
  const d = await r.json();

  const status = d.status || 'pending';
  const result = d.result || '';
  const ts     = d.completed_at || '';

  const statusIcon  = status === 'completed' ? '✓' : status === 'failed' ? '✗' : '…';
  const statusColor = status === 'completed' ? '#2ed573' : status === 'failed' ? '#ff4757' : '#ffa502';

  // Parse user rows from result string  e.g. "All updated | Kit=kit@rtp04... [OK] | Lee=... [OK]"
  const userRows = result.split('|').filter(p => p.includes('=')).map(p => {
    const m = p.trim().match(/^(\\w+)=([^\\s\\[]+)\\s*\\[(\\w+)\\]$/);
    if (!m) return `<tr><td colspan="3" style="color:#667788">${escHtml(p.trim())}</td></tr>`;
    const [, name, email, st] = m;
    const color = st === 'OK' ? '#2ed573' : '#ff4757';
    return `<tr>
      <td style="padding:6px 10px;color:#e0e8f0">${escHtml(name)}</td>
      <td style="padding:6px 10px;color:#02c8ff;font-family:monospace">${escHtml(email)}</td>
      <td style="padding:6px 10px;color:${color};font-weight:600">${st}</td>
    </tr>`;
  }).join('');

  const summary = result.split('|')[0].trim();

  grid.innerHTML = `
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:16px;">
      <span style="font-size:22px;color:${statusColor}">${statusIcon}</span>
      <span style="font-size:15px;font-weight:600;color:#e0e8f0">AD User Verification</span>
    </div>
    <div style="background:#0d1f2d;border-radius:8px;padding:14px;margin-bottom:14px;">
      <div style="font-size:11px;color:#667788;margin-bottom:6px;text-transform:uppercase;letter-spacing:.05em">Status</div>
      <div style="font-size:13px;color:${statusColor}">${escHtml(summary || (status === 'pending' ? 'Not checked yet' : result))}</div>
      ${ts ? `<div style="font-size:11px;color:#445566;margin-top:4px">Last checked: ${ts}</div>` : ''}
    </div>
    ${userRows ? `
    <div style="background:#0d1f2d;border-radius:8px;overflow:hidden;">
      <table style="width:100%;border-collapse:collapse;">
        <thead><tr style="border-bottom:1px solid #1a3a5a">
          <th style="padding:6px 10px;color:#667788;font-size:11px;text-align:left;text-transform:uppercase">User</th>
          <th style="padding:6px 10px;color:#667788;font-size:11px;text-align:left;text-transform:uppercase">Email in AD</th>
          <th style="padding:6px 10px;color:#667788;font-size:11px;text-align:left;text-transform:uppercase">Status</th>
        </tr></thead>
        <tbody>${userRows}</tbody>
      </table>
    </div>` : ''}
  `;
}

async function recheckAd(podId) {
  const grid = document.getElementById('ad-grid');
  grid.innerHTML = '<div style="padding:20px;color:#ffa502;font-size:13px;">⟳ Running AD re-check...</div>';
  await fetch('/api/ad/recheck/' + podId, { method: 'POST' });
  setTimeout(() => loadAd(podId), 8000);
}

async function rerunAd(podId) {
  if (!confirm('This will run ADDuoTenantUserProvisioning.ps1 on Jumphost1 via WinRM. Are you sure?')) return;
  const grid = document.getElementById('ad-grid');
  grid.innerHTML = '<div style="padding:20px;color:#ff4757;font-size:13px;">⚠ Re-run AD Automation started — check Live Logs tab for progress...</div>';
  const r = await fetch('/api/ad/rerun/' + podId, { method: 'POST' });
  const d = await r.json();
  if (d.status !== 'ok') {
    grid.innerHTML = '<div style="padding:20px;color:#ff4757;font-size:13px;">Error: ' + (d.message || 'unknown') + '</div>';
    return;
  }
  setTimeout(() => loadAd(podId), 15000);
}

// ---------------------------------------------------------------------------
// Upgrade tab JS
// ---------------------------------------------------------------------------

async function loadUpgradeConfig() {
  const r = await fetch('/api/upgrade/config');
  const cfgs = await r.json();
  cfgs.forEach(c => {
    if (c.device_type === 'switch') {
      document.getElementById('switch-golden-input').value = c.golden_version || '';
      const el = document.getElementById('switch-image-status');
      if (el) el.textContent = c.image_filename ? `Image: ${c.image_filename}` : 'No image uploaded';
    }
    if (c.device_type === 'router') {
      document.getElementById('router-golden-input').value = c.golden_version || '';
      const el = document.getElementById('router-image-status');
      if (el) el.textContent = c.image_filename ? `Image: ${c.image_filename}` : 'No image uploaded';
    }
  });
}

async function setGoldenVersion(deviceType) {
  const val = document.getElementById(`${deviceType}-golden-input`).value.trim();
  if (!val) return alert('Enter a version first');
  const r = await fetch('/api/upgrade/config', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({device_type: deviceType, golden_version: val})
  });
  const d = await r.json();
  alert(d.status === 'ok' ? `Golden version for ${deviceType} set to ${val}` : 'Error: ' + d.message);
}

async function uploadImage(file, deviceType) {
  if (!file) return;
  const statusEl = document.getElementById(`${deviceType}-image-status`);
  statusEl.textContent = `Uploading ${file.name} (${(file.size/1024/1024/1024).toFixed(2)} GB) to Ubuntu PC...`;
  statusEl.style.color = '#ffa502';
  const fd = new FormData();
  fd.append('file', file);
  fd.append('device_type', deviceType);
  try {
    const r = await fetch('/api/upgrade/upload-image', { method: 'POST', body: fd });
    const d = await r.json();
    if (d.status === 'ok') {
      statusEl.textContent = `✓ ${d.filename} uploaded to Ubuntu PC`;
      statusEl.style.color = '#2ed573';
    } else {
      statusEl.textContent = `✗ Upload failed: ${d.message}`;
      statusEl.style.color = '#ff4757';
    }
  } catch(e) {
    statusEl.textContent = `✗ Upload error: ${e}`;
    statusEl.style.color = '#ff4757';
  }
}

async function loadUpgrade(podId) {
  const grid = document.getElementById('upgrade-grid');
  if (!grid) return;

  // Load upgrade config for golden versions
  const cfgR = await fetch('/api/upgrade/config');
  const cfgs = await cfgR.json();
  const switchCfg = cfgs.find(c => c.device_type === 'switch') || {};
  const routerCfg = cfgs.find(c => c.device_type === 'router') || {};

  // Load upgrade step statuses
  const stR = await fetch('/api/upgrade/status/' + podId);
  const steps = await stR.json();
  const byKey = {};
  steps.forEach(s => { byKey[s.step_name] = s; });

  function upgradeCard(label, stepKey, apiPath, golden, imageFile) {
    const st = byKey[stepKey] || {};
    const status = st.status || 'pending';
    const result = st.result || '';
    const color = status === 'completed' ? '#2ed573' : status === 'failed' ? '#ff4757' :
                  status === 'running' ? '#ffa502' : '#667788';
    const icon  = status === 'completed' ? '✓' : status === 'failed' ? '✗' :
                  status === 'running' ? '⟳' : '–';

    // Phase detection from live result text
    const phases = ['Connecting','Checking version','Copying image','Installing','Activating','Reloading','Verifying','done'];
    let phaseIdx = -1;
    if (status === 'running') {
      const rl = result.toLowerCase();
      if (rl.includes('verif') || rl.includes('ssh')) phaseIdx = 6;
      else if (rl.includes('reload') || rl.includes('waiting') || rl.includes('back up')) phaseIdx = 5;
      else if (rl.includes('activat') || rl.includes('commit')) phaseIdx = 4;
      else if (rl.includes('install') || rl.includes('expand') || rl.includes('software install')) phaseIdx = 3;
      else if (rl.includes('cop') || rl.includes('bytes') || rl.includes('elapsed') || rl.includes('http')) phaseIdx = 2;
      else if (rl.includes('version') || rl.includes('golden') || rl.includes('upgrade needed') || rl.includes('no upgrade')) phaseIdx = 1;
      else if (rl.includes('connect') || rl.includes('starting') || rl.includes('ssh')) phaseIdx = 0;
      else phaseIdx = 0;
    } else if (status === 'completed') { phaseIdx = 7; }

    // Build phase progress bar
    let phaseBar = '';
    if (status === 'running' || status === 'completed') {
      const phaseDots = phases.slice(0,7).map((p, i) => {
        const done = phaseIdx > i || status === 'completed';
        const active = phaseIdx === i && status === 'running';
        const pc = done ? '#2ed573' : active ? '#ffa502' : '#334455';
        const fw = active ? '700' : '400';
        return '<span style="color:' + pc + ';font-weight:' + fw + ';font-size:10px">' + (done ? '● ' : active ? '◉ ' : '○ ') + p + '</span>';
      }).join('<span style="color:#334;"> › </span>');
      phaseBar = '<div style="margin-bottom:8px;line-height:1.8;">' + phaseDots + '</div>';
    }

    const noImage = !imageFile;
    const canRun = !noImage && status !== 'running';
    const btnStyle = 'width:100%;padding:6px;background:#1a2a3a;border:1px solid ' + (noImage ? '#334' : '#ffa502') + ';color:' + (noImage ? '#445' : '#ffa502') + ';border-radius:4px;font-size:12px;' + (canRun ? 'cursor:pointer' : 'opacity:0.4;cursor:not-allowed') + ';';
    const btnId = 'upg-btn-' + stepKey;

    const html = [
      '<div style="background:#0d1f2d;border-radius:8px;padding:14px;">',
      '<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;">',
      '<span style="color:' + color + ';font-size:16px">' + icon + '</span>',
      '<span style="color:#e0e8f0;font-size:13px;font-weight:600">' + label + '</span>',
      '<span style="margin-left:auto;font-size:11px;color:#667788">Golden: ' + (golden || '\u2014') + '</span>',
      '</div>',
      phaseBar,
      result ? '<div style="font-size:11px;color:' + color + ';margin-bottom:8px;word-break:break-all;font-style:italic">' + escHtml(result.substring(0,120)) + '</div>' : '',
      noImage ? '<div style="font-size:11px;color:#ff4757;margin-bottom:8px;">\u26a0 No image uploaded \u2014 use the upload card above</div>' : '',
      '<button id="' + btnId + '" style="' + btnStyle + '">',
      status === 'running' ? '\u27f3 Upgrading...' : '\u2b06 Run Upgrade',
      '</button></div>'
    ].join('');

    // Attach click handler after render
    if (canRun) {
      setTimeout(function() {
        const btn = document.getElementById(btnId);
        if (btn) btn.onclick = function() { runUpgrade(podId, apiPath, label); };
      }, 0);
    }
    return html;
  }

  const switchCards = [
    ['Border Spine', 'upgrade_verify_border_spine', `switch/${podId}/verify_border_spine`, switchCfg.golden_version, switchCfg.image_filename],
    ['Leaf 1',       'upgrade_verify_leaf1',         `switch/${podId}/verify_leaf1`,        switchCfg.golden_version, switchCfg.image_filename],
    ['Leaf 2',       'upgrade_verify_leaf2',         `switch/${podId}/verify_leaf2`,        switchCfg.golden_version, switchCfg.image_filename],
  ].map(([l,k,p,g,img]) => upgradeCard(l,k,p,g,img)).join('');

  const routerCard = upgradeCard('Secure Router (C8231-G2)', 'upgrade_router',
    `router/${podId}`, routerCfg.golden_version, routerCfg.image_filename);

  grid.innerHTML = `
    <div style="margin-bottom:14px;">
      <div style="font-size:13px;font-weight:600;color:#e0e8f0;margin-bottom:10px;">Switches</div>
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;">${switchCards}</div>
    </div>
    <div>
      <div style="font-size:13px;font-weight:600;color:#e0e8f0;margin-bottom:10px;">Router</div>
      <div style="display:grid;grid-template-columns:1fr 2fr;gap:10px;">${routerCard}<div style="background:#0d1f2d;border-radius:8px;padding:14px;font-size:12px;color:#667788;">
        Upgrade only runs if current version is older than the golden version.<br><br>
        Versions are compared numerically — newer versions are never downgraded.<br><br>
        Set golden versions and upload images using the <strong style="color:#02c8ff">Software Upgrade Images</strong> card at the top of the dashboard.
      </div></div>
    </div>
  `;
}

async function runUpgrade(podId, apiPath, label) {
  if (!confirm(`Run upgrade on ${label} for ${podId}? This may take 20-30 minutes and the device will reload.`)) return;
  const grid = document.getElementById('upgrade-grid');
  const r = await fetch('/api/upgrade/' + apiPath, { method: 'POST' });
  const d = await r.json();
  if (d.status !== 'ok') {
    alert('Error: ' + (d.message || 'unknown'));
    return;
  }
  // Reload the tab every 5s while running, 30s otherwise
  const poll = setInterval(async () => {
    const stR = await fetch('/api/upgrade/status/' + podId);
    const steps = await stR.json();
    const running = steps.some(s => s.status === 'running');
    loadUpgrade(podId);
    if (!running) clearInterval(poll);
  }, 5000);
  loadUpgrade(podId);
}

function escHtml(s) {
  const d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}

// ── Org Credentials Management ───────────────────────────────────────────────

// Returns an inline warning banner if the enrollment blob is stale (>24h).
// savedAt is a SQLite datetime string 'YYYY-MM-DD HH:MM:SS' (UTC) or empty.
function closeOrgCredsForm() {
  const formEl = document.getElementById('org-creds-form');
  if (formEl) formEl.style.display = 'none';
  document.querySelectorAll('.org-card').forEach(el => el.classList.remove('selected'));
  window._currentEditOrg = null;
}

function blobAgeWarning(savedAt) {
  if (!savedAt) return '<div style="font-size:11px;color:#f59e0b;background:#2a1a00;border:1px solid #f59e0b;border-radius:4px;padding:5px 9px;margin-bottom:5px;">&#9888; No save timestamp \u2014 paste a fresh blob from Duo Admin portal before running step 5.</div>';
  const saved = new Date(savedAt.replace(' ', 'T') + 'Z');
  if (isNaN(saved.getTime())) return '';
  const ageH = (Date.now() - saved.getTime()) / 3600000;
  if (ageH > 24) {
    const d = Math.floor(ageH / 24), h = Math.round(ageH % 24);
    return '<div style="font-size:11px;color:#f59e0b;background:#2a1a00;border:1px solid #f59e0b;border-radius:4px;padding:5px 9px;margin-bottom:5px;">'
      + '&#9888; Blob is <b>' + d + 'd ' + h + 'h old</b> \u2014 one-time codes expire after first use. '
      + 'Generate a new command: Duo Admin \u2192 SSO Settings \u2192 External Auth Sources \u2192 AD \u2192 Auth Proxy \u2192 Step 2 \u2192 Generate Command, paste here and Save before re-running step 5.'
      + '</div>';
  }
  return '<div style="font-size:11px;color:#22c55e;margin-bottom:4px;">&#10003; Blob saved ' + Math.round(ageH) + 'h ago</div>';
}
async function initOrgCredsList() {
  const listEl   = document.getElementById('org-creds-list');
  const countEl  = document.getElementById('org-creds-count');
  if (!listEl) return;
  try {
    const r = await fetch('/api/org-credentials');
    const orgs = await r.json();
    // Always update the count badge regardless of panel state
    if (countEl) countEl.textContent = orgs.length + ' org' + (orgs.length !== 1 ? 's' : '');
    if (!orgs.length) {
      listEl.innerHTML = '<div style="font-size:12px;color:#445566;padding:6px 0;">No orgs configured yet. Click <strong style="color:#02c8ff">+ New Org</strong> to add one.</div>';
    } else {
      let html = '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(155px,1fr));gap:8px;">';
      orgs.forEach(o => {
        const upd = (o.updated_at||'').substring(0,10);
        const uuid = o.scc_org_uuid ? o.scc_org_uuid.substring(0,8) + '\u2026' : '\u2014';
        html += '<div class="org-card" data-org="' + escHtml(o.org_number) + '">'
          + '<div style="font-size:14px;font-weight:700;color:#02c8ff;">Org ' + escHtml(o.org_number) + '</div>'
          + '<div style="font-size:10px;color:#556677;margin-top:3px;font-family:monospace;">' + escHtml(uuid) + '</div>'
          + '<div style="font-size:10px;color:#334455;margin-top:2px;">' + escHtml(upd) + '</div>'
          + '</div>';
      });
      html += '</div>';
      listEl.innerHTML = html;
      setTimeout(() => {
        listEl.querySelectorAll('.org-card').forEach(el => {
          el.onclick = () => loadOrgCreds(el.dataset.org);
        });
      }, 0);
    }
  } catch(e) { listEl.innerHTML = ''; }
}

function toggleOrgCreds() {
  const body    = document.getElementById('org-creds-body');
  const chevron = document.getElementById('org-creds-chevron');
  const hint    = document.querySelector('#org-creds-header span:last-child');
  const open    = body.style.display === 'none';
  body.style.display   = open ? 'block' : 'none';
  chevron.style.transform = open ? 'rotate(90deg)' : '';
  if (hint) hint.textContent = open ? 'click to collapse' : 'click to expand';
  if (open && !document.querySelector('#org-creds-list .org-card')) initOrgCredsList();
}

// ── Automator Keys panel ─────────────────────────────────────────────────────
async function loadAutomatorKeys() {
  let st = {};
  try { st = await (await fetch('/api/automator/status')).json(); } catch (e) { st = {ready: false, why: 'status unavailable'}; }
  const badge = document.getElementById('ak-count'), status = document.getElementById('ak-status'), orgs = document.getElementById('ak-orgs');
  if (!badge) return st;
  const files = st.org_files || [];
  badge.textContent = st.ready ? 'ready: ' + (st.orgs || []).length + ' orgs \\u00b7 org files: ' + (files.join(', ') || 'none') : 'not set up: import the bundle';
  badge.style.color = st.ready ? '#00e68a' : '#ff4757';
  badge.style.borderColor = st.ready ? '#0d5a3a' : '#5a1a1a';
  status.innerHTML = st.ready
    ? '<span style="color:#00e68a;">Ready on this Mac.</span> An org needs an org file before DUO-SCC can bind it (base setup).'
    : '<span style="color:#ff4757;">' + escHtml(st.why || 'not set up') + '</span>';
  orgs.innerHTML = (st.orgs || []).map(o => {
    const has = files.includes(o);
    return '<span title="' + (has ? 'org file present' : 'no org file yet (base setup)') + '" style="padding:2px 8px;border-radius:10px;font-size:11px;border:1px solid '
      + (has ? '#0d5a3a;color:#00e68a' : '#334455;color:#667788') + ';">' + (has ? '&#10003; ' : '&#10007; ') + 'PseudoCo-' + escHtml(o) + '</span>';
  }).join('');
  return st;
}

function toggleAutomatorKeys(forceOpen) {
  const body = document.getElementById('ak-body');
  const open = forceOpen === true ? true : body.style.display === 'none';
  body.style.display = open ? 'block' : 'none';
  document.getElementById('ak-chevron').style.transform = open ? 'rotate(90deg)' : '';
  document.getElementById('ak-hint').textContent = open ? 'click to collapse' : 'click to expand';
  if (open) loadAutomatorKeys();
}

function openAutomatorKeys() {
  toggleAutomatorKeys(true);
  document.getElementById('automator-keys-section').scrollIntoView({behavior: 'smooth', block: 'start'});
}

async function importAutomatorBundle() {
  const fi = document.getElementById('ak-file'), pi = document.getElementById('ak-pass'), btn = document.getElementById('ak-import-btn');
  if (!fi.files.length || !pi.value) { alert('Choose the bundle file and type its passphrase.'); return; }
  const fd = new FormData(); fd.append('bundle', fi.files[0]); fd.append('passphrase', pi.value);
  pi.value = ''; btn.disabled = true;
  let d = {}, code = 0;
  try { const r = await fetch('/api/automator/import', {method: 'POST', body: fd}); code = r.status; d = await r.json(); }
  catch (e) { d = {message: String(e)}; }
  btn.disabled = false; fi.value = '';
  alert(d.status === 'ok'
    ? 'Imported: ' + d.orgs.length + ' orgs; org files: ' + (d.org_files.join(', ') || 'none') + (d.backed_up.length ? '\\nPrevious copies kept for: ' + d.backed_up.join(', ') : '')
    : 'Import failed: ' + (d.message || code));
  loadAutomatorKeys();
}

async function importOrgCsv(input) {
  const statusEl = document.getElementById('org-import-status');
  if (!input.files.length) return;
  const fd = new FormData();
  fd.append('file', input.files[0]);
  input.value = '';  // reset so same file can be re-uploaded
  statusEl.style.color = '#ffa502'; statusEl.textContent = 'Importing...';
  try {
    const r = await fetch('/api/org-credentials/import', {method:'POST', body: fd});
    const d = await r.json();
    if (d.error) {
      statusEl.style.color = '#ff4757'; statusEl.textContent = '\u2717 ' + d.error;
    } else {
      statusEl.style.color = '#00e68a';
      statusEl.textContent = '\u2713 ' + d.imported + ' imported' + (d.skipped ? ', ' + d.skipped + ' skipped' : '');
      await initOrgCredsList();
    }
  } catch(e) {
    statusEl.style.color = '#ff4757'; statusEl.textContent = '\u2717 ' + e.message;
  }
  setTimeout(() => { statusEl.textContent = ''; }, 6000);
}

function orgCredsNew() {
  const row = document.getElementById('org-new-row');
  if (!row) return;
  row.style.display = row.style.display === 'none' ? 'flex' : 'none';
  if (row.style.display !== 'none') {
    const inp = document.getElementById('org-num-input');
    if (inp) { inp.value = ''; inp.focus(); }
  }
}

async function loadOrgCreds(orgNum) {
  if (!orgNum) return;
  window._currentEditOrg = orgNum;  // store for saveOrgCreds onclick
  document.getElementById('org-new-row').style.display = 'none';
  // Highlight selected card
  document.querySelectorAll('.org-card').forEach(el => el.classList.remove('selected'));
  const card = document.querySelector('.org-card[data-org="' + orgNum + '"]');
  if (card) card.classList.add('selected');

  const formEl = document.getElementById('org-creds-form');
  formEl.style.display = 'block';
  formEl.innerHTML = '<div style="color:#667788;font-size:12px;">Loading...</div>';

  let d = {org_number: orgNum, duo_ikey:'', duo_skey:'', duo_host:'', duo_saml_app_ikey:'', scc_api_key:'', scc_api_secret:'', sa_org_id:'', sa_api_key:'', sa_api_secret:'', scc_email:'', scc_password:'', authproxy_cfg:'', sa_scim_token:'', authproxy_enroll_blob:'', pxgrid_cloud_email:'', pxgrid_cloud_password:'', pxgrid_cloud_account:''};
  try {
    const r = await fetch('/api/org-credentials/' + encodeURIComponent(orgNum));
    d = await r.json();
  } catch(e) {}

  const inp = (id, val, ph, pw) =>
    '<input id="oc-' + id + '" type="' + (pw ? 'password' : 'text') + '" placeholder="' + escHtml(ph) + '"'
    + ' style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:4px 7px;font-size:11px;font-family:monospace;box-sizing:border-box;">';
  const lbl = t => '<div style="font-size:10px;color:#667788;margin-bottom:2px;text-transform:uppercase;">' + t + '</div>';
  const col = (label, id, val, ph, pw) => '<div>' + lbl(label) + inp(id, val, ph, pw) + '</div>';

  formEl.innerHTML =
    '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">'
    + '<div style="font-size:12px;font-weight:600;color:#e0e8f0;">Editing: Org ' + escHtml(orgNum) + '</div>'
    + '<button id="oc-close-btn" style="background:transparent;border:1px solid #334455;color:#667788;border-radius:4px;padding:3px 10px;cursor:pointer;font-size:12px;">&#x2715; Close</button>'
    + '</div>'
    + '<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:8px;">'
    + '<div style="grid-column:1/-1;font-size:11px;color:#02c8ff;font-weight:600;padding:4px 0;">Duo Admin API</div>'
    + col('Integration Key (ikey)', 'duo_ikey', d.duo_ikey, 'DIRIBLQ...', false)
    + col('Secret Key (skey)', 'duo_skey', d.duo_skey, 'Secret...', true)
    + col('API Hostname', 'duo_host', d.duo_host, 'api-xxxxx.duosecurity.com', false)
     + '<div style="grid-column:1/-1;">'
     + lbl('SSO Enrollment Blob (authproxy_enroll_blob)')
     + blobAgeWarning(d.authproxy_blob_saved_at)
     + inp('authproxy_enroll_blob', d.authproxy_enroll_blob || '', 'base64 blob from Duo SSO Settings → External Auth Sources → AD → Auth Proxy → Step 2 → Generate Command', false)
     + '<div style="font-size:10px;color:#445566;margin-top:2px;">In Duo Admin portal: Applications \u2192 SSO Settings \u2192 External Authentication Sources \u2192 Active Directory \u2192 Auth Proxy \u2192 Step 2 \u2192 click \u201cGenerate Command\u201d. Copy the base64 argument (after the .exe path). <b>One-time code \u2014 must be regenerated for each new dCloud session.</b></div>'
     + '</div>'
    + '<div style="grid-column:1/-1;font-size:11px;color:#02c8ff;font-weight:600;padding:4px 0;margin-top:4px;">Secure Access (SA)</div>'
    + '<div style="grid-column:1/-1;">'
    + lbl('SA SCIM Provisioning Token')
    + inp('sa_scim_token', d.sa_scim_token || '', 'Paste token from SA portal \u2192 Directories \u2192 Integrate \u2192 Duo \u2192 Generate Token', true)
    + '<div style="font-size:10px;color:#445566;margin-top:2px;">One-time token from Cisco Secure Access. Navigate: Connect \u2192 Users, Groups & Endpoint Devices \u2192 Directories \u2192 Integrate \u2192 IdP \u2192 Duo \u2192 Generate Token. Shown only once \u2014 copy immediately. SCIM URL is always <code style="color:#02c8ff;">https://api.sse.cisco.com/identity/v2/scim</code></div>'
    + '</div>'
    + '<div style="grid-column:1/-1;font-size:11px;color:#02c8ff;font-weight:600;padding:4px 0;margin-top:4px;">Security Cloud Control (SCC)</div>'
    + col('SCC API Key', 'scc_api_key', d.scc_api_key, 'e8b04af7-...', false)
    + col('SCC API Secret', 'scc_api_secret', d.scc_api_secret, 'Secret or eyJ...', true)
    + '<div style="grid-column:1/-1;font-size:10px;color:#445566;margin-top:-4px;margin-bottom:4px;">Used by the SCC reset check step (step 20). Set once per org \u2014 permanent.</div>'
    + '<div style="grid-column:1/-1;font-size:11px;color:#02c8ff;font-weight:600;padding:4px 0;margin-top:4px;">Secure Access (SA) API</div>'
    + col('SA Org ID', 'sa_org_id', d.sa_org_id, '8381539', false)
    + col('SA API Key', 'sa_api_key', d.sa_api_key, '6671146f...', false)
    + col('SA API Secret', 'sa_api_secret', d.sa_api_secret, 'Secret...', true)
    + '<div style="grid-column:1/-1;font-size:10px;color:#445566;margin-top:-4px;margin-bottom:4px;">Used by step 20 (SCC reset) for SSE/Umbrella API (api.sse.cisco.com). Different from SCC CDO credentials above.</div>'
    + '<div style="grid-column:1/-1;font-size:11px;color:#02c8ff;font-weight:600;padding:4px 0;margin-top:4px;">SCC Admin Credentials</div>'
    + '<div style="grid-column:1/-1;">'
    + lbl('SCC Admin Email')
    + inp('scc_email', d.scc_email || '', 'admin@example.com', false)
    + '<div style="font-size:10px;color:#445566;margin-top:2px;">Cisco account email used to log into security.cisco.com. Varies per facilitator.</div>'
    + '</div>'
    + '<div style="grid-column:1/-1;">'
    + lbl('SCC Admin Password')
    + inp('scc_password', d.scc_password || '', 'SCC password', true)
    + '</div>'
     + '<div style="grid-column:1/-1;">'
     + lbl('Auth Proxy Config (authproxy.cfg content)')
     + '<textarea id="oc-authproxy_cfg" rows="10" placeholder="[cloud]&#10;ikey=...&#10;skey=...&#10;api_host=api-xxx.duosecurity.com&#10;&#10;[ad_client]&#10;host=198.18.5.102&#10;..." style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:4px 7px;font-size:11px;font-family:monospace;box-sizing:border-box;resize:vertical;"></textarea>'
     + '<div style="font-size:10px;color:#445566;margin-top:2px;">Paste the complete authproxy.cfg downloaded from Duo Admin portal. Include [cloud], [ad_client], and [sso] sections. Stored per-org and pushed verbatim to AD1 at pipeline time.</div>'
     + '</div>'
     + '<div style="grid-column:1/-1;font-size:11px;color:#02c8ff;font-weight:600;padding:4px 0;margin-top:4px;">pxGrid Cloud Portal (ISE Integration)</div>'
     + '<div style="grid-column:1/-1;font-size:10px;color:#445566;margin-bottom:6px;">Credentials for the Catalyst Cloud Portal used during ISE pxGrid Cloud registration (Step 1 of ISE tab). The account name is in the format <code style="color:#02c8ff;">SEC-NET-CL25-02</code> — shown on the account selection screen after login.</div>'
     + col('Catalyst Cloud Email', 'pxgrid_cloud_email', d.pxgrid_cloud_email, 'user@example.com', false)
     + col('Catalyst Cloud Password', 'pxgrid_cloud_password', d.pxgrid_cloud_password, 'Password', true)
     + col('Account Name', 'pxgrid_cloud_account', d.pxgrid_cloud_account, 'SEC-NET-CL25-02', false)
    + '</div>'
    + '</div>'
     + '<div id="oc-save-banner" style="display:none;margin-top:8px;padding:8px 14px;border-radius:6px;font-size:13px;font-weight:600;"></div>'
    + '<div style="display:flex;gap:8px;align-items:center;margin-top:8px;">'
    + '<button id="oc-save-btn" type="button" onclick="saveOrgCreds(window._currentEditOrg)" style="padding:7px 20px;background:#0d4f6e;border:2px solid #02c8ff;color:#02c8ff;border-radius:5px;cursor:pointer;font-size:13px;font-weight:600;min-width:140px;">&#128190; Save Org ' + escHtml(orgNum) + '</button>'
    + '<span id="oc-status" style="font-size:11px;color:#667788;"></span>'
    + '</div>';

  setTimeout(() => {
    const closeBtn = document.getElementById('oc-close-btn');
    if (closeBtn) closeBtn.onclick = closeOrgCredsForm;

    // Browsers block HTML value= attribute on type="password" inputs (security feature).
    // Programmatically setting .value bypasses this — values are visible in the field.
    const _setVal = (id, val) => { const el = document.getElementById(id); if (el) el.value = val || ''; };
    _setVal('oc-duo_ikey',               d.duo_ikey);
    _setVal('oc-duo_skey',               d.duo_skey);
    _setVal('oc-duo_host',               d.duo_host);
    // no oc-duo_saml_app_ikey input exists — see the note in saveOrgCreds
    _setVal('oc-sa_scim_token',          d.sa_scim_token);
    _setVal('oc-authproxy_enroll_blob',  d.authproxy_enroll_blob);
    _setVal('oc-scc_api_key',            d.scc_api_key);
    _setVal('oc-scc_api_secret',         d.scc_api_secret);
    _setVal('oc-sa_org_id',              d.sa_org_id);
    _setVal('oc-sa_api_key',             d.sa_api_key);
    _setVal('oc-sa_api_secret',          d.sa_api_secret);
    _setVal('oc-scc_email',              d.scc_email);
    _setVal('oc-scc_password',           d.scc_password);
    _setVal('oc-authproxy_cfg',          d.authproxy_cfg);
    _setVal('oc-pxgrid_cloud_email',     d.pxgrid_cloud_email);
    _setVal('oc-pxgrid_cloud_password',  d.pxgrid_cloud_password);
    _setVal('oc-pxgrid_cloud_account',   d.pxgrid_cloud_account);
  }, 0);
}

async function saveOrgCreds(orgNum) {
  const btn    = document.getElementById('oc-save-btn');
  const banner = document.getElementById('oc-save-banner');
  if (btn) { btn.disabled = true; btn.style.opacity = '0.6'; btn.textContent = 'Saving\u2026'; }
  if (banner) banner.style.display = 'none';
  const _g = id => { const el = document.getElementById(id); return el ? el.value : ''; };
  const payload = {
    duo_ikey:               _g('oc-duo_ikey').trim(),
    duo_skey:               _g('oc-duo_skey').trim(),
    duo_host:               _g('oc-duo_host').trim(),
    // duo_saml_app_ikey is deliberately absent: the form has no input for it,
    // so _g() always returned '' and the field only survived because the save
    // endpoint drops empty values. duo_automation.py owns this column — it is
    // written when the SAML application is created, never typed by hand.
    sa_scim_token:          _g('oc-sa_scim_token').trim(),
    authproxy_enroll_blob:  _g('oc-authproxy_enroll_blob').trim(),
    scc_api_key:            _g('oc-scc_api_key').trim(),
    scc_api_secret:         _g('oc-scc_api_secret').trim(),
    sa_org_id:              _g('oc-sa_org_id').trim(),
    sa_api_key:             _g('oc-sa_api_key').trim(),
    sa_api_secret:          _g('oc-sa_api_secret').trim(),
    scc_email:              _g('oc-scc_email').trim(),
    scc_password:           _g('oc-scc_password').trim(),
    authproxy_cfg:          _g('oc-authproxy_cfg'),
    pxgrid_cloud_email:     _g('oc-pxgrid_cloud_email').trim(),
    pxgrid_cloud_password:  _g('oc-pxgrid_cloud_password').trim(),
    pxgrid_cloud_account:   _g('oc-pxgrid_cloud_account').trim(),
  };
  const _showBanner = (ok, msg) => {
    if (!banner) return;
    banner.style.display = 'block';
    banner.style.background = ok ? '#0a3320' : '#3a0a0a';
    banner.style.border     = ok ? '1px solid #00e68a' : '1px solid #ff4757';
    banner.style.color      = ok ? '#00e68a' : '#ff4757';
    banner.textContent      = msg;
    if (ok) setTimeout(() => { banner.style.display = 'none'; }, 8000);
  };
  const _reset = () => {
    if (!btn) return;
    btn.disabled = false; btn.style.opacity = '1';
    btn.style.background = '#0d4f6e'; btn.style.borderColor = '#02c8ff'; btn.style.color = '#02c8ff';
    btn.textContent = 'Save Org ' + orgNum;
  };
  try {
    const r = await fetch('/api/org-credentials/' + encodeURIComponent(orgNum),
      {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
    if (r.ok) {
      const now = new Date().toLocaleTimeString();
      if (btn) {
        btn.disabled = false; btn.style.opacity = '1';
        btn.style.background = '#0a3320'; btn.style.borderColor = '#00e68a'; btn.style.color = '#00e68a';
        btn.textContent = '\u2713 Saved!';
        setTimeout(_reset, 3000);
      }
      _showBanner(true, '\u2713 Org ' + orgNum + ' saved to database at ' + now);
      initOrgCredsList();
    } else {
      _showBanner(false, '\u2717 Save failed (HTTP ' + r.status + ')');
      _reset();
    }
  } catch(e) {
    _showBanner(false, '\u2717 Error: ' + e.message);
    _reset();
  }
}

// ── SCC Reset Checklist ──────────────────────────────────────────
const SCC_AUTO_ITEMS = [
  { key: 'access_policy_rules',  label: 'Access Policy Rules cleared',
    desc: 'Secure Access → Secure → Access Policy. Delete all configured policies.' },
  { key: 'network_tunnel_groups',label: 'Network Tunnel Groups cleared',
    desc: 'Secure Access → Connect → Network Connections → Network Tunnel Groups. Delete Router and Firewall tunnel groups.' },
  { key: 'zta_profiles',         label: 'ZTA Profile deleted',
    desc: 'Secure Access → Connect → End User Connectivity → Zero Trust Access. Delete PseudoCo ZTA Profile.' },
  { key: 'private_resources',    label: 'Private Resources & Groups cleared',
    desc: 'Secure Access → Resources → Private Resources. Delete Contractor and Intranet resources.' },
  { key: 'dns_servers',          label: 'DNS Servers cleared',
    desc: 'Secure Access → Resources → DNS Servers. Delete PseudoCo DNS.' },
  { key: 'epp_posture_profiles', label: 'EPP Posture Profile deleted',
    desc: 'Secure Access → Secure → Endpoint Posture Profile. Delete PseudoCo Windows profile.' },
  { key: 'ravpn_profiles',       label: 'RAVPN Profile deleted',
    desc: 'Secure Access → Connect → End User Connectivity → Virtual Private Network. Delete PseudoCo_RA_VPN_Profile.' },
  { key: 'dlp_rules',            label: 'DLP Policy cleared',
    desc: 'Secure Access → Secure → Data Loss Prevention Policy. Delete configured policy.' },
  { key: 'ravpn_ip_pool',        label: 'RAVPN IP Pool deleted',
    desc: 'Secure Access → Connect → End User Connectivity → Virtual Private Network. Click Manage under Regions and IP Pools — delete the configured IP Pool.' },
  { key: 'duo_saml',             label: 'Duo / DuoSSO SAML profiles removed',
    desc: 'Secure Access → Connect → Users, Groups, and Endpoint Devices → Configuration Management. Click Edit then Delete on both Duo and DuoSSO profiles (delete Duo first, DuoSSO should follow).' },
  { key: 'ise_pxgrid',           label: 'ISE / pxGrid integration removed',
    desc: 'SCC Platform Management → Platform Integrations. Delete the ISE/pxGrid integration.' },
  { key: 'te_integration',       label: 'ThousandEyes integration removed',
    desc: 'Secure Access → Experience and Insights → Account Management. Delete ThousandEyes integration.' },
];
const SCC_MANUAL_ITEMS = [];

// ── Duo Setup Panel ──────────────────────────────────────────────────────────
async function loadDuoPanel(podId) {
  const grid = document.getElementById('duo-grid');
  if (!grid) return;

  // Preserve inputs if user is typing
  if (window._duoKeysDirty) {
    const ik = document.getElementById('duo-ikey-input');
    const sk = document.getElementById('duo-skey-input');
    const hk = document.getElementById('duo-host-input');
    var savedIkey = ik ? ik.value : '';
    var savedSkey = sk ? sk.value : '';
    var savedHost = hk ? hk.value : '';
  }

  // Fetch stored credentials + latest duo_setup + duo_saml_setup step results
  let keysD = {duo_ikey: '', duo_skey: '', duo_host: ''};
  let stepResult = '';
  let stepStatus = '';
  let samlResult = '';
  let samlStatus = '';
  try {
    const kr = await fetch('/api/pod-duo-keys/' + podId);
    keysD = await kr.json();
  } catch(e) {}
  try {
    const sr = await fetch('/api/steps/' + podId);
    const steps = await sr.json();
    const s = (steps || []).find(x => x.step_name === 'duo_setup');
    if (s) { stepResult = s.result || ''; stepStatus = s.status || ''; }
    const ss = (steps || []).find(x => x.step_name === 'duo_saml_setup');
    if (ss) { samlResult = ss.result || ''; samlStatus = ss.status || ''; }
  } catch(e) {}

  if (window._duoKeysDirty) {
    keysD.duo_ikey = savedIkey;
    keysD.duo_skey = savedSkey;
    keysD.duo_host = savedHost;
  }

  const statusColor = stepStatus === 'completed' ? '#00e68a' : stepStatus === 'failed' ? '#ff4757' : stepStatus === 'running' ? '#ffa502' : '#667788';
  const statusIcon  = stepStatus === 'completed' ? '✓' : stepStatus === 'failed' ? '✗' : stepStatus === 'running' ? '⟳' : '○';
  const samlColor   = samlStatus === 'completed' ? '#00e68a' : samlStatus === 'failed' ? '#ff4757' : samlStatus === 'running' ? '#ffa502' : '#667788';
  const samlIcon    = samlStatus === 'completed' ? '✓' : samlStatus === 'failed' ? '✗' : samlStatus === 'running' ? '⟳' : '○';

  grid.innerHTML =
    '<div class="switch-card" style="margin-bottom:12px;">'
    + '<div class="switch-card-title"><span class="role-tag cc">OVERRIDE</span><span style="color:#e0e6ed;font-size:13px;font-weight:600;">Duo Credentials — POD Override</span></div>'
    + '<div style="font-size:11px;color:#445566;margin-bottom:6px;">Org-level credentials are used by default. Fill in below only to override for this POD (e.g. if a key was rotated).</div>'
    + '<div style="display:grid;grid-template-columns:1fr 1fr 1fr auto;gap:8px;align-items:center;margin-top:6px;">'
    + '<div><div style="font-size:10px;color:#667788;margin-bottom:3px;text-transform:uppercase;">Integration Key (ikey)</div>'
    + '<input id="duo-ikey-input" type="text" value="' + escHtml(keysD.duo_ikey || '') + '" placeholder="DIRIBLQ..." style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:5px 8px;font-size:12px;font-family:monospace;box-sizing:border-box;" /></div>'
    + '<div><div style="font-size:10px;color:#667788;margin-bottom:3px;text-transform:uppercase;">Secret Key (skey)</div>'
    + '<input id="duo-skey-input" type="password" value="' + escHtml(keysD.duo_skey || '') + '" placeholder="Secret..." style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:5px 8px;font-size:12px;font-family:monospace;box-sizing:border-box;" /></div>'
    + '<div><div style="font-size:10px;color:#667788;margin-bottom:3px;text-transform:uppercase;">API Hostname</div>'
    + '<input id="duo-host-input" type="text" value="' + escHtml(keysD.duo_host || '') + '" placeholder="api-xxxxx.duosecurity.com" style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:5px 8px;font-size:12px;font-family:monospace;box-sizing:border-box;" /></div>'
    + '<button id="duo-keys-save-btn" class="btn-reconnect" style="margin-top:16px;white-space:nowrap;">Save</button>'
    + '</div>'
    + '<div id="duo-keys-status" style="font-size:11px;color:#667788;margin-top:4px;min-height:16px;"></div>'
    + '</div>'
    + '<div class="switch-card" style="margin-bottom:12px;">'
    + '<div class="switch-card-title"><span class="role-tag ' + (stepStatus === 'completed' ? 'pass' : 'cc') + '">' + stepStatus.toUpperCase() + '</span>'
    + '<span style="color:#e0e6ed;font-size:13px;font-weight:600;">duo_setup — Last Run</span>'
    + '<span style="margin-left:auto;font-size:18px;color:' + statusColor + ';">' + statusIcon + '</span></div>'
    + (stepResult
        ? '<div style="font-size:12px;font-family:monospace;color:#c0ccd8;background:#0a1628;border-radius:4px;padding:8px 10px;margin-top:6px;white-space:pre-wrap;word-break:break-all;">'
           + escHtml(stepResult.replace(/\\s*\\|\\s*/g, '\\n')) + '</div>'
         : '<div style="color:#445566;font-size:12px;margin-top:6px;">No result yet — run the pipeline to execute this step.</div>')
     + '</div>'
     + '<div class="switch-card">'
     + '<div class="switch-card-title"><span class="role-tag ' + (samlStatus === 'completed' ? 'pass' : samlStatus === 'failed' ? 'fail' : 'cc') + '">' + (samlStatus || 'pending').toUpperCase() + '</span>'
     + '<span style="color:#e0e6ed;font-size:13px;font-weight:600;">duo_saml_setup — SA+Duo SAML/SCIM</span>'
     + '<span style="margin-left:auto;font-size:18px;color:' + samlColor + ';">' + samlIcon + '</span></div>'
     + '<div style="font-size:11px;color:#667788;margin-top:4px;">Configures Duo as IdP for Secure Access SSO via SAML, and syncs users via SCIM. Requires iDAC URL in Org Credentials.</div>'
     + (samlResult
         ? '<div style="font-size:12px;font-family:monospace;color:#c0ccd8;background:#0a1628;border-radius:4px;padding:8px 10px;margin-top:6px;white-space:pre-wrap;word-break:break-all;">'
           + escHtml(samlResult.replace(/\\s*\\|\\s*/g, '\\n')) + '</div>'
        : '<div style="color:#445566;font-size:12px;margin-top:6px;">Not yet run — click "Setup Duo SAML" to execute.</div>')
    + '</div>';

  // Show action buttons
  const actionsEl = document.getElementById('duo-actions');
  if (actionsEl) {
    actionsEl.style.display = 'flex';
    window._duoSamlCurrentPodId = podId;
  }

  setTimeout(() => {
    const saveBtn = document.getElementById('duo-keys-save-btn');
    if (saveBtn) saveBtn.onclick = async () => {
      const ikey = document.getElementById('duo-ikey-input').value.trim();
      const skey = document.getElementById('duo-skey-input').value.trim();
      const host = document.getElementById('duo-host-input').value.trim();
      const statusEl = document.getElementById('duo-keys-status');
      if (!ikey || !skey || !host) {
        statusEl.style.color = '#ff4757';
        statusEl.textContent = '✗ ikey, skey, and host are all required';
        return;
      }
      statusEl.style.color = '#ffa502';
      statusEl.textContent = 'Saving...';
      try {
        const res = await fetch('/api/pod-duo-keys/' + podId, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({duo_ikey: ikey, duo_skey: skey, duo_host: host})
        });
        const d = await res.json();
        if (d.status === 'ok') {
          window._duoKeysDirty = false;
          statusEl.style.color = '#00e68a';
          statusEl.textContent = '✓ Saved — ready to run duo_setup step';
        } else {
          statusEl.style.color = '#ff4757';
          statusEl.textContent = '✗ Save failed: ' + (d.message || 'unknown error');
        }
      } catch(e) {
        statusEl.style.color = '#ff4757';
        statusEl.textContent = '✗ Save failed: ' + e;
      }
    };
    const ikeyEl = document.getElementById('duo-ikey-input');
    const skeyEl = document.getElementById('duo-skey-input');
    const hostEl = document.getElementById('duo-host-input');
    if (ikeyEl) ikeyEl.addEventListener('input', () => { window._duoKeysDirty = true; });
     if (skeyEl) skeyEl.addEventListener('input', () => { window._duoKeysDirty = true; });
     if (hostEl) hostEl.addEventListener('input', () => { window._duoKeysDirty = true; });
  }, 0);
}

// ── Secure Access Keys Panel ─────────────────────────────────────────────────
async function loadSaPanel(podId) {
  const grid = document.getElementById('sa-grid');
  if (!grid) return;

  let keysD = {sa_org_id: '', sa_api_key: '', sa_api_secret: ''};
  try {
    const kr = await fetch('/api/pod-sa-keys/' + podId);
    keysD = await kr.json();
  } catch(e) {}

  const hasKeys = keysD.sa_api_key && keysD.sa_api_secret;

  grid.innerHTML =
    '<div class="switch-card" style="margin-bottom:12px;">'
    + '<div class="switch-card-title"><span class="role-tag cc">OVERRIDE</span><span style="color:#e0e6ed;font-size:13px;font-weight:600;">Secure Access Credentials — POD Override</span></div>'
    + '<div style="font-size:11px;color:#445566;margin-bottom:6px;">Org-level credentials are used by default. Fill in below only to override for this POD.</div>'
    + '<div style="display:grid;grid-template-columns:1fr 1fr 1fr auto;gap:8px;align-items:center;margin-top:6px;">'
    + '<div><div style="font-size:10px;color:#667788;margin-bottom:3px;text-transform:uppercase;">Org ID</div>'
    + '<input id="sa-orgid-input" type="text" value="' + escHtml(keysD.sa_org_id || '') + '" placeholder="8381539" style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:5px 8px;font-size:12px;font-family:monospace;box-sizing:border-box;" /></div>'
    + '<div><div style="font-size:10px;color:#667788;margin-bottom:3px;text-transform:uppercase;">API Key</div>'
    + '<input id="sa-apikey-input" type="text" value="' + escHtml(keysD.sa_api_key || '') + '" placeholder="6671146f..." style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:5px 8px;font-size:12px;font-family:monospace;box-sizing:border-box;" /></div>'
    + '<div><div style="font-size:10px;color:#667788;margin-bottom:3px;text-transform:uppercase;">API Secret</div>'
    + '<input id="sa-secret-input" type="password" value="' + escHtml(keysD.sa_api_secret || '') + '" placeholder="Secret..." style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:5px 8px;font-size:12px;font-family:monospace;box-sizing:border-box;" /></div>'
    + '<button id="sa-keys-save-btn" class="btn-reconnect" style="margin-top:16px;white-space:nowrap;">Save</button>'
    + '</div>'
    + '<div id="sa-keys-status" style="font-size:11px;color:#667788;margin-top:4px;min-height:16px;">'
    + (hasKeys ? '&#10003; Keys stored in DB' : '') + '</div>'
    + '</div>'
    + '<div class="switch-card">'
    + '<div class="switch-card-title"><span class="role-tag cc">INFO</span><span style="color:#e0e6ed;font-size:13px;font-weight:600;">Automation Status</span></div>'
    + '<div style="font-size:12px;color:#667788;margin-top:6px;">SA SCIM token provisioning and Duo SAML/SCIM integration are automated via the <b>duo_saml_setup</b> pipeline step. Configure iDAC URL in Org Credentials then click "Setup Duo SAML" in the Duo tab.</div>'
    + '</div>';

  setTimeout(() => {
    const saveBtn = document.getElementById('sa-keys-save-btn');
    if (saveBtn) saveBtn.onclick = async () => {
      const org_id = document.getElementById('sa-orgid-input').value.trim();
      const key    = document.getElementById('sa-apikey-input').value.trim();
      const secret = document.getElementById('sa-secret-input').value.trim();
      const statusEl = document.getElementById('sa-keys-status');
      if (!org_id || !key || !secret) {
        statusEl.style.color = '#ff4757';
        statusEl.textContent = '✗ org_id, api_key, and api_secret are all required';
        return;
      }
      statusEl.style.color = '#ffa502';
      statusEl.textContent = 'Saving...';
      try {
        const res = await fetch('/api/pod-sa-keys/' + podId, {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({sa_org_id: org_id, sa_api_key: key, sa_api_secret: secret})
        });
        if (res.ok) {
          statusEl.style.color = '#00e68a';
          statusEl.textContent = '✓ Saved to DB';
        } else {
          statusEl.style.color = '#ff4757';
          statusEl.textContent = '✗ Save failed';
        }
      } catch(e) {
        statusEl.style.color = '#ff4757';
        statusEl.textContent = '✗ ' + e.message;
      }
    };
  }, 0);
}

async function loadSccChecklist(podId) {
  const grid = document.getElementById('scc-grid');
  window._sccCurrentPodId = podId;
  const actionsDiv = document.getElementById('scc-actions');
  if (actionsDiv) actionsDiv.style.display = 'block';
  const [r, ssR, keysR] = await Promise.all([
    fetch('/api/scc/status/' + podId),
    fetch('/api/scc/session-status?pod_id=' + podId),
    fetch('/api/pod-scc-keys/' + podId),
  ]);
  const items = await r.json();
  const map = {};
  items.forEach(i => { map[i.item_key] = i; });
  const sessMap = await ssR.json();
  const sess = sessMap[podId] || {};

  // Load existing SCC keys — but don't overwrite if user is actively typing
  const keysD = await keysR.json();
  if (window._sccKeysDirty) {
    // User is typing — preserve their input, just update key/secret from DOM
    const existingKey = document.getElementById('scc-key-input');
    const existingSecret = document.getElementById('scc-secret-input');
    if (existingKey) keysD.scc_api_key = existingKey.value;
    if (existingSecret) keysD.scc_api_secret = existingSecret.value;
  }

  const allItems = [...SCC_AUTO_ITEMS, ...SCC_MANUAL_ITEMS];
  const completedCount = allItems.filter(i => (map[i.key] || {}).status === 'completed').length;
  const allDone = completedCount === allItems.length;
  const hasFail = allItems.some(i => (map[i.key] || {}).status === 'failed');
  const pct = Math.round(completedCount / allItems.length * 100);
  const barColor = allDone ? '#00e68a' : hasFail ? '#ff4757' : '#445566';
  const statusLabel = allDone ? '✓ All cleared' : hasFail ? ('✗ ' + (allItems.length - completedCount) + ' remaining') : '— pending';
  const statusColor = allDone ? '#00e68a' : hasFail ? '#ff4757' : '#8899aa';

  function sccCheck(item, isManual) {
    const d = map[item.key] || { status: 'pending', detail: '', confirmed_by: '' };
    const done = d.status === 'completed';
    const failed = d.status === 'failed';
    const icon = done ? '✓' : failed ? '✗' : '○';
    const iconColor = done ? '#00e68a' : failed ? '#ff4757' : '#445566';
    const result = d.detail || (done ? 'OK' : failed ? 'FAIL' : '—');
    const confirmedBy = (isManual && d.confirmed_by) ? ' — ' + escHtml(d.confirmed_by) : '';
    const btnId = 'scc-btn-' + item.key;
    const btnHtml = isManual
      ? (done
        ? '<button id="' + btnId + '" class="btn-reconnect" style="background:#3d0a0a;border-color:#ff4757;color:#ff4757;padding:2px 8px;font-size:11px;">Undo</button>'
        : '<button id="' + btnId + '" class="btn-reconnect" style="padding:2px 8px;font-size:11px;">Confirm</button>')
      : '';
    if (isManual) {
      setTimeout(() => {
        const btn = document.getElementById(btnId);
        if (btn) btn.onclick = done
          ? () => sccUnconfirm(podId, item.key)
          : () => sccConfirm(podId, item.key);
      }, 0);
    }
    return '<div class="switch-check" style="flex-direction:column;align-items:flex-start;padding:6px 0;">'
      + '<div style="display:flex;align-items:center;width:100%;">'
      + '<span class="check-icon" style="color:' + iconColor + ';flex-shrink:0;">' + icon + '</span>'
      + '<span style="flex:1;font-size:13px;color:#e0e8f0;margin-left:4px;">' + escHtml(item.label)
      + (isManual ? ' <span style="font-size:10px;color:#445566;background:#112240;padding:1px 4px;border-radius:3px;">manual</span>' : '')
      + '</span>'
      + '<span class="check-result ' + (done ? 'check-pass' : failed ? 'check-fail' : 'check-na') + '" style="display:flex;align-items:center;gap:6px;flex-shrink:0;">'
      + escHtml(result) + confirmedBy + btnHtml
      + '</span>'
      + '</div>'
      + (item.desc ? '<div style="font-size:11px;color:#445566;margin-left:20px;margin-top:2px;line-height:1.4;">' + escHtml(item.desc) + '</div>' : '')
      + '</div>';
  }

  // ── Session freshness indicator ──────────────────────────────────────────


  grid.innerHTML =
    // SCC API Credentials card
    '<div class="switch-card" style="margin-bottom:12px;">'
    + '<div class="switch-card-title"><span class="role-tag cc">KEYS</span><span style="color:#e0e6ed;font-size:13px;font-weight:600;">SCC API Credentials</span></div>'
    + '<div style="display:grid;grid-template-columns:1fr 1fr auto;gap:8px;align-items:center;margin-top:6px;">'
    + '<div><div style="font-size:10px;color:#667788;margin-bottom:3px;text-transform:uppercase;">API Key</div>'
    + '<input id="scc-key-input" type="text" value="' + escHtml(keysD.scc_api_key || '') + '" placeholder="API Key" style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:5px 8px;font-size:12px;font-family:monospace;box-sizing:border-box;" /></div>'
    + '<div><div style="font-size:10px;color:#667788;margin-bottom:3px;text-transform:uppercase;">Key Secret</div>'
    + '<input id="scc-secret-input" type="password" value="' + escHtml(keysD.scc_api_secret || '') + '" placeholder="Key Secret" style="width:100%;background:#0a1628;border:1px solid #1a2d4a;color:#e0e6ed;border-radius:4px;padding:5px 8px;font-size:12px;font-family:monospace;box-sizing:border-box;" /></div>'
    + '<button id="scc-keys-save-btn" class="btn-reconnect" style="margin-top:16px;white-space:nowrap;">Save Keys</button>'
    + '</div>'
    + '<div id="scc-keys-status" style="font-size:11px;color:#667788;margin-top:4px;min-height:16px;"></div>'
    + '</div>'
    // Summary bar
    + '<div style="display:flex;align-items:center;gap:12px;margin-bottom:12px;flex-wrap:wrap;">'
    + '<div style="font-size:13px;font-weight:600;color:' + statusColor + '">' + statusLabel + '</div>'
    + '<div style="flex:1;min-width:80px;"><div style="background:#1a2d4a;border-radius:3px;height:6px;overflow:hidden;"><div style="height:100%;width:' + pct + '%;background:' + barColor + ';border-radius:3px;transition:width 0.5s;"></div></div></div>'
    + '<div style="font-size:11px;color:#667788;white-space:nowrap;">' + completedCount + '/' + allItems.length + '</div>'
    + '</div>'
    + (allDone ? '<div style="padding:8px 12px;background:#00e68a22;border:1px solid #00e68a;border-radius:6px;color:#00e68a;font-size:13px;margin-bottom:12px;">&#x2713; All 13 items confirmed — POD cleared</div>' : '')
    // Unified auto card (all 13 items automated)
    + '<div class="switch-card' + (SCC_AUTO_ITEMS.every(i => (map[i.key]||{}).status==='completed') ? ' pass' : SCC_AUTO_ITEMS.some(i => (map[i.key]||{}).status==='failed') ? ' fail' : '') + '">'
    + '<div class="switch-card-title" style="display:flex;align-items:center;justify-content:space-between;">'
    + '<div><span class="role-tag cc">AUTO</span><span style="color:#e0e6ed;font-size:13px;font-weight:600;">Automated Checks</span></div>'
    + '<button id="scc-auto-reset-btn" class="btn-reconnect" style="font-size:11px;padding:4px 10px;">&#x25B6; Auto-Reset All</button>'
    + '<button id="scc-clear-btn" class="btn-reconnect" style="font-size:11px;padding:4px 10px;background:#1a1a2e;border-color:#445566;color:#8899aa;">&#x2715; Clear Results</button>'
    + '</div>'
    + '<div id="scc-auto-reset-status" style="font-size:11px;color:#667788;min-height:14px;margin-bottom:4px;"></div>'
    + '<div class="switch-bar"><div class="switch-bar-fill" style="width:' + Math.round(SCC_AUTO_ITEMS.filter(i=>(map[i.key]||{}).status==='completed').length/SCC_AUTO_ITEMS.length*100) + '%;background:' + (SCC_AUTO_ITEMS.every(i=>(map[i.key]||{}).status==='completed') ? '#00e68a' : SCC_AUTO_ITEMS.some(i=>(map[i.key]||{}).status==='failed') ? '#ff4757' : '#445566') + '"></div></div>'
    + SCC_AUTO_ITEMS.map(i => sccCheck(i, false)).join('')
    + '</div>';

  setTimeout(() => {
    const autoResetBtn = document.getElementById('scc-auto-reset-btn');
    if (autoResetBtn) autoResetBtn.onclick = () => sccAutoReset(podId);
    const clearBtn = document.getElementById('scc-clear-btn');
    if (clearBtn) clearBtn.onclick = async () => {
      if (!confirm('Clear all SCC checklist results for ' + podId + '?')) return;
      await fetch('/api/scc/clear/' + podId, { method: 'POST' });
      loadSccChecklist(podId);
    };
    const saveBtn = document.getElementById('scc-keys-save-btn');
    if (saveBtn) saveBtn.onclick = async () => {
      const key = document.getElementById('scc-key-input').value.trim();
      const secret = document.getElementById('scc-secret-input').value.trim();
      const statusEl = document.getElementById('scc-keys-status');
      if (!key || !secret) {
        statusEl.style.color = '#ff4757';
        statusEl.textContent = '✗ Both API Key and Secret are required';
        return;
      }
      statusEl.style.color = '#ffa502';
      statusEl.textContent = 'Saving...';
      try {
        const res = await fetch('/api/pod-scc-keys/' + podId, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({scc_api_key: key, scc_api_secret: secret})
        });
        const d = await res.json();
        if (d.status === 'ok') {
          window._sccKeysDirty = false;
          statusEl.style.color = '#00e68a';
          statusEl.textContent = '✓ Saved — ready to Re-check';
        } else {
          statusEl.style.color = '#ff4757';
          statusEl.textContent = '✗ Save failed: ' + (d.message || 'unknown error');
        }
      } catch(e) {
        statusEl.style.color = '#ff4757';
        statusEl.textContent = '✗ Save failed: ' + e;
      }
    };

    // Prevent auto-reload from wiping input fields while user is typing
    const keyInput = document.getElementById('scc-key-input');
    const secretInput = document.getElementById('scc-secret-input');
    if (keyInput) keyInput.addEventListener('input', () => { window._sccKeysDirty = true; });
    if (secretInput) secretInput.addEventListener('input', () => { window._sccKeysDirty = true; });

    // (Refresh SCC Sessions button removed — iDAC login happens on demand)
  }, 0);
}

async function sccConfirm(podId, itemKey) {
  await fetch('/api/scc/confirm/' + podId + '/' + itemKey, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({confirmed_by: 'proctor'}) });
  loadSccChecklist(podId);
}

async function sccAutoReset(podId) {
  const btn = document.getElementById('scc-auto-reset-btn');
  const status = document.getElementById('scc-auto-reset-status');
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Running...'; }
  if (status) { status.style.color = '#ffa502'; status.textContent = 'Automation running — navigating SCC (may take 2-3 min)...'; }
  window._sccResetRunning = true;  // block global load() from re-rendering SCC tab
  try {
    const res = await fetch('/api/scc/manual-reset/' + podId, { method: 'POST' });
    const d = await res.json();
    if (d.status === 'started') {
      if (status) status.textContent = 'Started — items will update as each completes...';
      // Poll checklist every 5s while automation is running
      let polls = 0;
      const poller = setInterval(async () => {
        polls++;
        await loadSccChecklist(podId);
        const st = document.getElementById('scc-auto-reset-status');
        if (st) st.textContent = 'Running... (' + (polls * 5) + 's elapsed)';
        if (polls >= 42) { // 3.5 min max
          clearInterval(poller);
          window._sccResetRunning = false;
          const b = document.getElementById('scc-auto-reset-btn');
          if (b) { b.disabled = false; b.textContent = '▶ Auto-Reset All'; }
          await loadSccChecklist(podId);
          const s = document.getElementById('scc-auto-reset-status');
          if (s) { s.style.color = '#00e68a'; s.textContent = 'Automation complete — check results above'; }
        }
      }, 5000);
    } else {
      window._sccResetRunning = false;
      if (status) { status.style.color = '#ff4757'; status.textContent = 'Failed to start: ' + (d.message || JSON.stringify(d)); }
      if (btn) { btn.disabled = false; btn.textContent = '▶ Auto-Reset All'; }
    }
  } catch(e) {
    window._sccResetRunning = false;
    if (status) { status.style.color = '#ff4757'; status.textContent = 'Error: ' + e; }
    if (btn) { btn.disabled = false; btn.textContent = '▶ Auto-Reset All'; }
  }
}

async function sccUnconfirm(podId, itemKey) {
  await fetch('/api/scc/unconfirm/' + podId + '/' + itemKey, { method: 'POST' });
  loadSccChecklist(podId);
}

async function sccRecheckCurrent() {
  if (window._sccCurrentPodId) sccRecheck(window._sccCurrentPodId);
}

async function duoSamlSetupCurrent() {
  const podId = window._duoSamlCurrentPodId;
  if (!podId) return;
  const grid = document.getElementById('duo-grid');
  await fetch('/api/duo-saml-setup/' + podId, { method: 'POST' });

  // Poll for completion
  let polls = 0;
  const MAX_POLLS = 120; // 10 min max (5s interval)
  const notice = document.createElement('div');
  notice.id = 'duo-saml-status-notice';
  notice.style.cssText = 'padding:10px 0;color:#02c8ff;font-size:13px;';
  notice.textContent = '⟳ Running SA+Duo SAML/SCIM setup (this may take ~60s)...';
  if (grid) grid.prepend(notice);

  const poller = setInterval(async () => {
    polls++;
    try {
      const r = await fetch('/api/pipeline-steps/' + podId);
      const steps = await r.json();
      const s = (steps || []).find(x => x.step_name === 'duo_saml_setup');
      if (s && s.status !== 'running') {
        clearInterval(poller);
        loadDuoPanel(podId);
        return;
      }
      const n = document.getElementById('duo-saml-status-notice');
      if (n) n.textContent = '⟳ Running SA+Duo SAML/SCIM setup (' + (polls * 5) + 's)...';
      if (polls >= MAX_POLLS) {
        clearInterval(poller);
        loadDuoPanel(podId);
      }
    } catch(e) { /* keep polling */ }
  }, 5000);
  window._duoSamlPoller = poller;
}

async function sccRecheck(podId) {
  const grid = document.getElementById('scc-grid');
  await fetch('/api/scc/recheck/' + podId, { method: 'POST' });

  // Poll for completion with timeout
  let polls = 0;
  const MAX_POLLS = 24; // 120s timeout (24 x 5s)
  grid.innerHTML = '<div style="padding:20px;color:#02c8ff;font-size:13px;" id="scc-recheck-status">'
    + '&#8635; Re-checking auto items via API...</div>'
    + '<div style="padding:0 20px;"><button onclick="sccRecheckCancel(&quot;' + podId + '&quot;)" '
    + 'class="btn-reconnect" style="background:#3d0a0a;border-color:#ff4757;color:#ff4757;font-size:11px;margin-top:8px;">&#x2715; Cancel</button></div>';

  window._sccResetRunning = true;  // block global load() from re-rendering SCC tab
  const poller = setInterval(async () => {
    polls++;
    try {
      const r = await fetch('/api/pipeline-steps/' + podId);
      const steps = await r.json();
      const scc = steps.find(s => s.step_name === 'scc_reset_check');
      const statusEl = document.getElementById('scc-recheck-status');
      if (scc && scc.status !== 'running') {
        clearInterval(poller);
        window._sccResetRunning = false;
        loadSccChecklist(podId);
        return;
      }
      if (polls >= MAX_POLLS) {
        clearInterval(poller);
        window._sccResetRunning = false;
        // Write timeout to DB then reload
        await fetch('/api/scc/recheck-timeout/' + podId, { method: 'POST' });
        loadSccChecklist(podId);
        return;
      }
      if (statusEl) statusEl.textContent = '\u21bb Re-checking auto items via API... (' + (polls * 5) + 's)';
    } catch(e) { /* keep polling */ }
  }, 5000);
  window._sccRecheckPoller = poller;
}

async function sccRecheckCancel(podId) {
  if (window._sccRecheckPoller) clearInterval(window._sccRecheckPoller);
  window._sccResetRunning = false;
  await fetch('/api/scc/recheck-timeout/' + podId, { method: 'POST' });
  loadSccChecklist(podId);
}

function switchTab(btn, name) {
  // Kill pollers that belong to the tab we are leaving so they don't
  // bleed data into a tab that is no longer visible.
  if (name !== 'fabric') {
    if (window._fabricPoller) { clearInterval(window._fabricPoller); window._fabricPoller = null; }
    if (window._catcPoll)     { clearInterval(window._catcPoll);     window._catcPoll     = null; }
  }
  if (name !== 'sda') {
    if (window._sdaPoller)    { clearInterval(window._sdaPoller);    window._sdaPoller    = null; }
    if (window._sdaCatcPoll)  { clearInterval(window._sdaCatcPoll);  window._sdaCatcPoll  = null; }
  }
  if (name !== 'cloudfabric') {
    if (window._cfPoller)     { clearInterval(window._cfPoller);     window._cfPoller     = null; }
  }
  if (name !== 'faultlab') {
    if (window._flPoller)     { clearInterval(window._flPoller);     window._flPoller     = null; }
  }
  // Leaving SCC tab — clear the reset-running lock so global load() resumes normally
  if (name !== 'scc') {
    window._sccResetRunning = false;
    if (window._sccRecheckPoller) { clearInterval(window._sccRecheckPoller); window._sccRecheckPoller = null; }
  }

  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');

  const podId = document.getElementById('detail-pod-id').dataset.podId;
  if (name === 'duo')        { if (podId) loadDuoStatus(podId); }
  if (name === 'duoscc')     { if (podId) loadDuoSccStatus(podId); }
  if (name === 'ise')        { if (podId) loadIseStatus(podId); }
  if (name === 'scc')        { if (podId) loadSccChecklist(podId); }
  if (name === 'fabric')     { if (podId) loadFabricStatus(podId); }
  if (name === 'sda')        { if (podId) loadSdaStatus(podId); }
  if (name === 'cloudfabric') { if (podId) loadCloudFabricStatus(podId); }
  if (name === 'faultlab')   { if (podId) loadFaultLab(podId); }
  if (name === 'baseconfig') { if (podId) loadBaseConfig(podId); }
}

const FABRIC_STEPS = [
  "vrf_definitions","multicast_replication","l2vni_vlan_mappings","l3vni_vlans",
  "dag_svis","l3vni_svis","nve_interface","bgp_evpn",
  "spine_external_interface","spine_bgp_sdwan","access_ports",
  "dot1x_security",
  "verify_bgp_evpn","verify_nve_peers"
];
const FABRIC_STEP_LABELS = {
  vrf_definitions: "VRF Definitions",
  multicast_replication: "Multicast Replication",
  l2vni_vlan_mappings: "L2VNI VLAN Mappings",
  l3vni_vlans: "L3VNI VLANs",
  dag_svis: "Anycast Gateway SVIs",
  l3vni_svis: "L3VNI SVIs",
  nve_interface: "NVE Interface",
  bgp_evpn: "BGP EVPN",
  spine_external_interface: "Spine External Interface",
  spine_bgp_sdwan: "Spine BGP SD-WAN",
  access_ports: "Access / AP Ports",
  dot1x_security: "802.1x / IBNS 2.0",
  verify_bgp_evpn: "Verify BGP EVPN",
  verify_nve_peers: "Verify NVE Peers",
};
const FABRIC_STEP_TARGETS = {
  vrf_definitions: "All 3 switches",
  multicast_replication: "Leaf1 + Leaf2",
  l2vni_vlan_mappings: "Leaf1 + Leaf2",
  l3vni_vlans: "All 3 switches",
  dag_svis: "Leaf1 + Leaf2",
  l3vni_svis: "All 3 switches",
  nve_interface: "All 3 switches",
  bgp_evpn: "All 3 switches",
  spine_external_interface: "Border Spine",
  spine_bgp_sdwan: "Border Spine",
  access_ports: "Leaf1 + Leaf2",
  dot1x_security: "Leaf1 + Leaf2",
  verify_bgp_evpn: "Border Spine",
  verify_nve_peers: "Border Spine",
};
const FABRIC_STEP_COMMANDS = {
  verify_bgp_evpn:  "show bgp l2vpn evpn summary",
  verify_nve_peers: "show nve peers",
};

 async function loadFabricStatus(podId) {
   // Kill any stale poller before rendering (e.g. POD switch)
   if (window._fabricPoller) { clearInterval(window._fabricPoller); window._fabricPoller = null; }
   const grid = document.getElementById('fabric-grid');
   if (!podId) { if (grid) grid.innerHTML = '<div style="color:#667788;padding:20px;">No POD selected.</div>'; return; }
   if (!grid._lastHtml) grid.innerHTML = '<div style="color:#667788;font-size:13px;">Loading...</div>';
   const r = await fetch('/api/fabric/status/' + podId);
   const data = await r.json();
   renderFabricGrid(podId, data.steps || {});
   // Start a poller if any step is currently running (mirrors _sdaPoller behaviour)
   const anyRunning = Object.values(data.steps || {}).some(s => (s || {}).status === 'running');
   if (anyRunning) _fabricStartPoller(podId);
 }

 function _fabricStartPoller(podId) {
   if (window._fabricPoller) clearInterval(window._fabricPoller);
   let polls = 0;
   window._fabricPoller = setInterval(async () => {
     polls++;
     const r = await fetch('/api/fabric/status/' + podId);
     const data = await r.json();
     renderFabricGrid(podId, data.steps || {});
     const anyRunning = Object.values(data.steps || {}).some(s => (s || {}).status === 'running');
     if (!anyRunning || polls > 200) {
       clearInterval(window._fabricPoller);
       window._fabricPoller = null;
     }
   }, 3000);
 }

function renderFabricGrid(podId, steps) {
  const grid = document.getElementById('fabric-grid');
  const total = FABRIC_STEPS.length;
  const done    = FABRIC_STEPS.filter(s => (steps[s]||{}).status === 'completed').length;
  const failed  = FABRIC_STEPS.filter(s => (steps[s]||{}).status === 'failed').length;
  const running = FABRIC_STEPS.some(s => (steps[s]||{}).status === 'running');
  const pct     = Math.min(100, Math.round(done / total * 100));
  const barColor = failed ? '#ff4757' : running ? '#02c8ff' : done === total ? '#00e68a' : '#667788';
  const labelText = failed  ? 'Failed at step ' + (done + 1) + '/' + total
                  : running ? 'Running \u2014 ' + done + '/' + total
                  : done === total ? 'Complete! All ' + total + ' steps done'
                  : done === 0    ? 'Not started'
                  : 'Paused \u2014 ' + done + '/' + total;

  let html = '';

  // ── Header row ──────────────────────────────────────────────────────────────
  html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">';
  html += '<span style="font-size:14px;font-weight:600;color:#cdd6e0;">EVPN VXLAN Fabric</span>';
  html += '<div style="display:flex;gap:8px;">';
  html += '<button id="fabric-run-btn" style="background:#02c8ff;color:#000;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">&#9654; Run Fabric</button>';
  html += '<button id="fabric-verify-btn" style="background:#27ae60;color:#fff;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;">&#10003; Verify Only</button>';
  html += '<button id="fabric-reset-btn" style="background:#e74c3c;color:#fff;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;">&#8635; Reset</button>';
  html += '</div></div>';

  // ── Status bar ───────────────────────────────────────────────────────────────
  html += '<div style="margin-bottom:14px;">';
  html += '<div style="display:flex;justify-content:space-between;font-size:11px;color:#8899aa;margin-bottom:4px;">';
  html += '<span>' + labelText
        + cardTimeChip(FABRIC_STEPS.map(n => Object.assign({name: n}, (steps || {})[n] || {})), 'fabric')
        + '</span>';
  html += '<span>' + pct + '% (' + done + '/' + total + ')</span>';
  html += '</div>';
  html += '<div style="background:#0d1117;border-radius:4px;height:8px;overflow:hidden;">';
  html += '<div style="height:100%;border-radius:4px;background:' + barColor + ';width:' + pct + '%;transition:width 0.4s;"></div>';
  html += '</div></div>';

  // ── Config step cards (11) ───────────────────────────────────────────────────
  const configSteps  = FABRIC_STEPS.filter(s => !s.startsWith('verify_'));
  const verifySteps  = FABRIC_STEPS.filter(s =>  s.startsWith('verify_'));

  html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;margin-bottom:12px;">';
  configSteps.forEach((s, i) => {
    const info   = steps[s] || {};
    const st     = info.status || 'pending';
    const result = (info.result || '').substring(0, 200);
    const dur    = formatDur(info.started_at, info.completed_at);
    const cardBorder = st === 'failed'    ? 'border-left:3px solid #ff4757;'
                     : st === 'running'   ? 'border-left:3px solid #02c8ff;'
                     : st === 'completed' ? 'border-left:3px solid #00e68a;' : '';
    html += '<div class="step-card" style="' + cardBorder + '">';
    html += '<div class="step-num">Step ' + (FABRIC_STEPS.indexOf(s)+1) + '/' + total + '</div>';
    html += '<div class="step-name">' + (FABRIC_STEP_LABELS[s]||s) + '</div>';
    html += '<div style="font-size:10px;color:#556677;margin-bottom:3px;">' + (FABRIC_STEP_TARGETS[s]||'') + '</div>';
    html += pipelineBadge(st);
    if (result) html += '<div class="step-result">' + escHtml(result.split('\\n')[0]) + '</div>';
    if (dur)    html += '<div class="step-dur">' + dur + '</div>';
    html += '</div>';
  });
  html += '</div>';

  // ── Verify cards (2) — full width, side by side ───────────────────────────
  html += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">';
  verifySteps.forEach((s) => {
    const info   = steps[s] || {};
    const st     = info.status || 'pending';
    const result = (info.result || '').substring(0, 2000);
    const dur    = formatDur(info.started_at, info.completed_at);
    const cardBorder = st === 'failed'    ? 'border-left:3px solid #ff4757;'
                     : st === 'running'   ? 'border-left:3px solid #02c8ff;'
                     : st === 'completed' ? 'border-left:3px solid #00e68a;' : '';
    html += '<div class="step-card" style="' + cardBorder + 'padding:14px;">';
    html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">';
    html += '<div>';
    html += '<div class="step-num">Step ' + (FABRIC_STEPS.indexOf(s)+1) + '/' + total + '</div>';
    html += '<div class="step-name" style="font-size:13px;">' + (FABRIC_STEP_LABELS[s]||s) + '</div>';
    html += '<div style="font-size:10px;color:#556677;">' + (FABRIC_STEP_TARGETS[s]||'') + '</div>';
    html += '</div>';
    html += '<div style="text-align:right;">';
    html += pipelineBadge(st);
    if (dur) html += '<div class="step-dur">' + dur + '</div>';
    html += '</div></div>';
    if (FABRIC_STEP_COMMANDS[s]) {
      html += '<div style="font-size:10px;color:#02c8ff;font-family:monospace;background:#0a1628;border-radius:3px;padding:3px 7px;margin-bottom:8px;display:inline-block;">' + FABRIC_STEP_COMMANDS[s] + '</div>';
    }
    const parts = result.split('\\n');
    const summary = parts[0];
    const rawOutput = parts.slice(1).join('\\n').trim();
    if (summary) html += '<div class="step-result" style="margin-bottom:6px;">' + summary + '</div>';
    if (rawOutput) {
      html += '<pre style="font-size:10px;color:#aabbcc;background:#060d18;border:1px solid #1e3050;border-radius:4px;padding:8px;height:200px;overflow-y:auto;white-space:pre;margin:0;text-align:left;">' + rawOutput.replace(/</g,'&lt;').replace(/>/g,'&gt;') + '</pre>';
    }
    html += '</div>';
  });
  html += '</div>';

  // Only update DOM if content changed — prevents scroll jump on re-render
  // Also force re-render when podId changes so button handlers are re-attached
  const newHtml = html;
  if (grid._lastHtml === newHtml && grid._lastPodId === podId) return;
  grid._lastHtml = newHtml;
  grid._lastPodId = podId;
  grid.innerHTML = newHtml;

  setTimeout(() => {
    const runBtn    = document.getElementById('fabric-run-btn');
    const resetBtn  = document.getElementById('fabric-reset-btn');
    const verifyBtn = document.getElementById('fabric-verify-btn');
    if (runBtn)    runBtn.onclick    = () => triggerFabric(podId, 'run');
    if (resetBtn)  resetBtn.onclick  = () => { if(confirm('Reset all fabric steps for ' + podId + '?')) triggerFabric(podId, 'reset'); };
    if (verifyBtn) verifyBtn.onclick = () => triggerFabric(podId, 'verify');
  }, 0);

  // Render the CatC tile inside the container we just created
  renderCatcTile(podId);
}

// ── Base Config Reset ─────────────────────────────────────────────────────────

const BASECONFIG_SWITCHES = {
  border_spine: { name: 'Border Spine', ip: '198.18.128.24' },
  leaf1:        { name: 'Leaf 1',        ip: '198.18.128.22' },
  leaf2:        { name: 'Leaf 2',        ip: '198.18.128.23' },
};

// ---------------------------------------------------------------------------
// SDA Fabric Tab
// ---------------------------------------------------------------------------

const SDA_DEPLOY_STEP_KEYS = [
  "discovery","provision","fabric_site","virtual_networks",
  "anycast_gateways","transit","fabric_devices","ise_nads","l3_handoff",
  "configure_handoff_interface","deploy_anycast_gateways",
  "port_assignments","verify"
];
const SDA_DEPLOY_STEP_LABELS = {
  discovery:                    "Discovery (Loopbacks)",
  provision:                    "Provision to MAIN Site",
  fabric_site:                  "Create Fabric Site",
  virtual_networks:             "Create L3 VNs",
  anycast_gateways:             "Anycast Gateways",
  transit:                      "XAR-Transit",
  fabric_devices:               "Fabric Devices",
  ise_nads:                     "Register ISE NADs",
  l3_handoff:                   "L3 Handoff",
  configure_handoff_interface:  "Configure Handoff Interface",
  deploy_anycast_gateways:      "Deploy Anycast Gateways",
  port_assignments:             "Trunk Port Assignments",
  verify:                       "Verify Fabric",
};
const SDA_DEPLOY_STEP_TARGETS = {
  discovery:                    "172.30.255.1–3",
  provision:                    "All 3 switches",
  fabric_site:                  "Site-105/MAIN",
  virtual_networks:             "Main / PROD / IOT",
  anycast_gateways:             "VLAN 10 / 101 / 102",
  transit:                      "BGP ASN 65534",
  fabric_devices:               "Border+CP + Leaf1+Leaf2",
  ise_nads:                     "Loopback0 172.30.255.x",
  l3_handoff:                   "CatC API",
  configure_handoff_interface:  "Gi1/0/48 sub-ints",
  deploy_anycast_gateways:      "CatC → Leaf2 SVIs",
  port_assignments:             "Gi1/0/2 Leaf1+Leaf2",
  verify:                       "Catalyst Center",
};

const SDA_ROLLBACK_STEP_KEYS = [
  "remove_port_assignments","remove_l3_handoffs","restore_handoff_interface",
  "remove_fabric_devices","remove_anycast_gateways","disable_gbac_policy",
  "remove_transit","remove_vn_assignments","remove_virtual_networks",
  "remove_fabric_site","delete_devices","delete_discovery",
  "delete_ise_nads","remove_network_profile"
];
const SDA_ROLLBACK_STEP_LABELS = {
  remove_port_assignments:     "Remove Port Assignments",
  remove_l3_handoffs:          "Remove L3 Handoffs",
  restore_handoff_interface:   "Restore Gi1/0/48 to Trunk",
  remove_fabric_devices:       "Remove Fabric Devices",
  remove_anycast_gateways:     "Remove Anycast Gateways",
  disable_gbac_policy:         "Disable GBAC Policy",
  remove_transit:              "Remove XAR-Transit",
  remove_vn_assignments:       "Remove VN Site Assignments",
  remove_virtual_networks:     "Delete L3 VNs",
  remove_fabric_site:          "Delete Fabric Site",
  delete_devices:              "Delete from Inventory",
  delete_discovery:            "Delete Discovery Job",
  delete_ise_nads:             "Delete ISE NADs",
  remove_network_profile:      "Remove Network Profile",
};
const SDA_ROLLBACK_STEP_TARGETS = {
  remove_port_assignments:     "Gi1/0/2 Leaf1+Leaf2",
  remove_l3_handoffs:          "CatC API",
  restore_handoff_interface:   "Border Spine Gi1/0/48",
  remove_fabric_devices:   "Edge nodes first",
  remove_anycast_gateways: "VLAN 10 / 101 / 102",
  disable_gbac_policy:     "CATC GBAC",
  remove_transit:          "XAR-Transit",
  remove_vn_assignments:   "Main / PROD / IOT",
  remove_virtual_networks: "Main / PROD / IOT",
  remove_fabric_site:      "Site-105/MAIN",
  delete_devices:          "All 3 switches",
  delete_discovery:        "Site-105-Discovery",
  delete_ise_nads:         "ISE loopback NADs",
  remove_network_profile:  "Site network profile",
};

function renderSdaGrid(podId, data) {
  const grid = document.getElementById('sda-grid');
  if (!grid) return;

  const deploy   = data.deploy   || {};
  const rollback = data.rollback || {};

  // ── Compute overall state ────────────────────────────────────────────────
  const dSteps   = SDA_DEPLOY_STEP_KEYS;
  const dDone    = dSteps.filter(s => (deploy[s]||{}).status === 'completed').length;
  const dFailed  = dSteps.filter(s => (deploy[s]||{}).status === 'failed').length;
  const dRunning = dSteps.some(s => (deploy[s]||{}).status === 'running');
  const dTotal   = dSteps.length;
  const dPct     = Math.min(100, Math.round(dDone / dTotal * 100));
  const barColor = dFailed  ? '#ff4757'
                 : dRunning ? '#02c8ff'
                 : dDone === dTotal && dDone > 0 ? '#00e68a' : '#445566';

  // Last run date label — shown when complete so stale data is obvious
  let lastRunSuffix = '';
  if (data.last_run && dDone === dTotal && dDone > 0 && !dRunning) {
    try {
      const d = new Date(data.last_run);
      const today = new Date();
      const isToday = d.toDateString() === today.toDateString();
      if (!isToday) {
        lastRunSuffix = ' \u00b7 last run: ' + d.toLocaleDateString('en-US', {month:'short', day:'numeric', year:'numeric'});
      }
    } catch(e) {}
  }

  const labelText = dFailed  ? 'Failed at step ' + (dDone + 1) + '/' + dTotal
                  : dRunning ? 'Running \u2014 ' + dDone + '/' + dTotal
                  : dDone === dTotal && dDone > 0 ? 'Complete! All ' + dTotal + ' steps done' + lastRunSuffix
                  : dDone === 0 ? 'Not started'
                  : 'Paused \u2014 ' + dDone + '/' + dTotal;

  let html = '';

  // ── CatC Discovery tile container ─────────────────────────────────────────
  html += '<div id="sda-catc-tile-container" style="margin-bottom:14px;"></div>';

  // ── Header row ────────────────────────────────────────────────────────────
  html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">';
  html += '<span style="font-size:14px;font-weight:600;color:#cdd6e0;">SDA Fabric — Deploy</span>';
  html += '<div style="display:flex;gap:8px;">';
  html += '<button id="sda-deploy-btn" style="background:#02c8ff;color:#000;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">&#9654; Run Deploy</button>';
  html += '<button id="sda-rollback-btn" style="background:#e74c3c;color:#fff;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;">&#8635; Rollback</button>';
  html += '<button id="sda-clear-btn" style="background:#1a2d4a;color:#8899aa;border:1px solid #2a3d5a;padding:6px 12px;border-radius:4px;cursor:pointer;font-size:12px;">&#10005; Clear</button>';
  html += '</div></div>';

  // ── Progress bar ──────────────────────────────────────────────────────────
  html += '<div style="margin-bottom:14px;">';
  html += '<div style="display:flex;justify-content:space-between;font-size:11px;color:#8899aa;margin-bottom:4px;">';
  html += '<span id="sda-deploy-label">' + labelText + '</span>';
  html += '<span id="sda-deploy-pct">' + dPct + '% (' + dDone + '/' + dTotal + ')</span>';
  html += '</div>';
  html += '<div style="background:#0d1117;border-radius:4px;height:8px;overflow:hidden;">';
  html += '<div id="sda-deploy-bar" style="height:100%;border-radius:4px;background:' + barColor + ';width:' + dPct + '%;transition:width 0.4s;"></div>';
  html += '</div></div>';

  // ── Deploy step cards ─────────────────────────────────────────────────────
  html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;margin-bottom:18px;">';
  dSteps.forEach((s, i) => {
    const info   = deploy[s] || {};
    const st     = info.status || 'pending';
    const result = (info.result || '').substring(0, 200);
    const dur    = formatDur(info.started_at, info.completed_at);
    const borderColor = st === 'failed' ? '#ff4757' : st === 'running' ? '#02c8ff' : st === 'completed' ? '#00e68a' : 'transparent';
    html += '<div id="sda-card-deploy-' + s + '" class="step-card" style="border-left:3px solid ' + borderColor + ';">';
    html += '<div class="step-num">Step ' + (i + 1) + '/' + dTotal + '</div>';
    html += '<div class="step-name">' + (SDA_DEPLOY_STEP_LABELS[s] || s) + '</div>';
    html += '<div style="font-size:10px;color:#556677;margin-bottom:3px;">' + (SDA_DEPLOY_STEP_TARGETS[s] || '') + '</div>';
    html += '<span class="sda-badge">' + pipelineBadge(st) + '</span>';
    if (result) html += '<div class="step-result">' + escHtml(result.split('\\n')[0]) + '</div>';
    if (dur)    html += '<div class="step-dur">' + dur + '</div>';
    html += '</div>';
  });
  html += '</div>';

  // ── Rollback section ──────────────────────────────────────────────────────
  const rSteps   = SDA_ROLLBACK_STEP_KEYS;
  const rDone    = rSteps.filter(s => (rollback[s]||{}).status === 'completed').length;
  const rFailed  = rSteps.filter(s => (rollback[s]||{}).status === 'failed').length;
  const rRunning = rSteps.some(s => (rollback[s]||{}).status === 'running');
  const rTotal   = rSteps.length;
  const rPct     = Math.min(100, Math.round(rDone / rTotal * 100));
  const rBarColor = rFailed  ? '#ff4757' : rRunning ? '#e67e22' : rDone === rTotal && rDone > 0 ? '#00e68a' : '#445566';
  const rLabel    = rFailed  ? 'Rollback failed at step ' + (rDone + 1) + '/' + rTotal
                  : rRunning ? 'Rolling back \u2014 ' + rDone + '/' + rTotal
                  : rDone === rTotal && rDone > 0 ? 'Rollback complete! All ' + rTotal + ' steps done'
                  : rDone === 0 ? 'Not started'
                  : 'Paused \u2014 ' + rDone + '/' + rTotal;

  html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">';
  html += '<span style="font-size:13px;font-weight:600;color:#cdd6e0;">Rollback</span>';
  html += '<span style="font-size:11px;color:#8899aa;">' + rPct + '% (' + rDone + '/' + rTotal + ')</span>';
  html += '</div>';
  html += '<div style="background:#0d1117;border-radius:4px;height:5px;overflow:hidden;margin-bottom:10px;">';
  html += '<div style="height:100%;border-radius:4px;background:' + rBarColor + ';width:' + rPct + '%;transition:width 0.4s;"></div>';
  html += '</div>';
  html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;">';
  rSteps.forEach((s, i) => {
    const info   = rollback[s] || {};
    const st     = info.status || 'pending';
    const result = (info.result || '').substring(0, 200);
    const dur    = formatDur(info.started_at, info.completed_at);
    const borderColor = st === 'failed' ? '#ff4757' : st === 'running' ? '#e67e22' : st === 'completed' ? '#00e68a' : 'transparent';
    html += '<div id="sda-card-rollback-' + s + '" class="step-card" style="border-left:3px solid ' + borderColor + ';">';
    html += '<div class="step-num">Step ' + (i + 1) + '/' + rTotal + '</div>';
    html += '<div class="step-name">' + (SDA_ROLLBACK_STEP_LABELS[s] || s) + '</div>';
    html += '<div style="font-size:10px;color:#556677;margin-bottom:3px;">' + (SDA_ROLLBACK_STEP_TARGETS[s] || '') + '</div>';
    html += '<span class="sda-badge">' + pipelineBadge(st) + '</span>';
    if (result) html += '<div class="step-result">' + escHtml(result.split('\\n')[0]) + '</div>';
    if (dur)    html += '<div class="step-dur">' + dur + '</div>';
    html += '</div>';
  });
  html += '</div>';

  if (grid._lastHtml === html && grid._lastPodId === podId) return;
  grid._lastHtml = html;
  grid._lastPodId = podId;
  grid.innerHTML = html;

  // Wire buttons
  setTimeout(() => {
    const deployBtn   = document.getElementById('sda-deploy-btn');
    const rollbackBtn = document.getElementById('sda-rollback-btn');
    const clearBtn    = document.getElementById('sda-clear-btn');
    if (deployBtn)   deployBtn.onclick   = () => triggerSda(podId, 'deploy');
    if (rollbackBtn) rollbackBtn.onclick = () => { if (confirm('Roll back SDA fabric for ' + podId + '? This will remove all SDA config.')) triggerSda(podId, 'rollback'); };
    if (clearBtn)    clearBtn.onclick    = () => clearSda(podId);
  }, 0);

  // Render CatC tile inside the container we just created
  renderSdaCatcTile(podId);
}

function renderSdaCatcTile(podId) {
  const container = document.getElementById('sda-catc-tile-container');
  if (!container || !podId) return;

  // Re-initialize if podId changed — avoids stale closure on buttons when switching PODs
  if (container._initialized && container._podId === podId) {
    loadSdaCatcStatus(podId);
    return;
  }
  container._initialized = true;
  container._podId = podId;
  // Clear any stale poll from previous POD
  if (window._sdaCatcPoll) { clearInterval(window._sdaCatcPoll); window._sdaCatcPoll = null; }
  container.innerHTML =
      '<div style="background:#0a1628;border:1px solid #1a2d4a;border-radius:8px;padding:14px;">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">' +
          '<div>' +
            '<span style="font-size:13px;font-weight:600;color:#cdd6e0;">Catalyst Center Discovery</span>' +
            '<span style="font-size:10px;color:#667788;margin-left:8px;">198.18.5.100</span>' +
          '</div>' +
          '<div style="display:flex;gap:6px;">' +
            '<button id="sda-catc-discover-btn" style="background:#7b4fff;color:#fff;border:none;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">&#128269; Discover</button>' +
            '<button id="sda-catc-rerun-btn" style="background:#1a2d4a;color:#8899aa;border:1px solid #2a3d5a;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px;">&#8635; Re-run</button>' +
            '<button id="sda-catc-reset-btn" style="background:#1a2d4a;color:#e74c3c;border:1px solid #e74c3c;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px;">&#10006; Reset</button>' +
          '</div>' +
        '</div>' +
        '<div id="sda-catc-progress-area"></div>' +
      '</div>';

  document.getElementById('sda-catc-discover-btn').addEventListener('click', () => triggerSdaCatcDiscover(podId));
  document.getElementById('sda-catc-rerun-btn').addEventListener('click',    () => triggerSdaCatcDiscover(podId));
  document.getElementById('sda-catc-reset-btn').addEventListener('click',    () => resetSdaCatcDiscover(podId));

  loadSdaCatcStatus(podId);
}

async function loadSdaCatcStatus(podId) {
  let data;
  try { data = await fetch('/api/catc/status/' + podId).then(r => r.json()); }
  catch(e) { return null; }

  const steps   = data.steps   || [];
  const done    = data.done    || 0;
  const total   = data.total   || 6;
  const overall = data.overall || 'pending';
  const pct      = total > 0 ? Math.round(done / total * 100) : 0;
  const barColor = overall === 'completed' ? '#00e68a' : overall === 'failed' ? '#ff4757' : overall === 'running' ? '#02c8ff' : '#445566';
  const labelText = overall === 'completed' ? 'Complete \u2014 all ' + total + ' steps done'
                  : overall === 'failed'    ? 'Failed'
                  : overall === 'running'   ? 'Running...'
                  : 'Not started';

  let h = '';
  h += '<div style="margin-bottom:10px;">';
  h += '<div style="display:flex;justify-content:space-between;font-size:11px;color:#8899aa;margin-bottom:4px;">';
  h += '<span>' + labelText + '</span><span>' + pct + '% (' + done + '/' + total + ')</span>';
  h += '</div>';
  h += '<div style="background:#0d1117;border-radius:4px;height:6px;overflow:hidden;">';
  h += '<div style="height:100%;border-radius:4px;background:' + barColor + ';width:' + pct + '%;transition:width 0.4s;"></div>';
  h += '</div></div>';
  h += '<div style="display:flex;flex-direction:column;gap:5px;">';
  steps.forEach(s => {
    const icon  = s.status === 'completed' ? '&#10003;' : s.status === 'failed' ? '&#10007;' : s.status === 'running' ? '&#9696;' : '&#9675;';
    const color = s.status === 'completed' ? '#00e68a'  : s.status === 'failed' ? '#ff4757'  : s.status === 'running' ? '#02c8ff' : '#445566';
    h += '<div style="display:flex;align-items:flex-start;gap:8px;font-size:11px;">';
    h += '<span style="color:' + color + ';min-width:12px;margin-top:1px;">' + icon + '</span>';
    h += '<span style="color:#cdd6e0;min-width:170px;">' + s.label + '</span>';
    if (s.message) h += '<span style="color:#8899aa;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + s.message.replace(/"/g, '&quot;') + '">' + s.message + '</span>';
    h += '</div>';
  });
  h += '</div>';

  const area = document.getElementById('sda-catc-progress-area');
  if (area) area.innerHTML = h;
  return data;
}

async function triggerSdaCatcDiscover(podId) {
  // Clear any stale poll (re-click or POD switch mid-run)
  if (window._sdaCatcPoll) { clearInterval(window._sdaCatcPoll); window._sdaCatcPoll = null; }

  const btn   = document.getElementById('sda-catc-discover-btn');
  const rerun = document.getElementById('sda-catc-rerun-btn');
  const area  = document.getElementById('sda-catc-progress-area');
  if (btn)   { btn.disabled   = true;  btn.textContent = 'Running...'; }
  if (rerun) { rerun.disabled = true; }
  if (area)  { area.innerHTML = '<div style="color:#8899aa;font-size:11px;">Starting...</div>'; }

  const r = await fetch('/api/catc/discover/' + podId, { method: 'POST' });
  const resp = await r.json();
  if (resp.status === 'error') {
    if (area) area.innerHTML = '<div style="color:#ff4757;font-size:11px;">&#10007; ' + (resp.message || 'Error') + '</div>';
    if (btn)   { btn.disabled = false;   btn.innerHTML = '&#128269; Discover'; }
    if (rerun) { rerun.disabled = false; }
    return;
  }

  let polls = 0;
  window._sdaCatcPoll = setInterval(async () => {
    polls++;
    const sr = await loadSdaCatcStatus(podId);
    if (!sr || !sr.running || polls >= 60) {
      clearInterval(window._sdaCatcPoll);
      window._sdaCatcPoll = null;
      // Final refresh to ensure terminal state is rendered
      await loadSdaCatcStatus(podId);
      if (btn)   { btn.disabled = false;   btn.innerHTML = '&#128269; Discover'; }
      if (rerun) { rerun.disabled = false; }
    }
  }, 3000);
}

async function resetSdaCatcDiscover(podId) {
  if (!confirm('Reset Catalyst Center discovery for ' + podId + '? This clears the step log so you can re-run from scratch.')) return;
  const btn  = document.getElementById('sda-catc-reset-btn');
  const area = document.getElementById('sda-catc-progress-area');
  if (btn)  { btn.disabled = true; btn.textContent = 'Resetting...'; }
  await fetch('/api/catc/clear/' + podId, { method: 'POST' });
  if (area) area.innerHTML = '<div style="color:#8899aa;font-size:11px;">Reset — ready to discover.</div>';
  if (btn)  { btn.disabled = false; btn.innerHTML = '&#10006; Reset'; }
  loadSdaCatcStatus(podId);
}

async function loadSdaStatus(podId) {
  // Always kill any stale poller from a previous POD before rendering
  if (window._sdaPoller) { clearInterval(window._sdaPoller); window._sdaPoller = null; }
  const grid = document.getElementById('sda-grid');
  if (!podId) { if (grid) grid.innerHTML = '<div style="color:#667788;padding:20px;">No POD selected.</div>'; return; }
  const data = await fetch('/api/sda/status/' + podId).then(r => r.json());
  renderSdaGrid(podId, data);
  // Only start poller if something is genuinely running
  const isRunning = s => (s || {}).status === 'running';
  const anyRunning = [...Object.values(data.deploy || {}), ...Object.values(data.rollback || {})].some(isRunning);
  if (anyRunning) _sdaStartPoller(podId);
}

function _sdaStartPoller(podId) {
  if (window._sdaPoller) clearInterval(window._sdaPoller);
  let polls = 0;
  const isRunning = s => (s || {}).status === 'running';
  window._sdaPoller = setInterval(async () => {
    polls++;
    const data = await fetch('/api/sda/status/' + podId).then(r => r.json());
    const anyRunning = [...Object.values(data.deploy || {}), ...Object.values(data.rollback || {})].some(isRunning);
    if (!anyRunning || polls > 300) {
      clearInterval(window._sdaPoller);
      window._sdaPoller = null;
      renderSdaGrid(podId, data);
      return;
    }
    _sdaUpdateCards(data);
  }, 3000);
}

function _sdaUpdateCards(data) {
  const deploy   = data.deploy   || {};
  const rollback = data.rollback || {};

  // Update progress bar text + fill
  const dSteps  = SDA_DEPLOY_STEP_KEYS;
  const dDone   = dSteps.filter(s => (deploy[s]||{}).status === 'completed').length;
  const dFailed = dSteps.filter(s => (deploy[s]||{}).status === 'failed').length > 0;
  const dRun    = dSteps.some(s => (deploy[s]||{}).status === 'running');
  const dTotal  = dSteps.length;
  const dPct    = Math.min(100, Math.round(dDone / dTotal * 100));
  const barColor = dFailed ? '#ff4757' : dRun ? '#02c8ff' : dDone === dTotal && dDone > 0 ? '#00e68a' : '#445566';
  const labelText = dFailed ? 'Failed at step ' + (dDone + 1) + '/' + dTotal
                  : dRun    ? 'Running \u2014 ' + dDone + '/' + dTotal
                  : dDone === dTotal && dDone > 0 ? 'Complete! All ' + dTotal + ' steps done'
                  : dDone === 0 ? 'Not started' : 'Paused \u2014 ' + dDone + '/' + dTotal;

  const bar = document.getElementById('sda-deploy-bar');
  const barLabel = document.getElementById('sda-deploy-label');
  const barPct   = document.getElementById('sda-deploy-pct');
  if (bar)      { bar.style.width = dPct + '%'; bar.style.background = barColor; }
  if (barLabel) barLabel.textContent = labelText;
  if (barPct)   barPct.textContent   = dPct + '% (' + dDone + '/' + dTotal + ')';

  // Update each deploy step card in-place
  dSteps.forEach(s => {
    const info = deploy[s] || {};
    const st   = info.status || 'pending';
    const card = document.getElementById('sda-card-deploy-' + s);
    if (!card) return;
    const borderColor = st === 'failed' ? '#ff4757' : st === 'running' ? '#02c8ff' : st === 'completed' ? '#00e68a' : 'transparent';
    card.style.borderLeftColor = borderColor;
    const badge = card.querySelector('.sda-badge');
    if (badge) badge.outerHTML = '<span class="sda-badge">' + pipelineBadge(st) + '</span>';
    const res = card.querySelector('.step-result');
    const resText = (info.result || '').substring(0, 200).split('\\n')[0];
    if (res) res.textContent = resText;
    else if (resText) {
      const dur = card.querySelector('.step-dur');
      if (dur) dur.insertAdjacentHTML('beforebegin', '<div class="step-result">' + escHtml(resText) + '</div>');
    }
  });

  // Update rollback cards
  const rSteps = SDA_ROLLBACK_STEP_KEYS;
  rSteps.forEach(s => {
    const info = rollback[s] || {};
    const st   = info.status || 'pending';
    const card = document.getElementById('sda-card-rollback-' + s);
    if (!card) return;
    const borderColor = st === 'failed' ? '#ff4757' : st === 'running' ? '#e67e22' : st === 'completed' ? '#00e68a' : 'transparent';
    card.style.borderLeftColor = borderColor;
    const badge = card.querySelector('.sda-badge');
    if (badge) badge.outerHTML = '<span class="sda-badge">' + pipelineBadge(st) + '</span>';
  });
}

async function triggerSda(podId, action) {
  const grid = document.getElementById('sda-grid');
  if (grid) grid._lastHtml = null;
  await fetch('/api/sda/clear/' + podId, { method: 'POST' });
  await fetch('/api/sda/' + action + '/' + podId, { method: 'POST', headers: {'Content-Type':'application/json'}, body: '{}' });
  _sdaStartPoller(podId);
}

async function clearSda(podId) {
  await fetch('/api/sda/clear/' + podId, { method: 'POST' });
  loadSdaStatus(podId);
}

// ---------------------------------------------------------------------------
// Cloud Fabric Tab (cloud_fabric.py — Meraki-managed EVPN fabric)
// ---------------------------------------------------------------------------

const CF_DEPLOY_STEPS = [
  ["meraki_connect",        "Cloud-Manage Switches",  "service meraki connect (OOB SSH)", "A. Dashboard & ISE prep"],
  ["claim_devices",         "Claim + Add to SITE_105", "Cloud configuration mode",        ""],
  ["name_switches",         "Name Switches",           "Site_105-Border-Spine / Leaf1/2", ""],
  ["mgmt_interfaces",       "Static Mgmt Interfaces",  "VLAN 1 .53 / .51 / .52",          ""],
  ["ise_nads",              "ISE Network Devices",     "198.18.1.51-53 RADIUS",           ""],
  ["ise_meraki_integration", "ISE ↔ Meraki Integration", "PseudoCo_Cloud_Networking, 3 SGTs", ""],
  ["adaptive_groups_check", "ISE SGT Sync Check",      "Main 16 / Production 19 / IoT 18", ""],
  ["vlan_profile",          "Named VLANs",             "10 / 101 / 102 + SGTs",           ""],
  ["access_policy",         "Access Policy",           "PseudoCo_ISE (Hybrid, Multi-Auth)", ""],
  ["access_ports",          "Workstation Ports",       "Leaf1+Leaf2 ports 1, 3",          ""],
  ["underlay_links",        "Routed Underlay",         "4 x /31, OSPF area 0 P2P",        "B. Routed underlay"],
  ["transit_interface",     "Shared-Services Transit", "Border VLAN 5 192.168.255.7/31",  ""],
  ["static_route",          "Shared-Services Route",   "198.18.5.0/24 via .6",            ""],
  ["verify_ospf",           "Verify OSPF",             "Leaf1 + Leaf2 FULL",              ""],
  ["fabric_vrfs",           "Fabric VRFs",             "Main / PROD / IOT (create if missing)", "C. Fabric build & deploy (Dashboard session)"],
  ["fabric_create",         "Create Fabric (Staged)",  "ASN 65535, roles, VRFs, border", ""],
  ["fabric_subnets",        "Fabric Subnets",          "10 / 101 / 102 anycast, both leaves", ""],
  ["fabric_deploy",         "Deploy Fabric",           "Wait for Deployed / Success",     ""],
  ["verify_fabric",         "Verify Fabric",           "3 VRFs, 6 subnets, eBGP 3/3",     ""],
];
const CF_ROLLBACK_STEPS = [
  ["delete_fabric",   "Delete Fabric",       "PseudoCo_Cloud_Fabric"],
  ["delete_ise_meraki", "Delete ISE Integration", "PseudoCo_Cloud_Networking"],
  ["remove_devices",  "Remove from Network", "SITE_105"],
  ["release_devices", "Unclaim from Org",    "Org inventory"],
  ["delete_vrfs",     "Delete VRFs",         "Main / PROD / IOT"],
];
const CF_ROLE_LABELS = { border_spine: "Border-Spine", leaf1: "Leaf1", leaf2: "Leaf2" };

function _cfColor(st, runColor) {
  return st === 'failed' ? '#ff4757' : st === 'running' ? runColor : st === 'completed' ? '#00e68a' : 'transparent';
}

function _cfCard(prefix, info, idx, total, label, target, runColor) {
  const st  = info.status || 'pending';
  const res = (info.result || '').substring(0, 200).split('\\n')[0];
  const dur = formatDur(info.started_at, info.completed_at);
  let h = '<div id="' + prefix + '" class="step-card" style="border-left:3px solid ' + _cfColor(st, runColor) + ';">';
  h += '<div class="step-num">Step ' + idx + '/' + total + '</div>';
  h += '<div class="step-name">' + label + '</div>';
  h += '<div style="font-size:10px;color:#556677;margin-bottom:3px;">' + target + '</div>';
  h += '<span class="cf-badge">' + pipelineBadge(st) + '</span>';
  if (res) h += '<div class="step-result">' + escHtml(res) + '</div>';
  if (dur) h += '<div class="step-dur">' + dur + '</div>';
  return h + '</div>';
}

function _cfProgress(deploy) {
  const keys    = CF_DEPLOY_STEPS.map(s => s[0]);
  const done    = keys.filter(k => (deploy[k]||{}).status === 'completed').length;
  const failed  = keys.some(k => (deploy[k]||{}).status === 'failed');
  const running = keys.some(k => (deploy[k]||{}).status === 'running');
  const total   = keys.length;
  const pct     = Math.min(100, Math.round(done / total * 100));
  const color   = failed ? '#ff4757' : running ? '#02c8ff' : done === total ? '#00e68a' : '#445566';
  const label   = failed  ? 'Failed at step ' + (done + 1) + '/' + total
                : running ? 'Running — ' + done + '/' + total
                : done === total ? 'Complete! All ' + total + ' steps done'
                : done === 0 ? 'Not started' : 'Paused — ' + done + '/' + total;
  return { done, total, pct, color, label, failed };
}

function renderCloudFabricGrid(podId, data) {
  const grid = document.getElementById('cloudfabric-grid');
  if (!grid) return;
  const deploy   = data.deploy   || {};
  const rollback = data.rollback || {};
  const devices  = data.devices  || {};
  const p = _cfProgress(deploy);

  let html = '';
  if ((data.missing_secrets || []).length) {
    html += '<div style="background:#3a1d1d;border:1px solid #ff4757;color:#ffb3ba;padding:8px 12px;border-radius:4px;font-size:12px;margin-bottom:10px;">'
         + 'Set ' + escHtml(data.missing_secrets.join(', ')) + ' in the dashboard environment or .env before running.</div>';
  }
  html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">';
  html += '<span style="font-size:14px;font-weight:600;color:#cdd6e0;">Cloud Fabric — Deploy</span>';
  html += '<div style="display:flex;gap:8px;">';
  html += '<button id="cf-deploy-btn" style="background:#02c8ff;color:#000;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">&#9654; ' + (p.done > 0 && p.done < p.total ? 'Resume' : 'Run Deploy') + '</button>';
  html += '<button id="cf-rollback-btn" style="background:#e74c3c;color:#fff;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;">&#8635; Rollback</button>';
  html += '<button id="cf-clear-btn" style="background:#1a2d4a;color:#8899aa;border:1px solid #2a3d5a;padding:6px 12px;border-radius:4px;cursor:pointer;font-size:12px;">&#10005; Clear</button>';
  html += '</div></div>';

  // Cloud IDs captured from `show meraki connect`
  const ids = Object.keys(CF_ROLE_LABELS).filter(r => devices[r]);
  html += '<div style="font-size:11px;color:#8899aa;margin-bottom:10px;">Cloud IDs: '
       + (ids.length ? ids.map(r => CF_ROLE_LABELS[r] + ' <code style="color:#cdd6e0;">' + escHtml(devices[r]) + '</code>').join(' &middot; ')
                     : '<span style="color:#556677;">not captured yet</span>') + '</div>';

  html += '<div style="margin-bottom:14px;">';
  html += '<div style="display:flex;justify-content:space-between;font-size:11px;color:#8899aa;margin-bottom:4px;">';
  html += '<span id="cf-deploy-label">' + p.label + '</span>';
  html += '<span id="cf-deploy-pct">' + p.pct + '% (' + p.done + '/' + p.total + ')</span></div>';
  html += '<div style="background:#0d1117;border-radius:4px;height:8px;overflow:hidden;">';
  html += '<div id="cf-deploy-bar" style="height:100%;border-radius:4px;background:' + p.color + ';width:' + p.pct + '%;transition:width 0.4s;"></div>';
  html += '</div></div>';

  let open = false;
  CF_DEPLOY_STEPS.forEach((s, i) => {
    if (s[3]) {
      if (open) html += '</div>';
      html += '<div style="font-size:12px;font-weight:600;color:#8899aa;margin:6px 0;">' + s[3] + '</div>';
      html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;margin-bottom:12px;">';
      open = true;
    }
    html += _cfCard('cf-card-deploy-' + s[0], deploy[s[0]] || {}, i + 1, CF_DEPLOY_STEPS.length, s[1], s[2], '#02c8ff');
  });
  if (open) html += '</div>';
  html += '<div style="margin-bottom:6px;"></div>';

  html += '<div style="font-size:13px;font-weight:600;color:#cdd6e0;margin-bottom:8px;">Rollback</div>';
  html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;">';
  CF_ROLLBACK_STEPS.forEach((s, i) => {
    html += _cfCard('cf-card-rollback-' + s[0], rollback[s[0]] || {}, i + 1, CF_ROLLBACK_STEPS.length, s[1], s[2], '#e67e22');
  });
  html += '</div>';

  // Before the unchanged-html early return: the log moves even when no card does.
  pollCloudFabricLogs(podId);
  wireCloudFabricLogControls();
  if (grid._lastHtml === html && grid._lastPodId === podId) return;
  grid._lastHtml = html;
  grid._lastPodId = podId;
  grid.innerHTML = html;

  setTimeout(() => {
    const d = document.getElementById('cf-deploy-btn');
    const r = document.getElementById('cf-rollback-btn');
    const c = document.getElementById('cf-clear-btn');
    if (d) d.onclick = () => triggerCloudFabric(podId, 'deploy');
    if (r) r.onclick = () => { if (confirm('Roll back the Cloud Fabric for ' + podId + '? The fabric is deleted, then the three switches are removed from SITE_105 and unclaimed from the org.')) triggerCloudFabric(podId, 'rollback'); };
    if (c) c.onclick = () => clearCloudFabric(podId);
  }, 0);
}

// ── Cloud Fabric live log panel ── mirrors the ISE card: incremental by id.
async function pollCloudFabricLogs(podId) {
  const wrap = document.getElementById('cloudfabric-log-wrap');
  const pre  = document.getElementById('cloudfabric-log');
  if (!wrap || !pre) return;
  if (window._cfLogPod !== podId) {         // POD switched — start clean
    window._cfLogPod = podId;
    window._cfLogSince = 0;
    pre.textContent = '';
  }
  try {
    const r = await fetch('/api/cloudfabric/logs/' + podId + '?since=' + (window._cfLogSince || 0));
    if (!r.ok) return;
    const d = await r.json();
    wrap.style.display = 'block';
    if (d.lines && d.lines.length) {
      const follow = document.getElementById('cloudfabric-log-follow');
      const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      d.lines.forEach(l => {
        const t = (l.timestamp || '').substring(11, 19);
        const line = (l.log_line || '').replace('[cloudfabric/log] ', '');
        pre.textContent += (t ? t + '  ' : '') + line + String.fromCharCode(10);
      });
      window._cfLogSince = d.last_id;
      if (!follow || (follow.checked && atBottom)) pre.scrollTop = pre.scrollHeight;
    }
  } catch (e) { /* transient fetch error — next tick retries */ }
}

function wireCloudFabricLogControls() {
  const clr = document.getElementById('cloudfabric-log-clear');
  if (clr && !clr._wired) {
    clr._wired = true;
    clr.onclick = () => {
      const pre = document.getElementById('cloudfabric-log');
      if (pre) pre.textContent = '';
    };
  }
}

function _cfAnyRunning(data) {
  return [...Object.values(data.deploy || {}), ...Object.values(data.rollback || {})].some(s => (s || {}).status === 'running');
}

async function loadCloudFabricStatus(podId) {
  if (window._cfPoller) { clearInterval(window._cfPoller); window._cfPoller = null; }
  const grid = document.getElementById('cloudfabric-grid');
  if (!podId) { if (grid) grid.innerHTML = '<div style="color:#667788;padding:20px;">No POD selected.</div>'; return; }
  const data = await fetch('/api/cloudfabric/status/' + podId).then(r => r.json());
  renderCloudFabricGrid(podId, data);
  if (_cfAnyRunning(data)) _cfStartPoller(podId);
}

function _cfStartPoller(podId) {
  if (window._cfPoller) clearInterval(window._cfPoller);
  // claim_devices waits up to 20 min for the factory-reset switches, and
  // meraki_connect / verify_ospf up to 10 each — keep polling for an hour.
  let polls = 0;
  window._cfPoller = setInterval(async () => {
    polls++;
    const data = await fetch('/api/cloudfabric/status/' + podId).then(r => r.json());
    if (!_cfAnyRunning(data) || polls > 1200) {
      clearInterval(window._cfPoller);
      window._cfPoller = null;
    }
    renderCloudFabricGrid(podId, data);
  }, 3000);
}

async function triggerCloudFabric(podId, action) {
  const grid = document.getElementById('cloudfabric-grid');
  if (grid) grid._lastHtml = null;
  const r = await fetch('/api/cloudfabric/' + action + '/' + podId, { method: 'POST', headers: {'Content-Type':'application/json'}, body: '{}' });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { alert(j.message || ('Cloud Fabric ' + action + ' failed to start')); return; }
  _cfStartPoller(podId);
}

async function clearCloudFabric(podId) {
  await fetch('/api/cloudfabric/clear/' + podId, { method: 'POST' });
  const pre = document.getElementById('cloudfabric-log');
  if (pre) pre.textContent = '';
  window._cfLogSince = 0;
  loadCloudFabricStatus(podId);
}

// ── Fault Lab JS ──────────────────────────────────────────────────────────────
// Per-POD tab (#faultlab-panel) and the class-wide section (#faultlab-class-body).
// Both render the same scenario cards (_flScenarioCard) from the same target
// options (_flOptionsFor), so a new scenario or target kind shows up in both.
// Handlers are attached after render; no inline onclick strings.

let _flScenarios = null;          // [{name, label, target_kind, summary, symptoms}]
let _flDefaultTtl = 30;
const FL_STATUS_COLORS = { active: '#ffa502', injecting: '#02c8ff', reverting: '#02c8ff', revert_failed: '#ef4444' };
const FL_INPUT_STYLE = 'background:#0d1117;border:1px solid #1c2733;color:#cdd6e0;border-radius:4px;padding:4px 6px;font-size:12px;';
const FL_KIND_LABELS = { ssid: 'SSIDs', leaf: 'Leaf switches', dns_server: 'DNS server' };
const FL_LOG_STYLE = 'background:#0d1117;border:1px solid #1c2733;border-radius:6px;padding:10px 12px;margin:0;max-height:220px;overflow:auto;font-size:11px;line-height:1.5;color:#9fb0c0;white-space:pre-wrap;word-break:break-word;';
const FL_HEAD_STYLE = 'font-size:12px;font-weight:600;color:#cdd6e0;margin-bottom:6px;';

// Re-read on every panel/tab open: a page left open across a dashboard restart
// would otherwise keep showing the scenarios it first loaded.
async function _flLoadScenarios() {
  const j = await fetch('/api/faultlab/scenarios').then(r => r.json());
  _flScenarios = j.scenarios || [];
  _flDefaultTtl = j.default_ttl || 30;
}

function _flKinds() { return Array.from(new Set(_flScenarios.map(s => s.target_kind))); }

function _flAttr(v) { return escHtml(String(v)).replace(/"/g, '&quot;'); }

function _flBtn(label, color, attrs) {
  return '<button ' + attrs + ' style="background:#0d1e30;border:1px solid ' + color + ';color:' + color +
    ';padding:4px 11px;border-radius:4px;cursor:pointer;font-size:11px;">' + label + '</button>';
}

function _flRemaining(iso) {
  const t = Date.parse(iso || '');
  if (isNaN(t)) return '';
  const mins = Math.round((t - Date.now()) / 60000);
  return mins > 0 ? 'in ' + mins + ' min' : 'due now';
}

// The one place a POD's target list becomes picker options. `key` is the same
// across PODs built from the same template (SSID slot, leaf role), which is what
// the class panel's "set all" matches on.
function _flOptionsFor(kind, targets) {
  targets = targets || [];
  if (kind === 'ssid') {
    // "All SSIDs" first and selected by default: one fault per enabled SSID in the org.
    const all = [], opts = [];
    targets.forEach(n => n.ssids.forEach(s => {
      const t = { network_id: n.network_id, ssid: s.number };
      all.push(t);
      opts.push({ key: 'ssid:' + s.name, targets: [t], text: s.name + ' (' + n.network_name + ')' });
    }));
    if (all.length) opts.unshift({ key: 'ssid:all', targets: all, text: 'All SSIDs (' + all.length + ')' });
    return opts;
  }
  if (kind === 'dns_server') {
    return targets.map(d => ({ key: 'dns_server:' + d.name, targets: [{ server: d.server }],
      text: d.name + ' DNS (' + d.server + ') for wired hosts' }));
  }
  if (kind === 'leaf') {
    const opts = targets.map(l => ({ key: 'leaf:' + (l.role || l.name.toLowerCase()),
      targets: [{ serial: l.serial }],
      text: l.name + ' (' + ((l.host_ports || []).length ? 'ports ' + l.host_ports.join(', ') : 'no host ports') + ')' }));
    if (targets.length > 1) opts.unshift({ key: 'leaf:all', targets: targets.map(l => ({ serial: l.serial })),
      text: 'All ' + targets.length + ' leaves (host ports only)' });
    return opts;
  }
  return [];
}

function _flFillSelect(sel, opts, kind) {
  sel._opts = opts;
  sel.innerHTML = opts.length
    ? opts.map((o, i) => '<option value="' + i + '">' + escHtml(o.text) + '</option>').join('')
    : '<option value="">(no ' + (FL_KIND_LABELS[kind] || kind).toLowerCase() + ' found)</option>';
}

function _flSelected(sel) {
  return (sel && sel._opts && sel.value !== '') ? sel._opts[+sel.value] : null;
}

function _flScenarioCard(sc, i, footHtml) {
  return '<div style="background:#0d1117;border:1px solid #1c2733;border-radius:6px;padding:12px;">' +
    '<div style="font-weight:600;color:#cdd6e0;font-size:13px;">' + escHtml(sc.label) + '</div>' +
    '<div style="color:#9fb0c0;font-size:12px;margin:4px 0 8px;">' + escHtml(sc.summary) + '</div>' +
    '<div style="color:#8899aa;font-size:11px;margin-bottom:10px;line-height:1.5;"><b>Expect:</b> ' + escHtml(sc.symptoms) + '</div>' +
    footHtml + '</div>';
}

function _flCardGrid(cards) {
  return '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px;margin-bottom:18px;">' + cards + '</div>';
}

function _flTtlInput(id) {
  return '<label>Auto-revert after <input id="' + id + '" type="number" min="1" max="480" value="' + _flDefaultTtl +
    '" style="' + FL_INPUT_STYLE + 'width:60px;"> min</label>';
}

function _flInjectionRows(list, showPod) {
  if (!list.length) return '<div style="color:#667788;font-size:12px;">No active faults.</div>';
  const th = '<th style="padding:4px 6px;font-weight:600;">';
  let h = '<table style="width:100%;border-collapse:collapse;font-size:12px;"><tr style="color:#8899aa;text-align:left;">' +
    (showPod ? th + 'POD</th>' : '') + th + 'Scenario</th>' + th + 'Target</th>' + th + 'Status</th>' +
    th + 'Auto-revert</th><th></th></tr>';
  list.forEach(r => {
    const td = '<td style="padding:5px 6px;vertical-align:top;">';
    h += '<tr style="border-top:1px solid #1c2733;color:#cdd6e0;">' +
      (showPod ? td + escHtml(r.pod_id) + '</td>' : '') +
      td + escHtml(r.scenario) + '</td>' +
      td + escHtml(r.network_name || '') + '</td>' +
      td + '<span style="color:' + (FL_STATUS_COLORS[r.status] || '#cdd6e0') + ';">' + escHtml(r.status) + '</span>' +
        (r.last_error ? '<div style="color:#8899aa;font-size:11px;">' + escHtml(r.last_error) + '</div>' : '') + '</td>' +
      td + (r.status === 'active' ? _flRemaining(r.expires_at) : '') + '</td>' +
      '<td style="padding:5px 6px;text-align:right;white-space:nowrap;vertical-align:top;">' +
        _flBtn('Revert', '#00e68a', 'data-fl-revert="' + _flAttr(r.id) + '"') +
        (r.status === 'revert_failed' ? ' ' + _flBtn('Forget', '#8899aa', 'data-fl-forget="' + _flAttr(r.id) + '"') : '') +
      '</td></tr>';
  });
  return h + '</table>';
}

function _flLogHtml(logs, showPod) {
  if (!logs.length) return '<span style="color:#667788;">No Fault Lab activity yet.</span>';
  return logs.map(l => escHtml((l.at || '') + '  ' + (showPod ? l.pod_id + '  ' : '') + l.line)).join('<br>');
}

async function _flRecordAction(action, id, refresh) {
  if (action === 'forget' && !confirm('Forget this fault WITHOUT reverting it? Only do this when its Meraki org no longer exists, e.g. after a lab-session reset.')) return;
  const r = await fetch('/api/faultlab/' + action + '/' + encodeURIComponent(id), { method: 'POST' });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) alert(j.message || (action + ' failed'));
  refresh();
}

function _flWireRecordButtons(container, refresh) {
  container.querySelectorAll('[data-fl-revert]').forEach(b => {
    b.onclick = () => { b.disabled = true; b.textContent = 'Reverting...'; _flRecordAction('revert', b.dataset.flRevert, refresh); };
  });
  container.querySelectorAll('[data-fl-forget]').forEach(b => {
    b.onclick = () => _flRecordAction('forget', b.dataset.flForget, refresh);
  });
}

// ── Per-POD tab ──

async function loadFaultLab(podId) {
  if (window._flPoller) { clearInterval(window._flPoller); window._flPoller = null; }
  const panel = document.getElementById('faultlab-panel');
  if (!podId) { panel.innerHTML = '<div style="color:#667788;padding:20px;">No POD selected.</div>'; return; }
  if (panel._podId !== podId) {
    panel._podId = podId;
    panel.innerHTML = '<div style="color:#667788;font-size:13px;">Loading...</div>';
    await _flLoadScenarios();
    if (panel._podId !== podId) return;
    _flRenderPodShell(panel, podId);
    _flLoadTargets(podId);
  }
  _flRefreshPod(podId);
  window._flPoller = setInterval(() => _flRefreshPod(podId), 10000);
}

function _flRenderPodShell(panel, podId) {
  let h = '<div style="font-size:12px;color:#8899aa;margin-bottom:12px;line-height:1.5;">' +
    'Breaks real config in this POD&rsquo;s Meraki org so Dashboard shows a genuine problem to troubleshoot. ' +
    'Every fault is reverted automatically after its timer, on Revert, or by Delete POD / Full Reset.</div>';
  h += '<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:8px;font-size:12px;color:#cdd6e0;">' +
    _flBtn('&#8635; Reload targets', '#02c8ff', 'id="fl-target-refresh" title="Reload SSIDs and leaf switches from Meraki"') +
    _flTtlInput('fl-ttl') + '</div>';
  h += '<div id="fl-target-error" style="color:#ef4444;font-size:12px;margin-bottom:8px;"></div>';
  h += _flCardGrid(_flScenarios.map((sc, i) => _flScenarioCard(sc, i,
    '<div style="display:flex;gap:8px;align-items:center;">' +
      '<select data-fl-target="' + i + '" style="' + FL_INPUT_STYLE + 'flex:1;min-width:0;"><option value="">Loading...</option></select>' +
      _flBtn('&#9888; Inject', '#ffa502', 'data-fl-inject="' + i + '"') + '</div>')).join(''));
  h += '<div style="' + FL_HEAD_STYLE + '">Active faults</div><div id="fl-active" style="margin-bottom:16px;"></div>';
  h += '<div style="' + FL_HEAD_STYLE + '">Activity</div><pre id="fl-log" style="' + FL_LOG_STYLE + '"></pre>';
  panel.innerHTML = h;
  document.getElementById('fl-target-refresh').onclick = () => _flLoadTargets(podId);
  panel.querySelectorAll('[data-fl-inject]').forEach(b => {
    b.onclick = () => _flInject(podId, +b.dataset.flInject, b);
  });
}

async function _flLoadTargets(podId) {
  const panel = document.getElementById('faultlab-panel'), err = document.getElementById('fl-target-error');
  const sels = Array.from(panel.querySelectorAll('[data-fl-target]'));
  sels.forEach(s => { s.innerHTML = '<option value="">Loading...</option>'; s._opts = []; });
  err.textContent = '';
  const r = await fetch('/api/faultlab/targets/' + podId);
  const j = await r.json().catch(() => ({}));
  if (panel._podId !== podId) return;   // POD changed meanwhile
  if (!r.ok) {
    sels.forEach(s => { s.innerHTML = '<option value="">(unavailable)</option>'; });
    err.textContent = j.message || 'Could not load targets from Meraki';
    return;
  }
  sels.forEach(s => {
    const kind = _flScenarios[+s.dataset.flTarget].target_kind;
    _flFillSelect(s, _flOptionsFor(kind, (j.targets || {})[kind]), kind);
  });
}

async function _flInject(podId, i, btn) {
  const sc = _flScenarios[i];
  const opt = _flSelected(document.querySelector('#faultlab-panel [data-fl-target="' + i + '"]'));
  if (!opt) { alert('Pick a target first.'); return; }
  const ttl = parseInt(document.getElementById('fl-ttl').value, 10) || _flDefaultTtl;
  if (!confirm('Inject ' + sc.label + ' on ' + opt.text + '? This changes live Meraki config; it auto-reverts in ' + ttl + ' min.')) return;
  btn.disabled = true;
  const errors = [];
  for (const target of opt.targets) {     // "All leaves" = one fault per switch
    const r = await fetch('/api/faultlab/inject/' + podId, { method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ scenario: sc.name, target: target, ttl_minutes: ttl }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) errors.push(j.message || 'Inject failed');
  }
  btn.disabled = false;
  if (errors.length) alert(errors.join('; '));
  _flRefreshPod(podId);
}

async function _flRefreshPod(podId) {
  const panel = document.getElementById('faultlab-panel');
  if (!panel || panel._podId !== podId) return;
  const j = await fetch('/api/faultlab/status/' + podId).then(r => r.json()).catch(() => null);
  if (!j || panel._podId !== podId) return;
  const act = document.getElementById('fl-active'), pre = document.getElementById('fl-log');
  if (act) { act.innerHTML = _flInjectionRows(j.injections || [], false); _flWireRecordButtons(act, () => _flRefreshPod(podId)); }
  if (pre) { pre.innerHTML = _flLogHtml(j.logs || [], false); pre.scrollTop = pre.scrollHeight; }
}

// ── Class-wide section: the same cards, with one target column per kind ──

// The class panel is an overlay opened from the summary tile, so it adds no height
// to the dashboard (an in-page bar pushed it past one screen).
function _flClassOpen() {
  return document.getElementById('faultlab-class-modal').style.display === 'flex';
}

function openFaultLabClass() {
  document.getElementById('faultlab-class-modal').style.display = 'flex';
  if (window._flClassPoller) clearInterval(window._flClassPoller);
  window._flClassPoller = setInterval(_flRefreshClass, 10000);
  loadFaultLabClass();
}

function closeFaultLabClass() {
  document.getElementById('faultlab-class-modal').style.display = 'none';
  if (window._flClassPoller) { clearInterval(window._flClassPoller); window._flClassPoller = null; }
}

document.getElementById('faultlab-class-modal').addEventListener('click', function(e) {
  if (e.target === this) closeFaultLabClass();
});
document.addEventListener('keydown', e => { if (e.key === 'Escape' && _flClassOpen()) closeFaultLabClass(); });

// Keep the summary tile's count current while the overlay is closed.
function _flSetActiveCount(n) {
  window._flActiveCount = n;
  const num = document.querySelector('#faultlab-tile .num');
  if (num) num.textContent = n;
}

async function _flUpdateBadge() {
  const j = await fetch('/api/faultlab/class-status').then(r => r.json()).catch(() => null);
  if (j) _flSetActiveCount((j.injections || []).length);
}
_flUpdateBadge();
setInterval(() => { if (!_flClassOpen()) _flUpdateBadge(); }, 30000);

async function loadFaultLabClass() {
  const body = document.getElementById('faultlab-class-body');
  body.innerHTML = '<div style="color:#667788;font-size:13px;">Loading...</div>';
  await _flLoadScenarios();
  let h = '<div style="font-size:12px;color:#8899aa;margin-bottom:10px;line-height:1.5;">' +
    'Inject a scenario on many PODs at once. Each POD&rsquo;s targets are read from its own Meraki org; ' +
    'use the column header to set the same choice on every POD.</div>';
  h += '<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px;font-size:12px;color:#cdd6e0;">' +
    _flBtn('&#8635; Reload PODs &amp; targets', '#02c8ff', 'id="fl-class-reload" title="Re-read the POD list and every POD&rsquo;s Meraki org"') +
    _flTtlInput('fl-class-ttl') + '</div>';
  h += '<div id="fl-class-pods" style="margin-bottom:14px;"></div>';
  h += _flCardGrid(_flScenarios.map((sc, i) => _flScenarioCard(sc, i,
    '<div style="display:flex;gap:8px;align-items:center;justify-content:space-between;">' +
      '<span style="color:#8899aa;font-size:11px;">Target: each POD&rsquo;s ' + escHtml(FL_KIND_LABELS[sc.target_kind] || sc.target_kind) + ' column</span>' +
      _flBtn('&#9888; Inject on selected', '#ffa502', 'data-fl-class-inject="' + i + '"') + '</div>')).join(''));
  h += '<div style="display:flex;gap:8px;margin-bottom:12px;">' +
    _flBtn('Revert selected PODs', '#00e68a', 'id="fl-class-revert"') +
    _flBtn('Revert ALL faults', '#ef4444', 'id="fl-class-revert-all"') + '</div>';
  h += '<div id="fl-class-results" style="font-size:12px;margin-bottom:12px;"></div>';
  h += '<div style="' + FL_HEAD_STYLE + '">Active faults (all PODs)</div><div id="fl-class-active" style="margin-bottom:16px;"></div>';
  h += '<div style="' + FL_HEAD_STYLE + '">Activity</div><pre id="fl-class-log" style="' + FL_LOG_STYLE + '"></pre>';
  body.innerHTML = h;
  document.getElementById('fl-class-reload').onclick = _flLoadClassTargets;
  body.querySelectorAll('[data-fl-class-inject]').forEach(b => { b.onclick = () => _flClassInject(+b.dataset.flClassInject); });
  document.getElementById('fl-class-revert').onclick = () => _flClassRevert(false);
  document.getElementById('fl-class-revert-all').onclick = () => _flClassRevert(true);
  _flLoadClassTargets();
  _flRefreshClass();
}

async function _flLoadClassTargets() {
  const box = document.getElementById('fl-class-pods');
  box.innerHTML = '<div style="color:#667788;font-size:12px;">Reading every POD&rsquo;s Meraki org...</div>';
  const j = await fetch('/api/faultlab/class-targets').then(r => r.json()).catch(() => ({}));
  const kinds = _flKinds();
  const pods = (j.pods || []).map(p => ({ ...p,
    label: p.pod_number ? 'POD-' + p.pod_number : p.pod_id,
    opts: Object.fromEntries(kinds.map(k => [k, p.targets ? _flOptionsFor(k, p.targets[k]) : []])) }));
  window._flClassPods = pods;
  if (!pods.length) { box.innerHTML = '<div style="color:#667788;font-size:12px;">No PODs loaded.</div>'; return; }

  const th = '<th style="padding:5px 6px;font-weight:600;text-align:left;">';
  let h = '<table style="width:100%;border-collapse:collapse;font-size:12px;color:#cdd6e0;"><tr style="color:#8899aa;">' +
    th + '<input type="checkbox" id="fl-class-all" title="Select all PODs"></th>' + th + 'POD (' + pods.length + ')</th>';
  kinds.forEach(k => {
    // "Set all" lists every option key seen on any POD, labelled from the first POD that has it.
    const seen = {};
    pods.forEach(p => p.opts[k].forEach(o => { if (!seen[o.key]) seen[o.key] = o.text; }));
    h += th + escHtml(FL_KIND_LABELS[k] || k) + '<br><select data-fl-setall="' + _flAttr(k) + '" style="' + FL_INPUT_STYLE + 'margin-top:3px;max-width:260px;">' +
      '<option value="">Set all to...</option>' +
      Object.keys(seen).map(key => '<option value="' + _flAttr(key) + '">' + escHtml(seen[key]) + '</option>').join('') + '</select></th>';
  });
  h += '</tr>';
  pods.forEach((p, i) => {
    h += '<tr style="border-top:1px solid #1c2733;">' +
      '<td style="padding:5px 6px;"><input type="checkbox" class="fl-class-pod" data-idx="' + i + '"' + (p.error ? ' disabled' : '') + '></td>' +
      '<td style="padding:5px 6px;white-space:nowrap;">' + escHtml(p.label) + '</td>';
    if (p.error) {
      h += '<td colspan="' + kinds.length + '" style="padding:5px 6px;color:#ef4444;">' + escHtml(p.error) + '</td>';
    } else {
      kinds.forEach(k => {
        h += '<td style="padding:5px 6px;"><select data-fl-pod="' + i + '" data-fl-kind="' + _flAttr(k) + '" style="' + FL_INPUT_STYLE + 'max-width:260px;"></select></td>';
      });
    }
    h += '</tr>';
  });
  box.innerHTML = h + '</table>';
  box.querySelectorAll('select[data-fl-pod]').forEach(s => {
    _flFillSelect(s, pods[+s.dataset.flPod].opts[s.dataset.flKind], s.dataset.flKind);
  });
  document.getElementById('fl-class-all').onchange = e => {
    box.querySelectorAll('.fl-class-pod:not([disabled])').forEach(c => { c.checked = e.target.checked; });
  };
  box.querySelectorAll('[data-fl-setall]').forEach(head => {
    head.onchange = () => {
      if (!head.value) return;
      box.querySelectorAll('select[data-fl-kind="' + head.dataset.flSetall + '"]').forEach(s => {
        const idx = (s._opts || []).findIndex(o => o.key === head.value);
        if (idx >= 0) s.value = String(idx);
      });
    };
  });
}

function _flSelectedPods() {
  return Array.from(document.querySelectorAll('.fl-class-pod')).filter(c => c.checked)
    .map(c => (window._flClassPods || [])[+c.dataset.idx]).filter(Boolean);
}

async function _flRefreshClass() {
  if (!_flClassOpen()) return;
  const j = await fetch('/api/faultlab/class-status').then(r => r.json()).catch(() => null);
  if (j) _flRenderClassStatus(j);
}

function _flRenderClassStatus(j) {
  const list = j.injections || [];
  _flSetActiveCount(list.length);
  document.querySelectorAll('[data-fl-class-inject]').forEach(b => {
    b.disabled = !!j.busy;
    b.innerHTML = j.busy ? 'Injecting...' : '&#9888; Inject on selected';
  });
  const res = document.getElementById('fl-class-results');
  if (res) res.innerHTML = (j.results || []).map(r =>
    '<div style="color:' + (r.ok ? '#00e68a' : '#ef4444') + ';">' + escHtml(r.pod_id + ': ' + r.message) + '</div>').join('');
  const act = document.getElementById('fl-class-active');
  if (act) { act.innerHTML = _flInjectionRows(list, true); _flWireRecordButtons(act, _flRefreshClass); }
  const pre = document.getElementById('fl-class-log');
  if (pre) { pre.innerHTML = _flLogHtml(j.logs || [], true); pre.scrollTop = pre.scrollHeight; }
  if (j.busy) setTimeout(_flRefreshClass, 2000);
}

async function _flClassInject(i) {
  const sc = _flScenarios[i];
  const pods = _flSelectedPods();
  if (!pods.length) { alert('Tick at least one POD.'); return; }
  const items = [], missing = [];
  pods.forEach(p => {
    const opt = _flSelected(document.querySelector('select[data-fl-pod="' + (window._flClassPods || []).indexOf(p) + '"][data-fl-kind="' + sc.target_kind + '"]'));
    if (opt) items.push({ pod_id: p.pod_id, targets: opt.targets }); else missing.push(p.label);
  });
  if (!items.length) { alert('None of the selected PODs has a ' + (FL_KIND_LABELS[sc.target_kind] || sc.target_kind) + ' target.'); return; }
  const ttl = parseInt(document.getElementById('fl-class-ttl').value, 10) || _flDefaultTtl;
  if (!confirm('Inject ' + sc.label + ' on ' + items.length + ' POD(s)' + (missing.length ? ' (skipping ' + missing.join(', ') + ': no target)' : '') +
               '? This changes live Meraki config; it auto-reverts in ' + ttl + ' min.')) return;
  const r = await fetch('/api/faultlab/class-inject', { method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ scenario: sc.name, items: items, ttl_minutes: ttl }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) alert(j.message || 'Class inject failed to start');
  setTimeout(_flRefreshClass, 1000);
}

async function _flClassRevert(all) {
  const pods = all ? [] : _flSelectedPods().map(p => p.pod_id);
  if (!all && !pods.length) { alert('Tick the PODs to revert.'); return; }
  if (!confirm(all ? 'Revert EVERY active fault on every POD?' : 'Revert all faults on ' + pods.length + ' POD(s)?')) return;
  const r = await fetch('/api/faultlab/class-revert', { method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ pod_ids: pods }) });
  const j = await r.json().catch(() => ({}));
  if (j.errors && j.errors.length) alert('Some reverts failed: ' + j.errors.join('; '));
  _flRefreshClass();
}

// ── Duo Card JS ───────────────────────────────────────────────────────────────

const DUO_CARD_STEPS = ['bootstrap','org_setup','authproxy_push','ad_sync','saml_scim_config','authproxy_enroll','scim_push','sso_saml','sso_authsource','mfa_policy','sso_test','verify'];
const DUO_CARD_LABELS = {
  bootstrap:        'Duo Org Bootstrap',
  org_setup:        'Duo Org Setup',
  authproxy_push:   'Auth Proxy Push',
  ad_sync:          'AD Directory Sync',
  saml_scim_config: 'SA SAML + SCIM Config',
  authproxy_enroll: 'Auth Proxy Enroll',
  scim_push:        'SA SCIM Verify Users',
  sso_saml:         'SAML Metadata Exchange',
  sso_authsource:   'Duo SSO Auth Source',
  mfa_policy:       'Lab MFA Policy',
  sso_test:         'SSO Login Test',
  verify:           'Verify Auth Proxy',
};
// Measured on a clean org, 2026-08-29. Spread is enormous (org_setup <1s vs
// sso_saml ~390s), so a flat per-step estimate would be actively misleading.
const DUO_STEP_SECS = {
  bootstrap: 66, org_setup: 5, authproxy_push: 10, ad_sync: 220,
  saml_scim_config: 320, authproxy_enroll: 70, scim_push: 5, sso_saml: 385,
  sso_authsource: 245, mfa_policy: 125, sso_test: 90, verify: 20,
};
function duoEta(secs) {
  if (secs == null || secs < 0) return '';
  const m = Math.floor(secs / 60), r = Math.round(secs % 60);
  return m ? m + 'm ' + (r < 10 ? '0' : '') + r + 's' : r + 's';
}
// Strict parse — a loose pattern picks up a trailing ':' and yields NaN.
function duoStarted(ts) {
  if (!ts || !/^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$/.test(ts)) return null;
  const t = new Date(ts).getTime();
  return isNaN(t) ? null : t;
}
const DUO_REFRESH_ONLY = new Set(['saml_scim_config']);  // skipped in refresh mode

// ── DUO-SCC card (duo_scc.py): persistent Duo in the PseudoCo SCC org, bound per session ──
async function loadDuoSccStatus(podId) {
  if (window._duoSccPoller) { clearInterval(window._duoSccPoller); window._duoSccPoller = null; }
  const grid = document.getElementById('duoscc-grid');
  if (!podId || !grid) return;
  const data = await (await fetch('/api/duo-scc/status/' + podId)).json();
  renderDuoSccGrid(podId, data);
  pollDuoSccLogs(podId);
  const anyRunning = data.running || Object.values(data.steps || {}).some(s => (s||{}).status === 'running');
  if (anyRunning) _duoSccStartPoller(podId);
}

function _duoSccStartPoller(podId) {
  if (window._duoSccPoller) clearInterval(window._duoSccPoller);
  let polls = 0;
  window._duoSccPoller = setInterval(async () => {
    polls++;
    const data = await (await fetch('/api/duo-scc/status/' + podId)).json();
    renderDuoSccGrid(podId, data);
    pollDuoSccLogs(podId);
    const anyRunning = data.running || Object.values(data.steps || {}).some(s => (s||{}).status === 'running');
    if (!anyRunning || polls > 600) {   // a bind is ~5 min; 600 x 3 s = 30 min cap
      clearInterval(window._duoSccPoller); window._duoSccPoller = null; pollDuoSccLogs(podId);
    }
  }, 3000);
}

async function pollDuoSccLogs(podId) {
  const wrap = document.getElementById('duoscc-log-wrap');
  const pre  = document.getElementById('duoscc-log');
  if (!wrap || !pre) return;
  if (window._duoSccLogPod !== podId) { window._duoSccLogPod = podId; window._duoSccLogSince = 0; pre.textContent = ''; }
  if (window._duoSccLogBusy) return;   // two callers at once would append the same lines twice
  window._duoSccLogBusy = true;
  try {
    const r = await fetch('/api/duo-scc/logs/' + podId + '?since=' + (window._duoSccLogSince || 0));
    if (!r.ok) return;
    const d = await r.json();
    wrap.style.display = 'block';
    if (d.lines && d.lines.length) {
      const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      d.lines.forEach(l => {
        const t = (l.timestamp || '').substring(11, 19);
        pre.textContent += (t ? t + '  ' : '') + (l.log_line || '').replace('[duo-scc] ', '') + String.fromCharCode(10);
      });
      window._duoSccLogSince = d.last_id;
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    }
  } catch (e) { /* transient; next tick retries */ }
  finally { window._duoSccLogBusy = false; }
}

// Fallback estimates (clean re-bind, POD-18 2026-12-16, ~17 min); measured medians from /api/step-timings win.
const DUO_SCC_STEP_SECS = {
  scope_check: 1, admin_access: 47, release_prev: 30, ad_connect: 110, ad_sync: 27,
  sa_scim: 216, sso_saml: 135, sso_authsource: 272, mfa_policy: 125, sso_test: 90, verify: 25, proxy_cleanup: 90,
};
function renderDuoSccGrid(podId, data) {
  const grid = document.getElementById('duoscc-grid');
  if (!grid) return;
  const steps = data.steps || {}, order = data.order || [], labels = data.labels || {}, info = data.info || {};
  const total   = order.length;
  const running = data.running || order.some(s => (steps[s]||{}).status === 'running');
  const failed  = order.filter(s => (steps[s]||{}).status === 'failed').length;
  const done    = order.filter(s => ['completed','skipped'].includes((steps[s]||{}).status)).length;
  const pct     = total ? Math.min(100, Math.round(done / total * 100)) : 0;
  const barColor = failed ? '#ff4757' : running ? '#02c8ff' : done === total ? '#00e68a' : '#667788';
  const labelText = failed  ? 'Failed — ' + failed + ' step(s) failed'
                  : running ? 'Running — ' + done + '/' + total
                  : done === total ? 'Bound'
                  : done === 0    ? 'Not started'
                  : 'Paused — ' + done + '/' + total;
  const boundHere = info.bound_pod && info.bound_pod === podId;
  const badge = boundHere
    ? '<span style="background:#0d3a2a;color:#00e68a;font-size:10px;padding:2px 7px;border-radius:10px;margin-left:8px;">BOUND HERE</span>'
    : info.bound_pod
      ? '<span style="background:#3a2a0a;color:#ffb74d;font-size:10px;padding:2px 7px;border-radius:10px;margin-left:8px;">BOUND TO ' + escHtml(info.bound_pod) + '</span>'
      : '';
  let html = '';
  // Header (same layout as the Duo card)
  html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">';
  html += '<span style="font-size:14px;font-weight:600;color:#cdd6e0;">DUO-SCC / PseudoCo Duo' + badge + '</span>';
  html += '<div style="display:flex;gap:8px;">';
  html += '<button id="duoscc-run-btn" style="background:#02c8ff;color:#000;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;"' + (running || info.duo_conflict ? ' disabled' : '') + '>&#9654; Bind to this POD</button>';
  html += '<button id="duoscc-reset-btn" style="background:#e74c3c;color:#fff;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;"' + (running ? ' disabled' : '') + '>&#8635; Clear steps</button>';
  html += '</div></div>';
  // Progress bar + time chip
  html += '<div style="margin-bottom:14px;">';
  html += '<div style="display:flex;justify-content:space-between;font-size:11px;color:#8899aa;margin-bottom:4px;">';
  const _rows = order.map(n => Object.assign({name: n}, steps[n] || {}));
  // Measured medians win; the fallback fills steps with no history yet (phase-2 steps).
  window.STEP_SECS = window.STEP_SECS || {};
  if (!window.STEP_SECS._duosccMerged) {
    window.STEP_SECS.duoscc = Object.assign({}, DUO_SCC_STEP_SECS, window.STEP_SECS.duoscc || {});
    window.STEP_SECS._duosccMerged = true;
  }
  html += '<span>' + labelText + cardTimeChip(_rows, 'duoscc') + '</span><span>'
        + pct + '% (' + done + '/' + total + ')</span></div>';
  html += '<div style="background:#0d1117;border-radius:4px;height:8px;overflow:hidden;">';
  html += '<div style="height:100%;border-radius:4px;background:' + barColor + ';width:' + pct + '%;transition:width 0.4s;"></div>';
  html += '</div></div>';
  // Org / binding box (where the Duo card shows its login box)
  html += '<div style="background:#0d1117;border:1px solid #1c2733;border-radius:6px;padding:10px 12px;margin-bottom:14px;">';
  html += '<div style="display:grid;grid-template-columns:auto 1fr;gap:4px 10px;font-size:12px;align-items:center;">';
  html += '<span style="color:#8899aa;">Org</span><span style="color:#cdd6e0;font-weight:600;">' + (info.org ? 'PseudoCo-' + escHtml(info.org) : '?') + '</span>';
  html += '<span style="color:#8899aa;">Duo admin</span><span style="color:#cdd6e0;font-family:monospace;">' + escHtml(info.admin_host || '?') + '</span>';
  html += '<span style="color:#8899aa;">Bound to</span><span style="color:' + (boundHere ? '#00e68a' : '#ffb74d') + ';font-weight:600;">'
        + escHtml(info.bound_pod || 'none') + (info.bound_at ? ' <span style="color:#667788;font-weight:400;">(' + escHtml(info.bound_at) + ')</span>' : '') + '</span>';
  html += '<span style="color:#8899aa;">Sign-in</span><span style="color:#8899aa;">automator via Cloud Control &rarr; Security &rarr; Launch Duo Admin Panel (no password)</span>';
  const am = info.automator || {};
  html += '<span style="color:#8899aa;">Automator keys</span><span style="color:' + (am.ready ? '#00e68a' : '#ff4757') + ';">'
        + (am.ready ? 'ready on this Mac: ' + (am.orgs || []).length + ' orgs; org files: ' + escHtml((am.org_files || []).join(', ') || 'none')
                    : escHtml(am.why || 'not set up')) + '</span>';
  html += '</div>';
  html += '<div style="margin-top:6px;font-size:12px;"><a href="#" id="duoscc-ak-link" style="color:#02c8ff;">Manage in Automator Keys &rarr;</a></div>';
  if (info.problem) html += '<div style="color:#ff4757;font-size:12px;margin-top:6px;">' + escHtml(info.problem) + '</div>';
  if (info.duo_conflict) html += '<div style="color:#ff4757;font-size:12px;margin-top:6px;">Refused: ' + escHtml(info.duo_conflict) + '. Never run Duo and DUO-SCC on one POD.</div>';
  if (info.bound_pod && !boundHere) html += '<div style="color:#ffb74d;font-size:12px;margin-top:6px;">Binding moves the org from ' + escHtml(info.bound_pod) + ': step 3 stops that POD&#39;s Auth Proxy.</div>';
  html += '</div>';
  // Step tiles
  html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:8px;">';
  order.forEach((s, i) => {
    const st0 = steps[s] || {}, st = st0.status || 'pending';
    const result = (st0.result || '').substring(0, 180);
    const dur = formatDur(st0.started_at, st0.completed_at);
    const cardBorder = st === 'failed'    ? 'border-left:3px solid #ff4757;'
                     : st === 'running'   ? 'border-left:3px solid #02c8ff;'
                     : st === 'completed' ? 'border-left:3px solid #00e68a;'
                     : st === 'skipped'   ? 'border-left:3px solid #445566;opacity:0.7;'
                     : '';
    html += '<div class="step-card" style="' + cardBorder + '" title="' + escHtml(st0.result || '') + '">';
    html += '<div class="step-num">Step ' + (i+1) + '/' + total + '</div>';
    html += '<div class="step-name">' + escHtml(labels[s] || s) + '</div>';
    html += pipelineBadge(st);
    if (result) html += '<div class="step-result">' + escHtml(result.split('\\n')[0]) + '</div>';
    const est = (((window.STEP_SECS || {}).duoscc || {})[s]) ?? DUO_SCC_STEP_SECS[s];
    if (st === 'running') {
      const t0 = duoStarted(st0.started_at);
      const el = t0 ? Math.round((Date.now() - t0) / 1000) : 0;
      const left = est != null ? est - el : null;
      html += '<div class="step-dur" style="color:#02c8ff;">' + duoEta(el) + ' elapsed'
            + (left != null ? (left > 0 ? ' ~' + duoEta(left) + ' left'
                                        : ' (over est ~' + duoEta(est) + ')') : '')
            + '</div>';
    } else if (dur) {
      html += '<div class="step-dur">' + dur + '</div>';
    } else if (st === 'pending' && est > 0) {
      html += '<div class="step-dur" style="color:#667788;">~' + duoEta(est) + ' est</div>';
    }
    html += '</div>';
  });
  html += '</div>';
  grid.innerHTML = html;
  setTimeout(() => {
    const rb = document.getElementById('duoscc-run-btn');
    if (rb) rb.onclick = async () => {
      rb.disabled = true;
      const r = await fetch('/api/duo-scc/run/' + podId, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
      const d = await r.json();
      if (d.status !== 'started') alert(d.message || 'DUO-SCC did not start');
      loadDuoSccStatus(podId); _duoSccStartPoller(podId);
    };
    const akl = document.getElementById('duoscc-ak-link');
    if (akl) akl.onclick = (e) => { e.preventDefault(); openAutomatorKeys(); };
    const xb = document.getElementById('duoscc-reset-btn');
    if (xb) xb.onclick = async () => {
      if (!confirm('Clear the DUO-SCC step rows for ' + podId + '? The Duo org, AD connection and binding stay.')) return;
      await fetch('/api/duo-scc/reset/' + podId, {method: 'POST'});
      loadDuoSccStatus(podId);
    };
  }, 0);
}

async function loadDuoStatus(podId) {
  if (window._duoPoller) { clearInterval(window._duoPoller); window._duoPoller = null; }
  const grid = document.getElementById('duo-grid');
  if (!podId) { if (grid) grid.innerHTML = '<div style="color:#667788;padding:20px;">No POD selected.</div>'; return; }
  if (!grid._lastHtml) grid.innerHTML = '<div style="color:#667788;font-size:13px;">Loading...</div>';
  const r = await fetch('/api/duo/status/' + podId);
  const data = await r.json();
  renderDuoGrid(podId, data);
  wireDuoLogControls();
  pollDuoLogs(podId);
  const anyRunning = Object.values(data.steps || {}).some(s => (s||{}).status === 'running');
  if (anyRunning) _duoStartPoller(podId);
}

function _duoStartPoller(podId) {
  if (window._duoPoller) clearInterval(window._duoPoller);
  let polls = 0;
  window._duoPoller = setInterval(async () => {
    polls++;
    const r = await fetch('/api/duo/status/' + podId);
    const data = await r.json();
    renderDuoGrid(podId, data);
    wireDuoLogControls();
    pollDuoLogs(podId);
    const anyRunning = Object.values(data.steps || {}).some(s => (s||{}).status === 'running');
    // A full card run is ~25 minutes; the old 200-poll cap (10 min) abandoned
    // the card mid-run and left it looking frozen. 900 polls = 45 minutes.
    if (!anyRunning || polls > 900) {
      clearInterval(window._duoPoller);
      window._duoPoller = null;
      pollDuoLogs(podId);   // one last pass for the closing lines
    }
  }, 3000);
}

// ── Live log panel ───────────────────────────────────────────────────────────
// Polls only "[duo]" lines, incrementally by id, so a long-lived POD's
// pipeline_logs (thousands of rows) is not refetched every two seconds.
async function pollDuoLogs(podId) {
  const wrap = document.getElementById('duo-log-wrap');
  const pre  = document.getElementById('duo-log');
  if (!wrap || !pre) return;
  if (window._duoLogPod !== podId) {   // POD switched — start clean
    window._duoLogPod = podId;
    window._duoLogSince = 0;
    pre.textContent = '';
  }
  try {
    const r = await fetch('/api/duo/logs/' + podId + '?since=' + (window._duoLogSince || 0));
    if (!r.ok) return;
    const d = await r.json();
    wrap.style.display = 'block';
    if (d.lines && d.lines.length) {
      const follow = document.getElementById('duo-log-follow');
      const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      d.lines.forEach(l => {
        const t = (l.timestamp || '').substring(11, 19);
        pre.textContent += (t ? t + '  ' : '') + (l.log_line || '').replace(/^\\[duo\\]\\s*/, '') + '\\n';
      });
      window._duoLogSince = d.last_id;
      // Only autoscroll when the user has not scrolled up to read something.
      if (!follow || (follow.checked && atBottom)) pre.scrollTop = pre.scrollHeight;
    }
  } catch (e) { /* transient fetch error — next tick retries */ }
}

function wireDuoLogControls() {
  const clr = document.getElementById('duo-log-clear');
  if (clr && !clr._wired) {
    clr._wired = true;
    clr.onclick = () => {
      const pre = document.getElementById('duo-log');
      if (pre) pre.textContent = '';
    };
  }
}

function renderDuoGrid(podId, data) {
  const grid = document.getElementById('duo-grid');
  if (!grid) return;
  const steps = data.steps || {};
  const mode  = data.mode  || 'unknown';
  const total   = DUO_CARD_STEPS.length;
  const done    = DUO_CARD_STEPS.filter(s => ['completed','skipped'].includes((steps[s]||{}).status)).length;
  const failed  = DUO_CARD_STEPS.filter(s => (steps[s]||{}).status === 'failed').length;
  const running = DUO_CARD_STEPS.some(s => (steps[s]||{}).status === 'running');
  const pct     = Math.min(100, Math.round(done / total * 100));
  const barColor = failed ? '#ff4757' : running ? '#02c8ff' : done === total ? '#00e68a' : '#667788';
  const labelText = failed  ? 'Failed — ' + failed + ' step(s) failed'
                  : running ? 'Running \u2014 ' + done + '/' + total
                  : done === total ? 'Complete!'
                  : done === 0    ? 'Not started'
                  : 'Paused \u2014 ' + done + '/' + total;
  const modeBadge = mode === 'refresh'    ? '<span style="background:#1a3a5c;color:#02c8ff;font-size:10px;padding:2px 7px;border-radius:10px;margin-left:8px;">SESSION REFRESH</span>'
                  : mode === 'full_setup' ? '<span style="background:#2a1a4a;color:#b39ddb;font-size:10px;padding:2px 7px;border-radius:10px;margin-left:8px;">FULL SETUP</span>'
                  : mode === 'partial'    ? '<span style="background:#3a2a0a;color:#ffb74d;font-size:10px;padding:2px 7px;border-radius:10px;margin-left:8px;">PARTIAL</span>'
                  : '';
  const isRunning = running;

  let html = '';
  // Header
  html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">';
  html += '<span style="font-size:14px;font-weight:600;color:#cdd6e0;">Duo / SA Integration' + modeBadge + '</span>';
  html += '<div style="display:flex;gap:8px;">';
  html += '<button id="duo-run-btn" style="background:#02c8ff;color:#000;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;"' + (isRunning ? ' disabled' : '') + '>&#9654; Run</button>';
  html += '<button id="duo-reset-btn" style="background:#e74c3c;color:#fff;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;"' + (isRunning ? ' disabled' : '') + '>&#8635; Reset</button>';
  html += '</div></div>';
  // Progress bar
  html += '<div style="margin-bottom:14px;">';
  html += '<div style="display:flex;justify-content:space-between;font-size:11px;color:#8899aa;margin-bottom:4px;">';
  const _duoRows = DUO_CARD_STEPS.map(n => Object.assign({name: n}, steps[n] || {}));
  html += '<span>' + labelText + cardTimeChip(_duoRows, 'duo') + '</span><span>'
        + pct + '% (' + done + '/' + total + ')</span></div>';
  html += '<div style="background:#0d1117;border-radius:4px;height:8px;overflow:hidden;">';
  html += '<div style="height:100%;border-radius:4px;background:' + barColor + ';width:' + pct + '%;transition:width 0.4s;"></div>';
  html += '</div></div>';
  // Duo Admin Panel login. The jump hosts are TPM-less VMs so Windows Hello is
  // out and Duo Push needs a phone; the TOTP hardware token is the only
  // phone-free factor, and we hold its secret, so show the live code here.
  const lg = data.login || {};
  if (lg.email) {
    html += '<div style="background:#0d1117;border:1px solid #1c2733;border-radius:6px;padding:10px 12px;margin-bottom:14px;">';
    html += '<div style="font-size:11px;color:#8899aa;margin-bottom:7px;">Duo Admin Panel login &mdash; choose <b style="color:#cdd6e0;">Hardware token</b> at the 2FA prompt</div>';
    html += '<div style="display:grid;grid-template-columns:auto 1fr;gap:4px 10px;font-size:12px;align-items:center;">';
    if (lg.url) {
      html += '<span style="color:#8899aa;">URL</span>';
      html += '<a href="' + lg.url + '" target="_blank" style="color:#02c8ff;text-decoration:none;">' + lg.url + '</a>';
    }
    html += '<span style="color:#8899aa;">Email</span>';
    html += '<span style="color:#cdd6e0;font-family:monospace;" id="duo-lg-email">' + lg.email + '</span>';
    html += '<span style="color:#8899aa;">Password</span>';
    html += '<span style="color:#cdd6e0;font-family:monospace;" id="duo-lg-pw">' + (lg.password || '&mdash;') + '</span>';
    if (lg.code) {
      const secs = lg.expires_in || 0;
      const codeColor = secs <= 5 ? '#ffb74d' : '#00e68a';
      html += '<span style="color:#8899aa;">Passcode</span>';
      html += '<span><span id="duo-totp-code" style="color:' + codeColor + ';font-family:monospace;font-size:18px;font-weight:700;letter-spacing:2px;">' + lg.code + '</span>';
      html += '<span id="duo-totp-secs" style="color:#8899aa;font-size:11px;margin-left:8px;">rotates in ' + secs + 's</span>';
      html += '<button id="duo-copy-code" style="background:#1c2733;color:#cdd6e0;border:none;padding:2px 9px;border-radius:3px;cursor:pointer;font-size:11px;margin-left:8px;">Copy</button></span>';
    } else {
      html += '<span style="color:#8899aa;">Passcode</span>';
      html += '<span style="color:#ffb74d;font-size:11px;">no hardware token yet &mdash; run the bootstrap step</span>';
    }
    html += '</div></div>';
  }
  // Step cards
  html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:8px;">';
  DUO_CARD_STEPS.forEach((s, i) => {
    const info   = steps[s] || {};
    const st     = info.status || 'pending';
    const result = (info.result || '').substring(0, 180);
    const dur    = formatDur(info.started_at, info.completed_at);
    const cardBorder = st === 'failed'    ? 'border-left:3px solid #ff4757;'
                     : st === 'running'   ? 'border-left:3px solid #02c8ff;'
                     : st === 'completed' ? 'border-left:3px solid #00e68a;'
                     : st === 'skipped'   ? 'border-left:3px solid #445566;opacity:0.7;'
                     : '';
    html += '<div class="step-card" style="' + cardBorder + '">';
    html += '<div class="step-num">Step ' + (i+1) + '/' + total + '</div>';
    html += '<div class="step-name">' + (DUO_CARD_LABELS[s]||s) + '</div>';
    html += pipelineBadge(st);
    if (result) html += '<div class="step-result">' + escHtml(result.split('\\n')[0]) + '</div>';
    const est = ((window.STEP_SECS || {}).duo || {})[s] ?? DUO_STEP_SECS[s];
    if (st === 'running') {
      const t0 = duoStarted(info.started_at);
      const el = t0 ? Math.round((Date.now() - t0) / 1000) : 0;
      const left = est != null ? est - el : null;
      // Past the estimate, say so rather than count into negatives - these
      // steps genuinely overrun and a stuck "0s left" reads as hung.
      html += '<div class="step-dur" style="color:#02c8ff;">' + duoEta(el) + ' elapsed'
            + (left != null ? (left > 0 ? ' ~' + duoEta(left) + ' left'
                                        : ' (over est ~' + duoEta(est) + ')') : '')
            + '</div>';
    } else if (dur) {
      html += '<div class="step-dur">' + dur + '</div>';
    } else if (st === 'pending' && est != null) {
      html += '<div class="step-dur" style="color:#667788;">~' + duoEta(est) + ' est</div>';
    }
    html += '</div>';
  });
  html += '</div>';

  grid.innerHTML = html;
  grid._lastHtml = true;

  // Wire buttons after render
  setTimeout(() => {
    const runBtn   = document.getElementById('duo-run-btn');
    const resetBtn = document.getElementById('duo-reset-btn');
    if (runBtn)   runBtn.onclick   = () => duoRun(podId);
    if (resetBtn) resetBtn.onclick = () => duoReset(podId);

    const copyBtn = document.getElementById('duo-copy-code');
    if (copyBtn) {
      copyBtn.onclick = () => {
        const el = document.getElementById('duo-totp-code');
        if (!el) return;
        navigator.clipboard.writeText(el.textContent.trim());
        copyBtn.textContent = 'Copied';
        setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1500);
      };
    }

    // TOTP codes live 30s. Count down locally and refetch when the window
    // rolls, so the displayed passcode is always the one Duo will accept.
    if (window._duoTotpTimer) clearInterval(window._duoTotpTimer);
    const secsEl = document.getElementById('duo-totp-secs');
    if (secsEl) {
      let left = (data.login || {}).expires_in || 0;
      window._duoTotpTimer = setInterval(() => {
        left -= 1;
        if (left <= 0) {
          clearInterval(window._duoTotpTimer);
          loadDuoStatus(podId);
          return;
        }
        secsEl.textContent = 'rotates in ' + left + 's';
        const codeEl = document.getElementById('duo-totp-code');
        if (codeEl) codeEl.style.color = left <= 5 ? '#ffb74d' : '#00e68a';
      }, 1000);
    }
  }, 0);
}

async function duoRun(podId, fromStep) {
  await fetch('/api/duo/run/' + podId, {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({from_step: fromStep || 0}),
  });
  await loadDuoStatus(podId);
  _duoStartPoller(podId);
}

async function duoReset(podId) {
  if (!confirm('Clear all Duo steps for ' + podId + '?')) return;
  await fetch('/api/duo/reset/' + podId, { method: 'POST' });
  loadDuoStatus(podId);
}

// Tick running switch-reset timers every second without a full re-render.
// _bcRunningTimers is a map of key -> startedAt (ms) set by renderBaseConfigGrid.
window._bcRunningTimers = {};
function _bcTickTimers() {
  const now = Date.now();
  Object.entries(window._bcRunningTimers).forEach(([key, tsMs]) => {
    const timerEl = document.getElementById('bc-timer-' + key);
    const barEl   = document.getElementById('bc-bar-'   + key);
    if (!timerEl) return;
    const elapsed = Math.floor((now - tsMs) / 1000);
    const elStr = elapsed >= 60 ? Math.floor(elapsed/60) + 'm ' + (elapsed%60) + 's' : elapsed + 's';
    const phase = elapsed < 20  ? '① Connecting via Telnet...'
                : elapsed < 50  ? '② Pushing config lines...'
                : elapsed < 70  ? '③ Saving + reloading...'
                : elapsed < 310 ? '④ Waiting for reboot... (' + Math.max(0, 310-elapsed) + 's left)'
                : elapsed < 370 ? '⑤ Reconnecting via SSH...'
                : '⑥ RSA keys + final save...';
    timerEl.textContent = phase + ' — ' + elStr + ' elapsed';
    if (barEl) barEl.style.width = Math.min(99, Math.round(elapsed / 390 * 100)) + '%';
  });
}
setInterval(_bcTickTimers, 1000);

async function loadBaseConfig(podId) {
  const grid = document.getElementById('baseconfig-grid');
  if (!podId) { if (grid) grid.innerHTML = '<div style="color:#667788;padding:20px;">No POD selected.</div>'; return; }
  const r = await fetch('/api/baseconfig/status/' + podId);
  const data = await r.json();
  renderBaseConfigGrid(podId, data);
  // If something is already running (e.g. page refresh mid-reset), start a poller
  const anyRunning = Object.values(data || {}).some(s => (s.reset||'').includes('RUNNING') || (s.verify||'').includes('RUNNING'));
  if (anyRunning) {
    const logEl = document.getElementById('baseconfig-log');
    if (logEl) logEl.style.display = 'block';
    let polls = 0;
    const poll = setInterval(async () => {
      polls++;
      const [lr, sr] = await Promise.all([
        fetch('/api/logs/' + podId).then(r => r.json()),
        fetch('/api/baseconfig/status/' + podId).then(r => r.json()),
      ]);
      const relevant = lr.filter(l => l.includes('[baseconfig/')).slice(-12);
      if (logEl) logEl.textContent = relevant.join('\\n');
      renderBaseConfigGrid(podId, sr);
      const stillRunning = Object.values(sr || {}).some(s => (s.reset||'').includes('RUNNING') || (s.verify||'').includes('RUNNING'));
      if ((!stillRunning && polls > 5) || polls > 200) { clearInterval(poll); window._bcRunningTimers = {}; }
    }, 3000);
  }
}

function _bcStatusBadge(line) {
  if (!line) return { color: '#667788', text: 'Not run', short: '', running: false, startedAt: null };
  if (line.includes('RUNNING')) {
    const m = line.match(/started_at=(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z)/);
    const startedAt = m ? m[1] : null;
    const ts = startedAt ? new Date(startedAt).getTime() : NaN;
    if (!isNaN(ts)) {
      const elapsed = Math.floor((Date.now() - ts) / 1000);
      if (elapsed > 600) {
        return { color: '#e74c3c', text: '&#10007; Stale', short: 'Did not complete — try again', running: false, startedAt: null };
      }
    }
    const shortMsg = line.replace(/^\\[.*?\\]\\s*RUNNING\\s+started_at=[\\w\\-:TZ]+:\\s*/, '').trim();
    return { color: '#f39c12', text: '&#9696; Running...', short: shortMsg, running: true, startedAt: startedAt };
  }
  // Extract text after the closing bracket tag
  const afterTag = line.replace(/^\\[.*?\\]\\s*/, '');
  if (line.includes('FAILED')) return { color: '#e74c3c', text: '&#10007; FAILED', short: afterTag.replace(/^FAILED:\\s*/i, '').substring(0, 500).trim(), running: false, startedAt: null };
  return { color: '#00e68a', text: '&#10003; OK', short: afterTag.replace(/^OK:\\s*/i, '').substring(0, 500).trim(), running: false, startedAt: null };
}

function renderBaseConfigGrid(podId, statusData) {
  const grid = document.getElementById('baseconfig-grid');
  if (!grid) return;

  let html = '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">';
  html += '<span style="font-size:14px;font-weight:600;color:#cdd6e0;">Switch Base Config Reset</span>';
  html += '<div style="display:flex;gap:8px;">';
  html += '<button id="baseconfig-verify-btn" style="background:#1a6e3c;color:#fff;border:none;padding:6px 16px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">&#10003; Verify All</button>';
  html += '<button id="baseconfig-clear-btn" style="background:#445566;color:#fff;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">&#215; Clear Status</button>';
  html += '<button id="baseconfig-all-btn" style="background:#e74c3c;color:#fff;border:none;padding:6px 18px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">&#8635; Reset Infrastructure</button>';
  html += '</div></div>';

  html += '<div style="background:#12202f;border:1px solid #e74c3c44;border-radius:6px;padding:10px 14px;margin-bottom:14px;font-size:11px;color:#e74c3c;">';
  html += '&#9888;  This will overwrite the running config on the selected switch(es) with the known-good base config and save to NVRAM. Fabric config will be removed.';
  html += '</div>';

  html += '<div style="display:grid;grid-template-columns:repeat(5,1fr);gap:12px;">';

  // Determine if Border Spine is currently running — blocks leaf resets
  const spineStatus = (statusData && statusData.border_spine) ? statusData.border_spine : {};
  const spineRunning = _bcStatusBadge(spineStatus.reset || null).running;

  // Helper: render one card
  function _bcCard(key, title, ip, roleClass, roleLabel, resetBadge, verifyBadge, btnId, btnLabel, blocked, blockedMsg) {
    const isOk   = resetBadge.text.includes('OK');
    const isFail = resetBadge.text.includes('FAILED') || resetBadge.text.includes('Stale');
    const cardClass = 'switch-card' + (isOk ? ' pass' : isFail ? ' fail' : '');
    const detailStyle = 'font-size:10px;color:#667788;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%;display:block;margin-bottom:4px;';
    let h = '<div class="' + cardClass + '">';
    // Title row
    h += '<div class="switch-card-title">';
    h += '<span class="role-tag ' + roleClass + '">' + roleLabel + '</span>';
    h += '<span style="color:#e0e6ed;font-size:12px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + title + '</span>';
    h += '<span class="device-model">' + ip + '</span>';
    h += '</div>';
    // Reset row
    h += '<div style="display:flex;justify-content:space-between;align-items:center;font-size:11px;margin-bottom:2px;">';
    h += '<span style="color:#8899aa;">Reset</span>';
    h += '<span style="color:' + resetBadge.color + ';font-weight:600;">' + resetBadge.text + '</span>';
    h += '</div>';
    // Detail / progress under reset
    const isSwitch = ['border_spine', 'leaf1', 'leaf2'].includes(key);
    if (resetBadge.running && resetBadge.startedAt) {
      const ts = new Date(resetBadge.startedAt).getTime();
      const elapsed = isNaN(ts) ? 0 : Math.floor((Date.now() - ts) / 1000);
      const elStr = elapsed >= 60 ? Math.floor(elapsed/60) + 'm ' + (elapsed%60) + 's' : elapsed + 's';
      if (isSwitch) {
        const phase = elapsed < 20  ? '① Connecting via Telnet...'
                    : elapsed < 50  ? '② Pushing config lines...'
                    : elapsed < 70  ? '③ Saving + reloading...'
                    : elapsed < 310 ? '④ Waiting for reboot... (' + Math.max(0, 310-elapsed) + 's left)'
                    : elapsed < 370 ? '⑤ Reconnecting via SSH...'
                    : '⑥ RSA keys + final save...';
        h += '<div id="bc-timer-' + key + '" style="' + detailStyle + 'color:#f39c12;"></div>';
        h += '<div class="switch-bar" style="margin-bottom:4px;"><div id="bc-bar-' + key + '" class="switch-bar-fill" style="width:0%;background:#f39c12;"></div></div>';
      } else {
        // ISE / CatC: elapsed + short message only — no switch-specific phase labels
        const shortMsg = (resetBadge.short || 'working...').substring(0, 80);
        h += '<div style="' + detailStyle + 'color:#f39c12;white-space:normal;">' + elStr + ' — ' + shortMsg + '</div>';
        h += '<div style="height:4px;margin-bottom:4px;"></div>';
      }
    } else {
      const txt = (resetBadge.short || '').substring(0, 60);
      h += '<div style="' + detailStyle + '" title="' + (resetBadge.short||'').replace(/"/g,'&quot;') + '">' + (txt || '&nbsp;') + '</div>';
      h += '<div style="height:4px;margin-bottom:4px;"></div>';
    }
    // Verify row — always rendered for uniform height
    if (verifyBadge !== null) {
      h += '<div style="display:flex;justify-content:space-between;align-items:center;font-size:11px;margin-bottom:4px;">';
      h += '<span style="color:#8899aa;">Verify</span>';
      h += '<span style="color:' + verifyBadge.color + ';font-weight:600;">' + verifyBadge.text + '</span>';
      h += '</div>';
      // Parse semicolon-separated check items (format: key=OK or key=FAIL extra:... or key=STILL_PRESENT)
      const vShort = verifyBadge.short || '';
      if (vShort) {
        const _esc = s => s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
        const parts = vShort.split(';').map(p => p.trim()).filter(p => p);
        let vHtml = '<div style="font-size:10px;line-height:1.6;border-top:1px solid #1e2e3e;padding-top:4px;margin-top:2px;">';
        for (const part of parts) {
          const eqIdx = part.indexOf('=');
          if (eqIdx === -1) {
            vHtml += '<div style="color:#8899aa;">' + _esc(part) + '</div>';
            continue;
          }
          const key = part.substring(0, eqIdx).trim();
          const val = part.substring(eqIdx + 1).trim();
          if (val === 'OK') {
            vHtml += '<div style="color:#00e68a;">&#10003; ' + _esc(key) + '</div>';
          } else if (val.startsWith('FAIL') || val === 'STILL_PRESENT' || val === 'MISSING') {
            const detail = val.replace(/^FAIL extra:/i,'').replace(/^FAIL/i,'').trim();
            vHtml += '<div style="color:#e74c3c;font-weight:600;">&#10007; ' + _esc(key) + (detail ? ': ' + _esc(detail) : '') + '</div>';
          } else {
            vHtml += '<div style="color:#8899aa;">' + _esc(part) + '</div>';
          }
        }
        vHtml += '</div>';
        h += vHtml;
      } else {
        h += '<div style="' + detailStyle + '">&nbsp;</div>';
      }
    } else {
      h += '<div style="display:flex;justify-content:space-between;align-items:center;font-size:11px;margin-bottom:2px;">';
      h += '<span style="color:#8899aa;">Verify</span>';
      h += '<span style="color:#334455;font-weight:600;">N/A</span>';
      h += '</div>';
      h += '<div style="' + detailStyle + '">&nbsp;</div>';
    }
    // Button pinned to bottom
    if (blocked) {
      h += '<button disabled style="margin-top:auto;background:#1a2d4a;color:#445566;border:1px solid #1e3050;padding:5px 10px;border-radius:4px;font-size:11px;width:100%;cursor:not-allowed;">&#9203; Spine Resetting...</button>';
    } else {
      h += '<button id="' + btnId + '" style="margin-top:auto;background:#c0392b;color:#fff;border:none;padding:5px 10px;border-radius:4px;cursor:pointer;font-size:11px;width:100%;">&#8635; ' + btnLabel + '</button>';
    }
    h += '</div>';
    return h;
  }

  for (const [key, info] of Object.entries(BASECONFIG_SWITCHES)) {
    const s = (statusData && statusData[key]) ? statusData[key] : {};
    const resetBadge  = _bcStatusBadge(s.reset  || null);
    const verifyBadge = _bcStatusBadge(s.verify || null);
    const isLeaf = key === 'leaf1' || key === 'leaf2';
    const blocked = isLeaf && spineRunning;
    const role = key === 'border_spine' ? 'border' : 'leaf';
    const roleLabel = key === 'border_spine' ? 'SPINE' : 'LEAF';
    html += _bcCard(key, info.name, info.ip, role, roleLabel, resetBadge, verifyBadge,
                    'baseconfig-btn-' + key, 'Reset', blocked, '');
  }

  // ISE card
  const iseS = (statusData && statusData.ise) ? statusData.ise : {};
  const iseBadge = _bcStatusBadge(iseS.reset || null);
  html += _bcCard('ise', 'ISE', '198.18.5.101', 'cc', 'ISE', iseBadge, null,
                  'baseconfig-btn-ise', 'Cleanup NADs', false, '');

  // Catalyst Center card
  const catcS = (statusData && statusData.catc) ? statusData.catc : {};
  const catcBadge = _bcStatusBadge(catcS.reset || null);
  html += _bcCard('catc', 'Catalyst Center', '198.18.5.100', 'cc', 'CATC', catcBadge, null,
                  'baseconfig-btn-catc', 'Cleanup Devices', false, '');

  html += '</div>';

  html += '<div id="baseconfig-log" style="margin-top:14px;background:#0d1117;border:1px solid #2a3040;border-radius:4px;padding:10px;font-size:11px;font-family:monospace;color:#8899aa;max-height:160px;overflow-y:auto;display:none;"></div>';

  // Only rebuild DOM if content changed
  if (grid._lastHtml === html && grid._lastPodId === podId) return;
  grid._lastHtml = html;
  grid._lastPodId = podId;
  grid.innerHTML = html;

  // Rebuild the 1-second timer registry from the current status data
  window._bcRunningTimers = {};
  for (const [key, s] of Object.entries(statusData || {})) {
    const badge = _bcStatusBadge(s.reset || null);
    if (badge.running && badge.startedAt) {
      window._bcRunningTimers[key] = new Date(badge.startedAt).getTime();
    }
  }
  // Tick immediately so the timer shows correct value before the next 1-second interval
  _bcTickTimers();

  // Wire buttons — must run after every innerHTML replacement
  _bcWireButtons(podId);
}

function _bcWireButtons(podId) {
  const allBtn = document.getElementById('baseconfig-all-btn');
  if (allBtn) allBtn.onclick = () => triggerBaseConfig(podId, 'all');
  const verifyBtn = document.getElementById('baseconfig-verify-btn');
  if (verifyBtn) verifyBtn.onclick = () => triggerBaseConfigVerify(podId);
  const clearBtn = document.getElementById('baseconfig-clear-btn');
  if (clearBtn) clearBtn.onclick = () => clearBaseConfigStatus(podId);
  for (const key of Object.keys(BASECONFIG_SWITCHES)) {
    const btn = document.getElementById('baseconfig-btn-' + key);
    if (btn) btn.onclick = () => triggerBaseConfig(podId, key);
  }
  const iseBtn = document.getElementById('baseconfig-btn-ise');
  if (iseBtn) iseBtn.onclick = () => triggerBaseConfigService(podId, 'ise');
  const catcBtn = document.getElementById('baseconfig-btn-catc');
  if (catcBtn) catcBtn.onclick = () => triggerBaseConfigService(podId, 'catc');
}

async function triggerBaseConfig(podId, switchKey) {
  const grid = document.getElementById('baseconfig-grid');
  if (grid) grid._lastHtml = null;  // force re-render so log area shows
  const logEl = document.getElementById('baseconfig-log');
  if (logEl) { logEl.style.display = 'block'; logEl.textContent = 'Starting base config reset for ' + switchKey + '...\\n'; }
  const r = await fetch('/api/baseconfig/reset/' + podId + '/' + switchKey, { method: 'POST' });
  const data = await r.json();
  if (logEl) logEl.textContent += (data.message || JSON.stringify(data)) + '\\n';
  // Poll status cards + log — runs until no RUNNING state or 10 min max (200 x 3s)
  let polls = 0;
  const poll = setInterval(async () => {
    polls++;
    const [lr, sr] = await Promise.all([
      fetch('/api/logs/' + podId).then(r => r.json()),
      fetch('/api/baseconfig/status/' + podId).then(r => r.json()),
    ]);
    const relevant = lr.filter(l => l.includes('[baseconfig/')).slice(-12);
    if (logEl) logEl.textContent = relevant.join('\\n');
    renderBaseConfigGrid(podId, sr);
    const stillRunning = Object.values(sr || {}).some(s => (s.reset||'').includes('RUNNING') || (s.verify||'').includes('RUNNING'));
    if ((!stillRunning && polls > 5) || polls > 200) clearInterval(poll);
  }, 3000);
}

async function triggerBaseConfigService(podId, service) {
  const grid = document.getElementById('baseconfig-grid');
  if (grid) grid._lastHtml = null;
  const logEl = document.getElementById('baseconfig-log');
  if (logEl) { logEl.style.display = 'block'; logEl.textContent = 'Starting ' + service.toUpperCase() + ' cleanup...\\n'; }
  const r = await fetch('/api/baseconfig/service/' + podId + '/' + service, { method: 'POST' });
  const data = await r.json();
  if (logEl) logEl.textContent += (data.message || JSON.stringify(data)) + '\\n';
  let polls = 0;
  const poll = setInterval(async () => {
    polls++;
    const [lr, sr] = await Promise.all([
      fetch('/api/logs/' + podId).then(r => r.json()),
      fetch('/api/baseconfig/status/' + podId).then(r => r.json()),
    ]);
    const relevant = lr.filter(l => l.includes('[baseconfig/' + service + ']')).slice(-8);
    if (logEl) logEl.textContent = relevant.join('\\n');
    renderBaseConfigGrid(podId, sr);
    const badge = _bcStatusBadge(sr[service] ? sr[service].reset : null);
    if (!badge.running || polls > 20) clearInterval(poll);
  }, 3000);
}

async function triggerBaseConfigVerify(podId) {
  const grid = document.getElementById('baseconfig-grid');
  if (grid) grid._lastHtml = null;
  const logEl = document.getElementById('baseconfig-log');
  if (logEl) { logEl.style.display = 'block'; logEl.textContent = 'Starting verify...\\n'; }
  const r = await fetch('/api/baseconfig/verify/' + podId, { method: 'POST' });
  const data = await r.json();
  if (logEl) logEl.textContent += (data.message || JSON.stringify(data)) + '\\n';
  let polls = 0;
  const poll = setInterval(async () => {
    polls++;
    const [lr, sr] = await Promise.all([
      fetch('/api/logs/' + podId).then(r => r.json()),
      fetch('/api/baseconfig/status/' + podId).then(r => r.json()),
    ]);
    const relevant = lr.filter(l => l.includes('[verify/')).slice(-12);
    if (logEl) logEl.textContent = relevant.join('\\n');
    renderBaseConfigGrid(podId, sr);
    // Stop only when all switch verify results are present and none are still RUNNING
    const switchKeys = Object.keys(BASECONFIG_SWITCHES);
    const allDone = switchKeys.every(k => {
      const v = (sr[k] && sr[k].verify) || '';
      return v && !v.includes('RUNNING');
    });
    if ((allDone && polls > 2) || polls > 60) clearInterval(poll);
  }, 3000);
}

async function clearBaseConfigStatus(podId) {
  await fetch('/api/baseconfig/clear/' + podId, { method: 'POST' });
  const grid = document.getElementById('baseconfig-grid');
  if (grid) grid._lastHtml = null;
  loadBaseConfig(podId);
}

async function triggerFabric(podId, action) {
  const logEl = document.getElementById('fabric-log');
  if (logEl) { logEl.style.display = 'block'; logEl.textContent = 'Starting ' + action + '...\\n'; }
  const r = await fetch('/api/fabric/' + action + '/' + podId, { method: 'POST' });
  const data = await r.json();
  if (logEl) logEl.textContent += (data.message || JSON.stringify(data)) + '\\n';
  // Clear _lastHtml so the next global poll forces a re-render with running state
  const grid = document.getElementById('fabric-grid');
  if (grid) grid._lastHtml = null;
  // Immediate refresh to show running state
  await loadFabricStatus(podId);
}

async function loadCatcStatus(podId) {
  // Returns parsed step data; also updates #catc-progress-area if it exists
  let data;
  try {
    data = await fetch('/api/catc/status/' + podId).then(r => r.json());
  } catch(e) { return null; }

  const steps   = data.steps   || [];
  const done    = data.done    || 0;
  const total = data.total || 6;
  const overall = data.overall || 'pending';

  const pct      = total > 0 ? Math.round(done / total * 100) : 0;
  const barColor = overall === 'completed' ? '#00e68a'
                 : overall === 'failed'    ? '#ff4757'
                 : overall === 'running'   ? '#02c8ff' : '#445566';
  const labelText = overall === 'completed' ? 'Complete \u2014 all ' + total + ' steps done'
                  : overall === 'failed'    ? 'Failed'
                  : overall === 'running'   ? 'Running...'
                  : overall === 'pending'   ? 'Not started' : overall;

  let h = '';
  h += '<div style="margin-bottom:10px;">';
  h += '<div style="display:flex;justify-content:space-between;font-size:11px;color:#8899aa;margin-bottom:4px;">';
  h += '<span>' + labelText + '</span>';
  h += '<span>' + pct + '% (' + done + '/' + total + ')</span>';
  h += '</div>';
  h += '<div style="background:#0d1117;border-radius:4px;height:6px;overflow:hidden;">';
  h += '<div style="height:100%;border-radius:4px;background:' + barColor + ';width:' + pct + '%;transition:width 0.4s;"></div>';
  h += '</div></div>';
  h += '<div style="display:flex;flex-direction:column;gap:5px;">';
  steps.forEach(s => {
    const icon  = s.status === 'completed' ? '&#10003;' : s.status === 'failed' ? '&#10007;' : s.status === 'running' ? '&#9696;' : '&#9675;';
    const color = s.status === 'completed' ? '#00e68a'  : s.status === 'failed' ? '#ff4757'  : s.status === 'running' ? '#02c8ff' : '#445566';
    h += '<div style="display:flex;align-items:flex-start;gap:8px;font-size:11px;">';
    h += '<span style="color:' + color + ';min-width:12px;margin-top:1px;">' + icon + '</span>';
    h += '<span style="color:#cdd6e0;min-width:170px;">' + s.label + '</span>';
    if (s.message) h += '<span style="color:#8899aa;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + s.message.replace(/"/g, '&quot;') + '">' + s.message + '</span>';
    h += '</div>';
  });
  h += '</div>';

  const area = document.getElementById('catc-progress-area');
  if (area) area.innerHTML = h;
  return data;
}

function renderCatcTile(podId) {
  const container = document.getElementById('catc-tile-container');
  if (!container || !podId) return;

  // Re-initialize if podId changed — avoids stale closure on buttons when switching PODs
  if (container._initialized && container._podId === podId) {
    loadCatcStatus(podId);
    return;
  }
  container._initialized = true;
  container._podId = podId;
  // Clear any stale poll from previous POD
  if (window._catcPoll) { clearInterval(window._catcPoll); window._catcPoll = null; }
  container.innerHTML =
      '<div style="background:#0a1628;border:1px solid #1a2d4a;border-radius:8px;padding:14px;">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">' +
          '<div>' +
            '<span style="font-size:13px;font-weight:600;color:#cdd6e0;">Catalyst Center Discovery</span>' +
            '<span style="font-size:10px;color:#667788;margin-left:8px;">198.18.5.100</span>' +
          '</div>' +
          '<div style="display:flex;gap:6px;">' +
            '<button id="catc-discover-btn" style="background:#7b4fff;color:#fff;border:none;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">&#128269; Discover</button>' +
            '<button id="catc-rerun-btn" style="background:#1a2d4a;color:#8899aa;border:1px solid #2a3d5a;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px;">&#8635; Re-run</button>' +
            '<button id="catc-reset-btn" style="background:#1a2d4a;color:#e74c3c;border:1px solid #e74c3c;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px;">&#10006; Reset</button>' +
          '</div>' +
        '</div>' +
        '<div id="catc-progress-area"></div>' +
      '</div>';

  document.getElementById('catc-discover-btn').addEventListener('click', () => triggerCatcDiscover(podId));
  document.getElementById('catc-rerun-btn').addEventListener('click',    () => triggerCatcDiscover(podId));
  document.getElementById('catc-reset-btn').addEventListener('click',    () => resetCatcDiscover(podId));

  loadCatcStatus(podId);
}

async function triggerCatcDiscover(podId) {
  // Clear any stale poll (re-click or POD switch mid-run)
  if (window._catcPoll) { clearInterval(window._catcPoll); window._catcPoll = null; }

  const btn   = document.getElementById('catc-discover-btn');
  const rerun = document.getElementById('catc-rerun-btn');
  const area  = document.getElementById('catc-progress-area');
  if (btn)   { btn.disabled   = true;  btn.textContent = 'Running...'; }
  if (rerun) { rerun.disabled = true; }
  if (area)  { area.innerHTML = '<div style="color:#8899aa;font-size:11px;">Starting...</div>'; }

  const r = await fetch('/api/catc/discover/' + podId, { method: 'POST' });
  const data = await r.json();
  if (data.status === 'error') {
    if (area) area.innerHTML = '<div style="color:#ff4757;font-size:11px;">&#10007; ' + (data.message || 'Error') + '</div>';
    if (btn)   { btn.disabled = false;   btn.innerHTML = '&#128269; Discover'; }
    if (rerun) { rerun.disabled = false; }
    return;
  }

  // Poll until done
  let polls = 0;
  window._catcPoll = setInterval(async () => {
    polls++;
    const sr = await loadCatcStatus(podId);
    if (!sr || !sr.running || polls >= 60) {
      clearInterval(window._catcPoll);
      window._catcPoll = null;
      // Final refresh to ensure terminal state is rendered
      await loadCatcStatus(podId);
      if (btn)   { btn.disabled = false;   btn.innerHTML = '&#128269; Discover'; }
      if (rerun) { rerun.disabled = false; }
    }
  }, 3000);
}

async function resetCatcDiscover(podId) {
  if (!confirm('Reset Catalyst Center discovery for ' + podId + '? This clears the step log so you can re-run from scratch.')) return;
  const btn   = document.getElementById('catc-reset-btn');
  const area  = document.getElementById('catc-progress-area');
  if (btn)  { btn.disabled = true; btn.textContent = 'Resetting...'; }
  await fetch('/api/catc/clear/' + podId, { method: 'POST' });
  if (area) area.innerHTML = '<div style="color:#8899aa;font-size:11px;">Reset — ready to discover.</div>';
  if (btn)  { btn.disabled = false; btn.innerHTML = '&#10006; Reset'; }
  loadCatcStatus(podId);
}

function closeDetail() {
  document.getElementById('detail-panel').style.display = 'none';
  const el = document.getElementById('detail-pod-id');
  el.textContent = '';
  el.dataset.podId = '';
  if (logPollId) clearInterval(logPollId);
  if (stepPollId) { clearInterval(stepPollId); stepPollId = null; stepPollPod = null; }
  // Clear CatC tile polls and reset _initialized so buttons re-wire on next open
  if (window._catcPoll)     { clearInterval(window._catcPoll);     window._catcPoll     = null; }
  if (window._sdaCatcPoll)  { clearInterval(window._sdaCatcPoll);  window._sdaCatcPoll  = null; }
  if (window._sdaPoller)    { clearInterval(window._sdaPoller);    window._sdaPoller    = null; }
  if (window._fabricPoller) { clearInterval(window._fabricPoller); window._fabricPoller = null; }
  if (window._cfPoller)     { clearInterval(window._cfPoller);     window._cfPoller     = null; }
  const ct = document.getElementById('catc-tile-container');
  if (ct) { ct._initialized = false; ct._podId = null; }
  const sct = document.getElementById('sda-catc-tile-container');
  if (sct) { sct._initialized = false; sct._podId = null; }
}

async function connectAllVpn() {
  const btn = document.getElementById('btn-vpn-all');
  const status = document.getElementById('docker-status');
  btn.disabled = true;
  btn.textContent = 'Connecting...';
  status.textContent = 'Connecting all VPNs...';

  const r = await fetch('/api/vpn-connect-all', { method: 'POST' });
  const data = await r.json();
  status.textContent = data.output.slice(0, 300);
  btn.disabled = false;
  btn.textContent = '▶ Connect All VPN';
  setTimeout(() => status.textContent = '', 10000);
  load();
}

// Patch: the virtual proctor. Preps the event in the proctor kit, then opens a
// Claude desktop session there (claude:// link; Claude asks to confirm the folder,
// then press Enter on "Start proctoring.").
async function startPatch() {
  const btn = document.getElementById('btn-patch-start');
  const status = document.getElementById('patch-status');
  if (!confirm('Start Patch for a new event?\\n\\n  • Checks the Patch Webex bot\\n  • Archives tickets from the last event (not deleted)\\n  • Pulls the latest fixes\\n  • Opens your proctor session in Claude')) return;
  btn.disabled = true;
  status.style.color = '#667788';
  status.textContent = 'Starting Patch...';
  try {
    const r = await fetch('/api/patch/start', { method: 'POST' });
    const d = await r.json();
    if (!d.ok) {
      status.style.color = '#ef4444';
      status.textContent = 'Patch not started: ' + (d.error || d.prep || 'unknown error').slice(0, 200);
      return;
    }
    status.style.color = '#fbab18';
    status.textContent = '✓ ' + (d.bot || '').split('\\n')[0] + ' — opening Claude: confirm the folder, then press Enter.';
    window.location.href = d.session_link;
  } catch (e) {
    status.style.color = '#ef4444';
    status.textContent = 'Patch not started: ' + e;
  } finally {
    btn.disabled = false;
  }
}

async function fullReset() {
  if (!confirm('Full Reset will:\\n\\n  \u2022 Stop ALL containers for every POD\\n  \u2022 Delete ALL PODs from the dashboard\\n  \u2022 Wipe all pipeline, SCC, Duo, ISE, and fabric data\\n  \u2022 Delete all SCC session files\\n\\nThis cannot be undone. Continue?')) return;
  const confirm2 = prompt('Type RESET to confirm:');
  if (confirm2 !== 'RESET') { alert('Full reset cancelled.'); return; }

  const btn = document.getElementById('btn-full-reset');
  const status = document.getElementById('docker-status');
  btn.disabled = true;
  btn.textContent = 'Resetting...';
  status.textContent = 'Full reset running — stopping containers and wiping data...';

  let data;
  try {
    const r = await fetch('/api/full-reset', { method: 'POST' });
    data = await r.json();
  } catch (e) {
    data = { status: 'error', message: 'Full reset request failed: ' + e };
  }
  btn.disabled = false;
  btn.textContent = '\u26A0 Full Reset';
  // A reset that did not finish used to be indistinguishable from one
  // that did: the endpoint always said "complete" and this line only
  // printed that message, so PODs stayed listed with no explanation.
  if (data.status !== 'ok') {
    status.textContent = data.message || 'Full reset FAILED';
    status.style.color = '#fca5a5';
    alert('Full Reset did not fully complete:\\n\\n'
          + ((data.errors && data.errors.length)
               ? data.errors.join('\\n')
               : (data.message || 'unknown error')));
    if (data.steps) console.log('full-reset steps:', data.steps);
  } else {
    status.style.color = '';
    status.textContent = data.message || 'Done';
    setTimeout(() => status.textContent = '', 10000);
  }
  await load();
}

let _sccRefreshPoller = null;  // module-level so re-clicks cancel the old poller
let _sccResetAllPoller = null;

async function resetAllSccOrgs() {
  const btn    = document.getElementById('btn-scc-reset-all');
  const status = document.getElementById('scc-reset-all-status');
  if (!confirm('Run full SCC reset (Phase 1 API + Phase 2 browser) for ALL managed PODs?\\n\\nThis runs sequentially — allow ~3 min per POD.')) return;

  btn.disabled = true;
  btn.textContent = '\u23f3 Running...';
  status.style.color = '#02c8ff';
  status.textContent = 'Starting...';

  if (_sccResetAllPoller) { clearInterval(_sccResetAllPoller); _sccResetAllPoller = null; }

  const _reset = () => {
    if (_sccResetAllPoller) { clearInterval(_sccResetAllPoller); _sccResetAllPoller = null; }
    btn.disabled = false;
    btn.textContent = '\u2699 Reset All SCC Orgs';
  };

  try {
    const r = await fetch('/api/scc/reset-all', { method: 'POST', headers: {'Content-Type':'application/json'} });
    const d = await r.json();
    if (d.status === 'already_running') {
      _reset();
      status.style.color = '#f0a500';
      status.textContent = 'Already running — check Live Logs';
      return;
    }
    if (d.status !== 'started') {
      _reset();
      status.style.color = '#ff4757';
      status.textContent = 'Error: ' + (d.message || JSON.stringify(d));
      return;
    }
    const total = d.total || '?';
    status.textContent = 'Running — 0/' + total + ' PODs done';

    _sccResetAllPoller = setInterval(async () => {
      try {
        const sr = await fetch('/api/scc/reset-all-status');
        const sd = await sr.json();
        if (!sd.running && sd.done > 0) {
          clearInterval(_sccResetAllPoller); _sccResetAllPoller = null;
          _reset();
          const errs = sd.errors || [];
          if (errs.length === 0) {
            status.style.color = '#00e68a';
            status.textContent = '\u2713 All ' + sd.done + ' POD(s) reset successfully';
          } else {
            status.style.color = '#f0a500';
            status.textContent = '\u26a0 ' + sd.done + ' done, ' + errs.length + ' with warnings: ' + errs.join(', ');
          }
        } else if (sd.running) {
          status.style.color = '#02c8ff';
          status.textContent = 'Running — ' + sd.done + '/' + sd.total + ' done'
            + (sd.current ? ' (current: ' + sd.current + ')' : '');
        }
      } catch(e) {}
    }, 4000);

  } catch(e) {
    _reset();
    status.style.color = '#ff4757';
    status.textContent = 'Request failed: ' + e;
  }
}

load();
setInterval(load, 5000);
loadUpgradeConfig();
initOrgCredsList();
loadAutomatorKeys();
loadKbTopCard();
setInterval(loadKbTopCard, 30000);

// ── Knowledge Base ────────────────────────────────────────────────────────────

// Shared category list and color map — single source of truth for all KB modals
const KB_CATEGORIES = [
  "General",
  "SDA Fabric Provisioning",
  "EVPN Fabric Provisioning",
  "EVPN Catalyst Center Discovery",
  "Configure & Test WLC",
  "Macro / Micro Segmentation",
  "Enable SGTs",
  "Connect Infrastructure",
  "Connect DUO IDP",
  "Secure Private Access Configuration",
  "Secure Internet Access Configure",
  "Secure SD-WAN Local Enforcement",
  "Secure Firewall - SGT Enforcement",
  "Experience Insights Integration",
  "NDFC - DC Fabric Deployment",
  "Install Thousandeyes Agents on Leaf Switches",
];

const KB_CAT_COLORS = {
  "General":                                    "#667788",
  "SDA Fabric Provisioning":                    "#2ecc71",
  "EVPN Fabric Provisioning":                   "#00bceb",
  "EVPN Catalyst Center Discovery":             "#0097b2",
  "Configure & Test WLC":                       "#9b59b6",
  "Macro / Micro Segmentation":                 "#e74c3c",
  "Enable SGTs":                                "#e67e22",
  "Connect Infrastructure":                     "#3498db",
  "Connect DUO IDP":                            "#1abc9c",
  "Secure Private Access Configuration":        "#c0392b",
  "Secure Internet Access Configure":           "#f39c12",
  "Secure SD-WAN Local Enforcement":            "#27ae60",
  "Secure Firewall - SGT Enforcement":          "#a93226",
  "Experience Insights Integration":            "#8e44ad",
  "NDFC - DC Fabric Deployment":               "#2980b9",
  "Install Thousandeyes Agents on Leaf Switches": "#16a085",
};

function kbCategoryOptions(selected) {
  return KB_CATEGORIES.map(c =>
    '<option value="' + c + '"' + (c === (selected||'General') ? ' selected' : '') + '>' + c + '</option>'
  ).join('');
}

function kbCatColor(cat) {
  return KB_CAT_COLORS[cat] || '#667788';
}

function kbRenderArticleBody(body) {
   // Convert ![alt](url) to <img> for images or a download link for other files.
   // Supports /api/kb/image/ local URLs and raw.githubusercontent URLs.
   const IMG_EXTS = /\\.(png|jpg|jpeg|gif|webp)$/i;
   function _kbRenderMedia(alt, url) {
     const fname = url.split('/').pop().split('?')[0];
     if (IMG_EXTS.test(fname)) {
       return '<br><img src="' + url + '" alt="' + alt + '" style="max-width:100%;border-radius:4px;margin:8px 0;border:1px solid #30363d;"><br>';
     }
     // Non-image — render as download link
     const label = alt || fname;
     return '<br><a href="' + url + '" download="' + fname + '" style="display:inline-flex;align-items:center;gap:6px;background:#1a2233;border:1px solid #30363d;border-radius:4px;padding:5px 12px;color:#00bceb;font-size:12px;text-decoration:none;margin:6px 0;">&#128206; ' + label + '</a><br>';
   }
   const escaped = (body || '')
     .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
   return escaped
     .replace(/!\\[([^\\]]*)\\]\\((\\/api\\/kb\\/image\\/[^)]+)\\)/g, (_, alt, url) => _kbRenderMedia(alt, url))
     .replace(/!\\[([^\\]]*)\\]\\((https:\\/\\/raw\\.githubusercontent[^)]+)\\)/g, (_, alt, url) => _kbRenderMedia(alt, url))
     .replace(/\\n/g,'<br>');
}

async function loadKbTopCard() {
  try {
    const r = await fetch('/api/kb/status');
    const st = await r.json();
    const countEl = document.getElementById('kb-top-count');
    if (countEl) countEl.textContent = (st.published || 0) + ' articles';
  } catch(e) {}

  try {
    const r = await fetch('/api/kb/articles?status=published&limit=3');
    const arts = await r.json();
    const el = document.getElementById('kb-top-recent');
    if (!el) return;
    if (!arts.length) { el.textContent = 'No articles yet — be the first to contribute!'; return; }
    el.innerHTML = arts.map(a =>
      '<div style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#8899aa;margin-bottom:2px;">&#8250; ' + a.title + '</div>'
    ).join('');
  } catch(e) {}
}

function openKbPanel(newArticle) {
  const modal = document.getElementById('kb-standalone-modal');
  modal.style.display = 'flex';
  loadKbStandalone();
  if (newArticle) setTimeout(() => { const a = document.getElementById('kb-sa-add-btn'); if(a) a.click(); }, 400);
}

function closeKbModal() {
  document.getElementById('kb-standalone-modal').style.display = 'none';
}

// Close on backdrop click
document.getElementById('kb-standalone-modal').addEventListener('click', function(e) {
  if (e.target === this) closeKbModal();
});

async function loadKbStandalone() {
  const grid = document.getElementById('kb-standalone-grid');
  if (!grid) return;

  let st = {};
  try { const r = await fetch('/api/kb/status'); st = await r.json(); } catch(e) {}

  let html = '<div style="display:flex;align-items:center;gap:12px;margin-bottom:14px;">'
    + '<span style="font-size:13px;color:#667788;">' + (st.published||0) + ' articles</span>'
    + '<span style="font-size:11px;color:#27ae60;">&#127757; Connected to Shared KB</span>'
    + '<button id="kb-sa-add-btn" style="margin-left:auto;background:#27ae60;color:#fff;border:none;padding:7px 16px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">+ New Article</button>'
    + '</div>';

  html += '<div style="display:flex;gap:8px;margin-bottom:14px;">'
    + '<input id="kb-sa-search-input" type="text" placeholder="Search articles..." '
    + 'style="flex:1;background:#0d1117;border:1px solid #2a3040;color:#c9d1d9;padding:8px 12px;border-radius:4px;font-size:13px;">'
    + '<button id="kb-sa-search-btn" style="background:#02c8ff;color:#000;border:none;padding:8px 16px;border-radius:4px;cursor:pointer;font-weight:600;font-size:13px;">Search</button>'
    + '</div>'
    + '<div id="kb-sa-answer" style="display:none;background:#0d1117;border:1px solid #2a3040;border-radius:4px;padding:12px;margin-bottom:14px;font-size:13px;color:#c9d1d9;white-space:pre-wrap;"></div>';

  html += '<div id="kb-sa-articles-list"></div>';

   // Article modal (reuse same structure, different IDs)
   html += '<div id="kb-sa-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.80);z-index:10100;align-items:center;justify-content:center;">'
     + '<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:24px;width:680px;max-height:85vh;overflow-y:auto;">'
     + '<div style="display:flex;align-items:center;gap:10px;margin-bottom:14px;">'
     + '<div style="font-size:16px;font-weight:700;color:#00bceb;flex:1;" id="kb-sa-modal-title">New Article</div>'
     + '<button id="kb-sa-m-edit-btn" onclick="kbSaSwitchToEdit()" style="display:none;background:#21262d;color:#c9d1d9;border:1px solid #30363d;padding:5px 14px;border-radius:4px;cursor:pointer;font-size:12px;">&#9998; Edit</button>'
     + '</div>'
     + '<div id="kb-sa-view-body" style="display:none;background:#0d1117;border:1px solid #30363d;border-radius:4px;padding:12px 14px;font-size:13px;color:#c9d1d9;line-height:1.7;margin-bottom:10px;min-height:80px;"></div>'
     + '<input id="kb-sa-m-title" placeholder="Title" style="width:100%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 10px;border-radius:4px;font-size:14px;margin-bottom:10px;box-sizing:border-box;">'
     + '<textarea id="kb-sa-m-body" rows="14" placeholder="Write your notes here..." style="width:100%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 10px;border-radius:4px;font-size:13px;font-family:monospace;margin-bottom:6px;box-sizing:border-box;resize:vertical;"></textarea>'
     + '<div style="margin-bottom:10px;display:flex;align-items:center;gap:8px;" id="kb-sa-img-row">'
     + '<label id="kb-sa-img-label" style="background:#1a2a1a;color:#27ae60;border:1px solid #27ae6055;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:11px;font-weight:600;">&#128247; Add Screenshot'
     + '<input type="file" id="kb-sa-img-input" accept="image/*" style="display:none;" onchange="kbSaUploadImage(this)"></label>'
     + '<label id="kb-sa-file-label" style="background:#1a2233;color:#00bceb;border:1px solid #00bceb55;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:11px;font-weight:600;">&#128206; Attach File'
     + '<input type="file" id="kb-sa-file-input" accept=".txt,.log,.cfg,.conf,.json,.csv,.yaml,.yml,.xml,.py,.js,.sh,.md" style="display:none;" onchange="kbSaUploadFile(this)"></label>'
     + '<span id="kb-sa-img-status" style="font-size:11px;color:#667788;"></span>'
     + '</div>'
     + '<div style="display:flex;gap:8px;margin-bottom:14px;" id="kb-sa-meta-row">'
     + '<input id="kb-sa-m-tags" placeholder="Tags (comma separated)" style="flex:1;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:7px 10px;border-radius:4px;font-size:12px;">'
      + '<select id="kb-sa-m-category" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:7px 8px;border-radius:4px;font-size:12px;">'
      + kbCategoryOptions()
      + '</select>'
      + '</div>'
     + '<div style="display:flex;gap:8px;justify-content:flex-end;" id="kb-sa-action-row">'
    + '<button id="kb-sa-m-delete" style="background:#c0392b;color:#fff;border:none;padding:7px 16px;border-radius:4px;cursor:pointer;display:none;">Delete</button>'
    + '<button id="kb-sa-m-cancel" style="background:#21262d;color:#c9d1d9;border:1px solid #30363d;padding:7px 16px;border-radius:4px;cursor:pointer;margin-left:auto;">Cancel</button>'
    + '<button id="kb-sa-m-save" style="background:#00bceb;color:#000;border:none;padding:7px 20px;border-radius:4px;cursor:pointer;font-weight:700;">Save</button>'
    + '</div></div></div>';

  grid.innerHTML = html;
  await refreshKbSaList();

  setTimeout(() => {
    const si  = document.getElementById('kb-sa-search-input');
    const sb  = document.getElementById('kb-sa-search-btn');
    const ab  = document.getElementById('kb-sa-add-btn');
    if (ab) ab.onclick = () => kbSaOpenModal(null);
    if (sb) sb.onclick = () => refreshKbSaList();
    if (si) si.onkeydown = e => { if (e.key === 'Enter') refreshKbSaList(); };

    const mc = document.getElementById('kb-sa-m-cancel');
    const ms = document.getElementById('kb-sa-m-save');
    const md = document.getElementById('kb-sa-m-delete');
    if (mc) mc.onclick = () => { document.getElementById('kb-sa-modal').style.display = 'none'; };
    if (ms) ms.onclick = kbSaSaveModal;
    if (md) md.onclick = kbSaDeleteArticle;
  }, 0);
}

let _kbSaCurrentId = null;

async function refreshKbSaList() {
  const el = document.getElementById('kb-sa-articles-list');
  if (!el) return;
  const q = (document.getElementById('kb-sa-search-input') || {value:''}).value.trim();
  let articles = [];
  try {
    if (q) {
      const r = await fetch('/api/kb/search?q=' + encodeURIComponent(q) + '&status=published&top_k=20');
      articles = (await r.json()).results || [];
    } else {
      const r = await fetch('/api/kb/articles?status=published&limit=200');
      articles = await r.json();
    }
  } catch(e) { el.innerHTML = '<div style="color:#e74c3c;padding:20px;">Error: ' + e + '</div>'; return; }

  if (!articles.length) {
    el.innerHTML = q
      ? '<div style="color:#667788;padding:20px;">No articles matched.</div>'
      : '<div style="color:#667788;padding:20px;">No articles yet. Click <b style="color:#00bceb">+ New Article</b> to add the first one.</div>';
    return;
  }

  el.innerHTML = articles.map(a => {
    const cc = kbCatColor(a.category||'General');
    const score = a.score != null ? ' <span style="color:#556677;font-size:10px;">&#8212; ' + (a.score*100).toFixed(0) + '% match</span>' : '';
    const preview = (a.body||'').replace(/[#*`]/g,'').substring(0,120).trim();
    return '<div style="background:#0d1117;border:1px solid #1e2d40;border-radius:6px;padding:12px 16px;margin-bottom:8px;display:flex;align-items:center;gap:8px;">'
      + '<div style="flex:1;cursor:pointer;" onclick="kbSaViewArticle(' + a.id + ')">'
      + '<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">'
      + '<span style="background:' + cc + '22;color:' + cc + ';border:1px solid ' + cc + '44;border-radius:3px;padding:1px 7px;font-size:10px;font-weight:700;text-transform:uppercase;">' + (a.category||'general') + '</span>'
      + '<span style="font-size:13px;font-weight:600;color:#c9d1d9;">' + a.title + score + '</span>'
      + (a.tags ? '<span style="margin-left:auto;font-size:10px;color:#445566;">' + a.tags + '</span>' : '')
      + '</div>'
      + (preview ? '<div style="font-size:11px;color:#556677;margin-top:2px;">' + preview + (a.body.length > 120 ? '...' : '') + '</div>' : '')
      + '</div>'
      + '<button title="Contribute to Shared KB" '
      + 'style="flex-shrink:0;background:#1a3a1a;color:#27ae60;border:1px solid #27ae6055;padding:4px 10px;border-radius:4px;cursor:pointer;font-size:11px;font-weight:600;white-space:nowrap;" '
      + 'onclick="event.stopPropagation();kbContribute(' + a.id + ',this)">&#127757; Contribute</button>'
      + '</div>';
  }).join('');
}

async function kbSaViewArticle(id) {
  _kbSaCurrentId = id;
  const r = await fetch('/api/kb/article/' + id);
  kbSaOpenModal(await r.json());
}

function kbSaOpenModal(art) {
  const isNew = !art;
  document.getElementById('kb-sa-modal-title').textContent = isNew ? 'New Article' : art.title;
  document.getElementById('kb-sa-m-title').value    = art ? (art.title||'')    : '';
  document.getElementById('kb-sa-m-body').value     = art ? (art.body||'')     : '';
  document.getElementById('kb-sa-m-tags').value     = art ? (art.tags||'')     : '';
  document.getElementById('kb-sa-m-category').value = art ? (art.category||'General') : 'General';
  const del     = document.getElementById('kb-sa-m-delete');
  const editBtn = document.getElementById('kb-sa-m-edit-btn');
  const viewDiv = document.getElementById('kb-sa-view-body');
  const titleIn = document.getElementById('kb-sa-m-title');
  const bodyTA  = document.getElementById('kb-sa-m-body');
  const imgRow  = document.getElementById('kb-sa-img-row');
  const metaRow = document.getElementById('kb-sa-meta-row');
  if (!art) _kbSaCurrentId = null;
  if (del) del.style.display = art ? 'inline-block' : 'none';

  const saveBtn = document.getElementById('kb-sa-m-save');
  if (isNew) {
    // New article — show edit form directly
    viewDiv.style.display  = 'none';
    editBtn.style.display  = 'none';
    titleIn.style.display  = '';
    bodyTA.style.display   = '';
    imgRow.style.display   = 'flex';
    metaRow.style.display  = 'flex';
    if (saveBtn) saveBtn.style.display = '';
  } else {
    // Existing article — show rendered view, hide edit form
    viewDiv.innerHTML = kbRenderArticleBody(art.body || '');
    viewDiv.style.display  = 'block';
    editBtn.style.display  = 'inline-block';
    titleIn.style.display  = 'none';
    bodyTA.style.display   = 'none';
    imgRow.style.display   = 'none';
    metaRow.style.display  = 'none';
    if (saveBtn) saveBtn.style.display = 'none';
    if (del) del.style.display = 'none';
  }
  document.getElementById('kb-sa-modal').style.display = 'flex';
}

function kbSaSwitchToEdit() {
  document.getElementById('kb-sa-modal-title').textContent = 'Edit Article';
  document.getElementById('kb-sa-view-body').style.display  = 'none';
  document.getElementById('kb-sa-m-edit-btn').style.display = 'none';
  document.getElementById('kb-sa-m-title').style.display    = '';
  document.getElementById('kb-sa-m-body').style.display     = '';
  document.getElementById('kb-sa-img-row').style.display    = 'flex';
  document.getElementById('kb-sa-meta-row').style.display   = 'flex';
  const saveBtn = document.getElementById('kb-sa-m-save');
  const delBtn  = document.getElementById('kb-sa-m-delete');
  if (saveBtn) saveBtn.style.display = '';
  if (delBtn && _kbSaCurrentId) delBtn.style.display = 'inline-block';
}

async function kbSaSaveModal() {
  const payload = {
    title:    document.getElementById('kb-sa-m-title').value.trim(),
    body:     document.getElementById('kb-sa-m-body').value.trim(),
    tags:     document.getElementById('kb-sa-m-tags').value.trim(),
    category: document.getElementById('kb-sa-m-category').value,
    status:   'published',
  };
  if (!payload.title || !payload.body) { alert('Title and body are required.'); return; }
  const btn = document.getElementById('kb-sa-m-save');
  btn.textContent = 'Saving...'; btn.disabled = true;
  if (_kbSaCurrentId) {
    await fetch('/api/kb/article/' + _kbSaCurrentId, {method:'PUT', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
  } else {
    await fetch('/api/kb/article', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
  }
  btn.textContent = 'Save'; btn.disabled = false;
  document.getElementById('kb-sa-modal').style.display = 'none';
  _kbSaCurrentId = null;
  await refreshKbSaList();
  loadKbTopCard();
}

async function kbSaDeleteArticle() {
  if (!_kbSaCurrentId) return;
  if (!confirm('Delete this article?')) return;
  await fetch('/api/kb/article/' + _kbSaCurrentId, {method:'DELETE'});
  document.getElementById('kb-sa-modal').style.display = 'none';
  _kbSaCurrentId = null;
  await refreshKbSaList();
  loadKbTopCard();
}

let _kbCurrentId = null;

async function loadKbTab() {
  const grid = document.getElementById('kb-grid');
  if (!grid) return;

  let st = {};
  try { const r = await fetch('/api/kb/status'); st = await r.json(); } catch(e) {}

  let html = '<div style="display:flex;align-items:center;gap:12px;margin-bottom:14px;">'
    + '<span style="font-size:18px;font-weight:700;color:#00bceb;">&#128218; Proctor Knowledge Base</span>'
    + '<span style="font-size:12px;color:#667788;">' + (st.published||0) + ' articles</span>'
    + '<button id="kb-add-btn" style="margin-left:auto;background:#27ae60;color:#fff;border:none;padding:7px 16px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">+ New Article</button>'
    + '</div>';

  // Search bar
  html += '<div style="display:flex;gap:8px;margin-bottom:14px;">'
    + '<input id="kb-search-input" type="text" placeholder="Search articles..." '
    + 'style="flex:1;background:#0d1117;border:1px solid #2a3040;color:#c9d1d9;padding:8px 12px;border-radius:4px;font-size:13px;">'
    + '<button id="kb-search-btn" style="background:#02c8ff;color:#000;border:none;padding:8px 16px;border-radius:4px;cursor:pointer;font-weight:600;font-size:13px;">Search</button>'
    + '</div>'
    + '<div id="kb-answer" style="display:none;background:#0d1117;border:1px solid #2a3040;border-radius:4px;padding:12px;margin-bottom:14px;font-size:13px;color:#c9d1d9;white-space:pre-wrap;"></div>';

  html += '<div style="margin-bottom:12px;font-size:11px;color:#27ae60;">&#127757; Connected to Shared KB &mdash; <span style="color:#445566;">mokuma56/POD-Automator-KB</span></div>';

  html += '<div id="kb-articles-list"></div>';

   // Article modal
   html += '<div id="kb-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:9999;align-items:center;justify-content:center;">'
     + '<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:24px;width:680px;max-height:85vh;overflow-y:auto;">'
     + '<div style="display:flex;align-items:center;gap:10px;margin-bottom:14px;">'
     + '<div style="font-size:16px;font-weight:700;color:#00bceb;flex:1;" id="kb-modal-title">New Article</div>'
     + '<button id="kb-m-edit-btn" onclick="kbSwitchToEdit()" style="display:none;background:#21262d;color:#c9d1d9;border:1px solid #30363d;padding:5px 14px;border-radius:4px;cursor:pointer;font-size:12px;">&#9998; Edit</button>'
     + '</div>'
     + '<div id="kb-view-body" style="display:none;background:#0d1117;border:1px solid #30363d;border-radius:4px;padding:12px 14px;font-size:13px;color:#c9d1d9;line-height:1.7;margin-bottom:10px;min-height:80px;"></div>'
     + '<input id="kb-m-title" placeholder="Title" style="width:100%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 10px;border-radius:4px;font-size:14px;margin-bottom:10px;box-sizing:border-box;">'
     + '<textarea id="kb-m-body" rows="14" placeholder="Write your notes here..." style="width:100%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 10px;border-radius:4px;font-size:13px;font-family:monospace;margin-bottom:6px;box-sizing:border-box;resize:vertical;"></textarea>'
      + '<div style="margin-bottom:10px;display:flex;align-items:center;gap:8px;" id="kb-img-row">'
      + '<label id="kb-img-label" style="background:#1a2a1a;color:#27ae60;border:1px solid #27ae6055;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:11px;font-weight:600;">&#128247; Add Screenshot'
      + '<input type="file" id="kb-img-input" accept="image/*" style="display:none;" onchange="kbUploadImage(this)"></label>'
      + '<label id="kb-file-label" style="background:#1a2233;color:#00bceb;border:1px solid #00bceb55;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:11px;font-weight:600;">&#128206; Attach File'
      + '<input type="file" id="kb-file-input" accept=".txt,.log,.cfg,.conf,.json,.csv,.yaml,.yml,.xml,.py,.js,.sh,.md" style="display:none;" onchange="kbUploadFile(this)"></label>'
      + '<span id="kb-img-status" style="font-size:11px;color:#667788;"></span>'
      + '</div>'
     + '<div style="display:flex;gap:8px;margin-bottom:14px;" id="kb-meta-row">'
     + '<input id="kb-m-tags" placeholder="Tags (comma separated)" style="flex:1;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:7px 10px;border-radius:4px;font-size:12px;">'
      + '<select id="kb-m-category" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:7px 8px;border-radius:4px;font-size:12px;">'
      + kbCategoryOptions()
      + '</select>'
      + '</div>'
     + '<div style="display:flex;gap:8px;justify-content:flex-end;">'
     + '<button id="kb-m-delete" style="background:#c0392b;color:#fff;border:none;padding:7px 16px;border-radius:4px;cursor:pointer;display:none;">Delete</button>'
     + '<button id="kb-m-cancel" style="background:#21262d;color:#c9d1d9;border:1px solid #30363d;padding:7px 16px;border-radius:4px;cursor:pointer;margin-left:auto;">Cancel</button>'
     + '<button id="kb-m-save" style="background:#00bceb;color:#000;border:none;padding:7px 20px;border-radius:4px;cursor:pointer;font-weight:700;">Save</button>'
     + '</div></div></div>';

  grid.innerHTML = html;
  await refreshKbList();

  setTimeout(() => {
    const searchInput = document.getElementById('kb-search-input');
    const searchBtn   = document.getElementById('kb-search-btn');
    const addBtn      = document.getElementById('kb-add-btn');
    if (addBtn)      addBtn.onclick      = () => kbOpenModal(null);
    if (searchBtn)   searchBtn.onclick   = () => refreshKbList();
    if (searchInput) searchInput.onkeydown = e => { if (e.key === 'Enter') refreshKbList(); };

    const mCancel = document.getElementById('kb-m-cancel');
    const mSave   = document.getElementById('kb-m-save');
    const mDelete = document.getElementById('kb-m-delete');
    if (mCancel) mCancel.onclick = () => { document.getElementById('kb-modal').style.display = 'none'; };
    if (mSave)   mSave.onclick   = kbSaveModal;
    if (mDelete) mDelete.onclick = kbDeleteArticle;
  }, 0);
}

async function refreshKbList() {
  const el = document.getElementById('kb-articles-list');
  if (!el) return;
  const q = (document.getElementById('kb-search-input') || {value:''}).value.trim();

  let articles = [];
  try {
    if (q) {
      const r = await fetch('/api/kb/search?q=' + encodeURIComponent(q) + '&status=published&top_k=20');
      const d = await r.json();
      articles = d.results || [];
    } else {
      const r = await fetch('/api/kb/articles?status=published&limit=200');
      articles = await r.json();
    }
  } catch(e) {
    el.innerHTML = '<div style="color:#e74c3c;padding:20px;">Error loading articles: ' + e + '</div>';
    return;
  }

  if (!articles.length) {
    el.innerHTML = q
      ? '<div style="color:#667788;padding:20px;">No articles matched your search.</div>'
      : '<div style="color:#667788;padding:20px;">No articles yet. Click <b style="color:#00bceb">+ New Article</b> to add your first one.</div>';
    return;
  }

  el.innerHTML = articles.map(a => {
    const cat = a.category || 'General';
    const cc  = kbCatColor(cat);
    const score = a.score != null ? ' <span style="color:#556677;font-size:10px;">&#8212; ' + (a.score*100).toFixed(0) + '% match</span>' : '';
    const preview = (a.body||'').replace(/[#*`]/g,'').substring(0,120).trim();
    return '<div style="background:#0d1117;border:1px solid #1e2d40;border-radius:6px;padding:12px 16px;margin-bottom:8px;display:flex;align-items:center;gap:8px;">'
      + '<div style="flex:1;cursor:pointer;" onclick="kbViewArticle(' + a.id + ')">'
      + '<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">'
      + '<span style="background:' + cc + '22;color:' + cc + ';border:1px solid ' + cc + '44;border-radius:3px;padding:1px 7px;font-size:10px;font-weight:700;text-transform:uppercase;">' + cat + '</span>'
      + '<span style="font-size:13px;font-weight:600;color:#c9d1d9;">' + a.title + score + '</span>'
      + (a.tags ? '<span style="margin-left:auto;font-size:10px;color:#445566;">' + a.tags + '</span>' : '')
      + '</div>'
      + (preview ? '<div style="font-size:11px;color:#556677;margin-top:2px;">' + preview + (a.body.length > 120 ? '...' : '') + '</div>' : '')
      + '</div>'
      + '<button title="Contribute this article to the Shared KB" '
      + 'style="flex-shrink:0;background:#1a3a1a;color:#27ae60;border:1px solid #27ae6055;padding:4px 10px;border-radius:4px;cursor:pointer;font-size:11px;font-weight:600;white-space:nowrap;" '
      + 'onclick="event.stopPropagation();kbContribute(' + a.id + ',this)">&#127757; Contribute</button>'
      + '</div>';
  }).join('');
}

async function kbViewArticle(id) {
  _kbCurrentId = id;
  const r   = await fetch('/api/kb/article/' + id);
  const art = await r.json();
  kbOpenModal(art);
}

function kbOpenModal(art) {
  const isNew   = !art;
  const modal   = document.getElementById('kb-modal');
  const delBtn  = document.getElementById('kb-m-delete');
  const editBtn = document.getElementById('kb-m-edit-btn');
  const viewDiv = document.getElementById('kb-view-body');
  const titleIn = document.getElementById('kb-m-title');
  const bodyTA  = document.getElementById('kb-m-body');
  const imgRow  = document.getElementById('kb-img-row');
  const metaRow = document.getElementById('kb-meta-row');

  document.getElementById('kb-modal-title').textContent = isNew ? 'New Article' : art.title;
  document.getElementById('kb-m-title').value    = art ? (art.title||'')    : '';
  document.getElementById('kb-m-body').value     = art ? (art.body||'')     : '';
  document.getElementById('kb-m-tags').value     = art ? (art.tags||'')     : '';
  document.getElementById('kb-m-category').value = art ? (art.category||'General') : 'General';
  if (!art) _kbCurrentId = null;
  if (delBtn) delBtn.style.display = art ? 'inline-block' : 'none';

  const saveBtn = document.getElementById('kb-m-save');
  if (isNew) {
    viewDiv.style.display  = 'none';
    editBtn.style.display  = 'none';
    titleIn.style.display  = '';
    bodyTA.style.display   = '';
    imgRow.style.display   = 'flex';
    metaRow.style.display  = 'flex';
    if (saveBtn) saveBtn.style.display = '';
    if (delBtn) delBtn.style.display = 'none';
  } else {
    viewDiv.innerHTML = kbRenderArticleBody(art.body || '');
    viewDiv.style.display  = 'block';
    editBtn.style.display  = 'inline-block';
    titleIn.style.display  = 'none';
    bodyTA.style.display   = 'none';
    imgRow.style.display   = 'none';
    metaRow.style.display  = 'none';
    if (saveBtn) saveBtn.style.display = 'none';
    if (delBtn) delBtn.style.display = 'none';
  }
  modal.style.display = 'flex';
}

function kbSwitchToEdit() {
  document.getElementById('kb-modal-title').textContent = 'Edit Article';
  document.getElementById('kb-view-body').style.display  = 'none';
  document.getElementById('kb-m-edit-btn').style.display = 'none';
  document.getElementById('kb-m-title').style.display    = '';
  document.getElementById('kb-m-body').style.display     = '';
  document.getElementById('kb-img-row').style.display    = 'flex';
  document.getElementById('kb-meta-row').style.display   = 'flex';
  const saveBtn = document.getElementById('kb-m-save');
  const delBtn  = document.getElementById('kb-m-delete');
  if (saveBtn) saveBtn.style.display = '';
  if (delBtn && _kbCurrentId) delBtn.style.display = 'inline-block';
}

async function kbSaveModal() {
  const payload = {
    title:    document.getElementById('kb-m-title').value.trim(),
    body:     document.getElementById('kb-m-body').value.trim(),
    tags:     document.getElementById('kb-m-tags').value.trim(),
    category: document.getElementById('kb-m-category').value,
    status:   'published',
  };
  if (!payload.title || !payload.body) { alert('Title and body are required.'); return; }
  const saveBtn = document.getElementById('kb-m-save');
  saveBtn.textContent = 'Saving...'; saveBtn.disabled = true;
  if (_kbCurrentId) {
    await fetch('/api/kb/article/' + _kbCurrentId, {method:'PUT', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
  } else {
    await fetch('/api/kb/article', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
  }
  saveBtn.textContent = 'Save'; saveBtn.disabled = false;
  document.getElementById('kb-modal').style.display = 'none';
  _kbCurrentId = null;
  await refreshKbList();
  const r = await fetch('/api/kb/status'); const st = await r.json();
  const countEl = document.querySelector('#kb-grid span[style*="667788"]');
  if (countEl) countEl.textContent = (st.published||0) + ' articles';
}

async function kbDeleteArticle() {
  if (!_kbCurrentId) return;
  if (!confirm('Delete this article? This cannot be undone.')) return;
  await fetch('/api/kb/article/' + _kbCurrentId, {method:'DELETE'});
  document.getElementById('kb-modal').style.display = 'none';
  _kbCurrentId = null;
  await refreshKbList();
  loadKbTab();
}

async function kbUploadImageToTextarea(file, textareaId, statusId) {
  const status = document.getElementById(statusId);
  if (status) { status.textContent = 'Uploading...'; status.style.color = '#00bceb'; }
  const fd = new FormData();
  fd.append('image', file);
  try {
    const r = await fetch('/api/kb/image-upload', {method:'POST', body: fd});
    const d = await r.json();
    if (d.ok) {
      const ta = document.getElementById(textareaId);
      const md = '\\n![' + file.name.replace(/\\.[^.]+$/,'') + '](/api/kb/image/' + d.filename + ')\\n';
      ta.value += md;
      if (status) { status.textContent = '\u2713 Inserted'; status.style.color = '#27ae60'; setTimeout(() => { status.textContent = ''; }, 2500); }
    } else {
      if (status) { status.textContent = 'Upload failed: ' + (d.error||''); status.style.color = '#e74c3c'; }
    }
  } catch(e) {
    if (status) { status.textContent = 'Upload error: ' + e; status.style.color = '#e74c3c'; }
  }
}

async function kbUploadFileToTextarea(file, textareaId, statusId) {
  const status = document.getElementById(statusId);
  if (status) { status.textContent = 'Uploading...'; status.style.color = '#00bceb'; }
  const fd = new FormData();
  fd.append('file', file);
  try {
    const r = await fetch('/api/kb/image-upload', {method:'POST', body: fd});
    const d = await r.json();
    if (d.ok) {
      const ta = document.getElementById(textareaId);
      const md = '\\n![' + file.name + '](/api/kb/image/' + d.filename + ')\\n';
      ta.value += md;
      if (status) { status.textContent = '\u2713 Attached'; status.style.color = '#27ae60'; setTimeout(() => { status.textContent = ''; }, 2500); }
    } else {
      if (status) { status.textContent = 'Upload failed: ' + (d.error||''); status.style.color = '#e74c3c'; }
    }
  } catch(e) {
    if (status) { status.textContent = 'Upload error: ' + e; status.style.color = '#e74c3c'; }
  }
}

function kbSaUploadImage(input) {
  if (!input.files || !input.files[0]) return;
  kbUploadImageToTextarea(input.files[0], 'kb-sa-m-body', 'kb-sa-img-status');
  input.value = '';
}

function kbSaUploadFile(input) {
  if (!input.files || !input.files[0]) return;
  kbUploadFileToTextarea(input.files[0], 'kb-sa-m-body', 'kb-sa-img-status');
  input.value = '';
}

function kbUploadImage(input) {
  if (!input.files || !input.files[0]) return;
  kbUploadImageToTextarea(input.files[0], 'kb-m-body', 'kb-img-status');
  input.value = '';
}

function kbUploadFile(input) {
  if (!input.files || !input.files[0]) return;
  kbUploadFileToTextarea(input.files[0], 'kb-m-body', 'kb-img-status');
  input.value = '';
}

// ── KB Token & Contribute ─────────────────────────────────────────────────────

let _kbPendingContributeId  = null;
let _kbPendingContributeBtn = null;

async function kbContribute(articleId, btn) {
  // Check if a token is already saved; if not, open the token setup modal first
  let hasToken = false;
  try {
    const r = await fetch('/api/kb/token');
    const d = await r.json();
    hasToken = !!d.has_token;
  } catch(e) {}

  if (!hasToken) {
    _kbPendingContributeId  = articleId;
    _kbPendingContributeBtn = btn;
    document.getElementById('kb-token-input').value = '';
    document.getElementById('kb-token-error').textContent = '';
    document.getElementById('kb-token-modal').style.display = 'flex';
    return;
  }
  await _kbDoContribute(articleId, btn);
}

async function kbSaveToken() {
  const token = document.getElementById('kb-token-input').value.trim();
  const errEl = document.getElementById('kb-token-error');
  if (!token) { errEl.textContent = 'Please paste your token.'; return; }
  if (!token.startsWith('gh')) { errEl.textContent = 'Token should start with "gh".'; return; }

  const saveBtn = document.getElementById('kb-token-save-btn');
  saveBtn.textContent = 'Saving...'; saveBtn.disabled = true;

  try {
    const r = await fetch('/api/kb/token', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token})
    });
    const d = await r.json();
    if (!d.ok) { errEl.textContent = 'Failed to save token.'; saveBtn.textContent = 'Save & Contribute'; saveBtn.disabled = false; return; }
  } catch(e) {
    errEl.textContent = 'Error: ' + e;
    saveBtn.textContent = 'Save & Contribute'; saveBtn.disabled = false;
    return;
  }

  document.getElementById('kb-token-modal').style.display = 'none';
  saveBtn.textContent = 'Save & Contribute'; saveBtn.disabled = false;

  // Retry the pending contribute if there was one
  if (_kbPendingContributeId !== null) {
    const id  = _kbPendingContributeId;
    const btn = _kbPendingContributeBtn;
    _kbPendingContributeId  = null;
    _kbPendingContributeBtn = null;
    await _kbDoContribute(id, btn);
  }
}

async function _kbDoContribute(articleId, btn) {
  const origText = btn.textContent;
  btn.textContent = 'Sending...'; btn.disabled = true;
  try {
    const r = await fetch('/api/kb/contribute/' + articleId, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'
    });
    const d = await r.json();
    if (d.ok) {
      btn.textContent = '\u2713 Contributed!';
      btn.style.color = '#2ecc71';
      btn.style.borderColor = '#2ecc71';
      setTimeout(() => { btn.textContent = origText; btn.disabled = false; btn.style.color=''; btn.style.borderColor=''; }, 3000);
    } else if (d.message && d.message.includes('401')) {
      // Token was rejected — clear it and re-prompt
      await fetch('/api/kb/token', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{"token":""}'});
      btn.textContent = origText; btn.disabled = false;
      _kbPendingContributeId  = articleId;
      _kbPendingContributeBtn = btn;
      document.getElementById('kb-token-input').value = '';
      document.getElementById('kb-token-error').textContent = 'Token rejected (401) - please enter a valid token.';
      document.getElementById('kb-token-modal').style.display = 'flex';
    } else {
      alert('Contribute failed: ' + (d.message || 'Unknown error'));
      btn.textContent = origText; btn.disabled = false;
    }
  } catch(e) {
    alert('Contribute error: ' + e);
    btn.textContent = origText; btn.disabled = false;
  }
}

// Hook into switchTab to load KB when selected
const _origSwitchTab = typeof switchTab === 'function' ? switchTab : null;

// ── ISE Integration Card JS ────────────────────────────────────────────────

const ISE_STEPS = ['ise_pxgrid_register', 'ise_scc_integrate', 'ise_scc_deactivate_reactivate', 'ise_cdfmc_integrate', 'ise_meraki_integration', 'ise_sgt_verify'];
const ISE_STEP_LABELS = {
  ise_pxgrid_register:            'pxGrid Cloud Register',
  ise_scc_integrate:              'ISE \u2192 Secure Access (SGTs)',
  ise_cdfmc_integrate:            'ISE \u2192 cdFMC (SGTs)',
  ise_scc_deactivate_reactivate:  'ISE\u2192SCC Deactivate + Reactivate',
  ise_sgt_verify:                 'Secure Access SGT Verify',
  ise_meraki_integration:         'ISE \u2192 Meraki (TrustSec SGT sync)',
};

async function loadIseStatus(podId) {
  if (window._isePoller) { clearInterval(window._isePoller); window._isePoller = null; }
  const grid = document.getElementById('ise-grid');
  if (!podId) { if (grid) grid.innerHTML = '<div style="color:#667788;padding:20px;">No POD selected.</div>'; return; }
  if (!grid._lastHtml) grid.innerHTML = '<div style="color:#667788;font-size:13px;">Loading...</div>';
  const [r, sr] = await Promise.all([
    fetch('/api/ise/status/' + podId),
    fetch('/api/scc/session-status?pod_id=' + podId),
  ]);
  const data = await r.json();
  const sessMap = await sr.json();
  data.session = sessMap[podId] || {};
  renderIseGrid(podId, data);
  const anyRunning = Object.values(data.steps || {}).some(s => (s||{}).status === 'running');
  if (anyRunning) _iseStartPoller(podId);
}

function _iseStartPoller(podId) {
  if (window._isePoller) clearInterval(window._isePoller);
  let polls = 0;
  window._isePoller = setInterval(async () => {
    polls++;
    const [r, sr] = await Promise.all([
      fetch('/api/ise/status/' + podId),
      fetch('/api/scc/session-status?pod_id=' + podId),
    ]);
    const data = await r.json();
    const sessMap = await sr.json();
    data.session = sessMap[podId] || {};
    renderIseGrid(podId, data);
    const anyRunning = Object.values(data.steps || {}).some(s => (s||{}).status === 'running');
    if (!anyRunning || polls > 200) { clearInterval(window._isePoller); window._isePoller = null; }
  }, 3000);
}

// ── ISE live log panel ───────────────────────────────────────────────────────
// Mirrors the Duo card. Incremental by id so a long-lived POD's pipeline_logs
// (thousands of rows) is not refetched every poll, and it keeps the ISE card's
// several prefixes — [ise], [scc-nav], [cdfmc-nav], [sgt-verify] — because the
// host-side helpers are where this card usually fails.
async function pollIseLogs(podId) {
  const wrap = document.getElementById('ise-log-wrap');
  const pre  = document.getElementById('ise-log');
  if (!wrap || !pre) return;
  if (window._iseLogPod !== podId) {        // POD switched — start clean
    window._iseLogPod = podId;
    window._iseLogSince = 0;
    pre.textContent = '';
  }
  try {
    const r = await fetch('/api/ise/logs/' + podId + '?since=' + (window._iseLogSince || 0));
    if (!r.ok) return;
    const d = await r.json();
    wrap.style.display = 'block';
    if (d.lines && d.lines.length) {
      const follow = document.getElementById('ise-log-follow');
      const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      d.lines.forEach(l => {
        const t = (l.timestamp || '').substring(11, 19);
        pre.textContent += (t ? t + '  ' : '') + (l.log_line || '') + String.fromCharCode(10);
      });
      window._iseLogSince = d.last_id;
      // Only autoscroll when the reader has not scrolled up to look at something.
      if (!follow || (follow.checked && atBottom)) pre.scrollTop = pre.scrollHeight;
    }
  } catch (e) { /* transient fetch error — next tick retries */ }
}

function wireIseLogControls() {
  const clr = document.getElementById('ise-log-clear');
  if (clr && !clr._wired) {
    clr._wired = true;
    clr.onclick = () => {
      const pre = document.getElementById('ise-log');
      if (pre) pre.textContent = '';
    };
  }
}

function renderIseGrid(podId, data) {
  const grid = document.getElementById('ise-grid');
  if (!grid) return;
  const steps = data.steps || {};
  const sess  = data.session || {};          // { exists, age_hours, file }
  const total   = ISE_STEPS.length;
  const done    = ISE_STEPS.filter(s => ['completed','skipped'].includes((steps[s]||{}).status)).length;
  const failed  = ISE_STEPS.filter(s => (steps[s]||{}).status === 'failed').length;
  const running = ISE_STEPS.some(s => (steps[s]||{}).status === 'running');
  const pct     = Math.min(100, Math.round(done / total * 100));
  const barColor = failed ? '#ff4757' : running ? '#02c8ff' : done === total ? '#00e68a' : '#667788';
  const labelText = failed  ? 'Failed \u2014 ' + failed + ' step(s) failed'
                  : running ? 'Running \u2014 ' + done + '/' + total
                  : done === total ? 'Complete!'
                  : done === 0    ? 'Not started'
                  : 'Paused \u2014 ' + done + '/' + total;
  const isRunning = running;

  // ── Session freshness indicator ──────────────────────────────────────────

  let html = '';


  // ── Header + Run / Reset buttons ─────────────────────────────────────────
  html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">';
  html += '<span style="font-size:14px;font-weight:600;color:#cdd6e0;">ISE Integrations</span>';
  html += '<div style="display:flex;gap:8px;">';
   html += '<button id="ise-run-btn" style="background:#02c8ff;color:#000;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;"' + (isRunning ? ' disabled' : '') + '>\u25b6 Run</button>';
   html += '<button id="ise-sgt-recheck-btn" title="Immediately recheck SGTs in Secure Access" style="background:#00e68a;color:#000;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;font-weight:600;">\U0001F50D Re-verify SGTs</button>';
   html += '<button id="ise-reset-btn" style="background:#e74c3c;color:#fff;border:none;padding:6px 14px;border-radius:4px;cursor:pointer;font-size:12px;"' + (isRunning ? ' disabled' : '') + '>\u21bb Reset</button>';
  html += '</div></div>';
  html += '<div style="margin-bottom:14px;">';
  html += '<div style="display:flex;justify-content:space-between;font-size:11px;color:#8899aa;margin-bottom:4px;">';
  html += '<span>' + labelText
        + cardTimeChip(ISE_STEPS.map(n => Object.assign({name: n}, steps[n] || {})), 'ise')
        + '</span><span>' + pct + '% (' + done + '/' + total + ')</span></div>';
  html += '<div style="background:#0d1117;border-radius:4px;height:8px;overflow:hidden;">';
  html += '<div style="height:100%;border-radius:4px;background:' + barColor + ';width:' + pct + '%;transition:width 0.4s;"></div>';
  html += '</div></div>';
  html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:8px;">';
  ISE_STEPS.forEach((s, i) => {
    const info   = steps[s] || {};
    const st     = info.status || 'pending';
    const result = (info.result || '').substring(0, 180);
    const dur    = formatDur(info.started_at, info.completed_at);
    const degr   = stepIsDegraded(st, info.result);
    const cardBorder = degr                ? 'border-left:3px solid ' + DEGRADED_ORANGE + ';'
                     : st === 'failed'    ? 'border-left:3px solid #ff4757;'
                     : st === 'running'   ? 'border-left:3px solid #02c8ff;'
                     : st === 'completed' ? 'border-left:3px solid #00e68a;'
                     : st === 'skipped'   ? 'border-left:3px solid #445566;opacity:0.7;'
                     : '';
    html += '<div class="step-card" style="' + cardBorder + '">';
    html += '<div class="step-num">Step ' + (i+1) + '/' + total + '</div>';
    html += '<div class="step-name">' + (ISE_STEP_LABELS[s]||s) + '</div>';
    html += degr ? '<span class="badge degraded">Degraded</span>' : pipelineBadge(st);
    if (result) html += '<div class="step-result">' + escHtml(result.split('\\n')[0]) + '</div>';
    if (dur)    html += '<div class="step-dur">' + dur + '</div>';
    html += '</div>';
  });
  html += '</div>';
  html += '<div style="margin-top:12px;font-size:11px;color:#445566;">ISE: 198.18.5.101 &nbsp;|&nbsp; pxGrid Cloud credentials set in Org Credentials card below</div>';

  grid.innerHTML = html;
  grid._lastHtml = true;
  pollIseLogs(podId);
  wireIseLogControls();

  setTimeout(() => {
    const runBtn        = document.getElementById('ise-run-btn');
    const sgtRecheckBtn = document.getElementById('ise-sgt-recheck-btn');
    const resetBtn      = document.getElementById('ise-reset-btn');
    if (runBtn)         runBtn.onclick        = () => iseRun(podId);
    if (sgtRecheckBtn)  sgtRecheckBtn.onclick = () => iseSgtRecheck(podId);
    if (resetBtn)       resetBtn.onclick      = () => iseReset(podId);
  }, 0);
}

async function iseRun(podId, fromStep) {
  // Disable the Run button immediately to prevent double-clicks triggering
  // multiple containers. The button re-enables when the poller next renders.
  const _runBtn = document.getElementById('ise-run-btn');
  if (_runBtn) { _runBtn.disabled = true; _runBtn.textContent = '⏳ Starting…'; }

  // Start the poller immediately — the server now pre-writes step 1 as
  // 'running' before the container starts, so the first poll will show it.
  _iseStartPoller(podId);
  await fetch('/api/ise/run/' + podId, {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({from_step: fromStep || 0}),
  });
}

async function iseReset(podId) {
  if (!confirm('Clear all ISE steps for ' + podId + '?')) return;
  await fetch('/api/ise/reset/' + podId, { method: 'POST' });
  loadIseStatus(podId);
}

async function iseReactivate(podId) {
  // Resets step 4 to pending and re-runs only the ISE→SCC deactivate+reactivate step.
  if (!confirm('Re-run ISE\u2192SCC Deactivate+Reactivate for ' + podId + '?\\n\\nThis resets and re-runs ONLY step 4.')) return;
  _iseStartPoller(podId);
  await fetch('/api/ise/reactivate/' + podId, { method: 'POST' });
}

async function iseSgtRecheck(podId) {
  const btn = document.getElementById('ise-sgt-recheck-btn');
  if (btn) { btn.disabled = true; btn.textContent = '\u23f3 Checking...'; }
  try {
    const res = await fetch('/api/ise/sgt-recheck/' + podId, { method: 'POST' });
    const data = await res.json();
    if (data.status === 'started') {
      _iseStartPoller(podId);
    } else {
      alert('SGT recheck error: ' + (data.message || 'unknown'));
    }
  } finally {
    setTimeout(() => {
      if (btn) { btn.disabled = false; btn.textContent = '\U0001F50D Re-verify SGTs'; }
    }, 3000);
  }
}

// ── Check for Updates ────────────────────────────────────────────────────────
function checkForUpdates() {
  const modal = document.getElementById('update-modal');
  const log   = document.getElementById('update-log');
  const btn   = document.getElementById('update-close-btn');
  const title = document.getElementById('update-title');
  log.textContent = '';
  title.textContent = 'Checking for updates...';
  btn.style.display = 'none';
  modal.style.display = 'flex';

  const src = new EventSource('/api/update');
  let willRestart = false;

  src.onmessage = function(e) {
    const line = e.data;
    log.textContent += line + '\\n';
    log.scrollTop = log.scrollHeight;

    if (line.startsWith('DONE:restart')) {
      willRestart = true;
      src.close();
      title.textContent = 'Update complete — restarting dashboard...';
      log.textContent += '\\nDashboard is restarting. Page will reload automatically in 6 seconds...\\n';
      setTimeout(() => { window.location.reload(); }, 6000);
    } else if (line.startsWith('DONE:no-restart')) {
      src.close();
      title.textContent = 'Already up to date';
      btn.style.display = 'inline-block';
    } else if (line.startsWith('ERROR:')) {
      src.close();
      title.textContent = '\u26a0 Update failed';
      title.style.color = '#ff4757';
      btn.style.display = 'inline-block';
    }
  };

  src.onerror = function() {
    src.close();
    if (willRestart) return; // expected — dashboard restarted
    log.textContent += '\\n[connection closed]\\n';
    title.textContent = 'Connection lost';
    btn.style.display = 'inline-block';
  };
}
</script>

<!-- Update modal -->
<div id="update-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,0.75);z-index:9999;align-items:center;justify-content:center;">
  <div style="background:#0d1e30;border:1px solid #22c55e;border-radius:10px;padding:24px;width:640px;max-width:95vw;display:flex;flex-direction:column;gap:12px;">
    <div style="display:flex;align-items:center;justify-content:space-between;">
      <span id="update-title" style="font-size:15px;font-weight:700;color:#22c55e;">Checking for updates...</span>
      <span style="font-size:11px;color:#667788;">POD Automator Auto-Update</span>
    </div>
    <pre id="update-log" style="background:#060f18;color:#a3e6a0;font-family:'Courier New',monospace;font-size:11px;padding:14px;border-radius:6px;height:320px;overflow-y:auto;margin:0;white-space:pre-wrap;word-break:break-all;"></pre>
    <div style="display:flex;justify-content:flex-end;">
      <button id="update-close-btn" onclick="document.getElementById('update-modal').style.display='none'" style="display:none;background:#1a3a1a;border:1px solid #22c55e;color:#22c55e;padding:8px 20px;border-radius:6px;cursor:pointer;font-size:13px;font-weight:600;">Close</button>
    </div>
  </div>
</div>

</body>
</html>
"""

# ── Knowledge Base API ────────────────────────────────────────────────────────

@app.route("/api/kb/status")
def api_kb_status():
    if not _KB_AVAILABLE:
        return jsonify({"available": False, "error": _kb_err_msg})
    ollama = _kb.ollama_status()
    arts = _kb.list_articles(status=None, limit=1000)
    published = sum(1 for a in arts if a["status"] == "published")
    drafts    = sum(1 for a in arts if a["status"] == "draft")
    return jsonify({"available": True, "ollama": ollama,
                    "total": len(arts), "published": published, "drafts": drafts})

@app.route("/api/kb/articles")
def api_kb_articles():
    if not _KB_AVAILABLE:
        return jsonify([])
    status   = request.args.get("status")       # published | draft | None=all
    category = request.args.get("category")
    limit    = int(request.args.get("limit", 200))
    return jsonify(_kb.list_articles(status=status, category=category, limit=limit))

@app.route("/api/kb/article/<int:article_id>")
def api_kb_article(article_id):
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    art = _kb.get_article(article_id=article_id)
    if not art:
        return jsonify({"error": "not found"}), 404
    art.pop("embedding", None)
    return jsonify(art)

@app.route("/api/kb/article", methods=["POST"])
def api_kb_add():
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    data = request.json or {}
    aid = _kb.add_article(
        title=data.get("title", "Untitled"),
        body=data.get("body", ""),
        tags=data.get("tags", ""),
        category=data.get("category", "general"),
        status=data.get("status", "draft"),
    )
    return jsonify({"id": aid})

@app.route("/api/kb/article/<int:article_id>", methods=["PUT"])
def api_kb_update(article_id):
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    data = request.json or {}
    _kb.update_article(article_id=article_id, **data)
    return jsonify({"ok": True})

@app.route("/api/kb/article/<int:article_id>/publish", methods=["POST"])
def api_kb_publish(article_id):
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    _kb.publish_article(article_id=article_id)
    return jsonify({"ok": True})

@app.route("/api/kb/article/<int:article_id>", methods=["DELETE"])
def api_kb_delete(article_id):
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    _kb.delete_article(article_id=article_id)
    return jsonify({"ok": True})

@app.route("/api/kb/search")
def api_kb_search():
    if not _KB_AVAILABLE:
        return jsonify({"results": [], "error": "KB unavailable"})
    q      = request.args.get("q", "")
    top_k  = int(request.args.get("top_k", 5))
    status = request.args.get("status", "published")
    if not q:
        return jsonify({"results": []})
    results = _kb.search(query=q, top_k=top_k, status=status)
    for r in results:
        r.pop("embedding", None)
    return jsonify({"results": results})

@app.route("/api/kb/ask", methods=["POST"])
def api_kb_ask():
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    data     = request.json or {}
    question = data.get("question", "")
    model    = data.get("model")
    if not question:
        return jsonify({"error": "question required"}), 400
    result = _kb.ask(question=question, model=model)
    return jsonify(result)

@app.route("/api/kb/ingest", methods=["POST"])
def api_kb_ingest():
    """Paste-to-KB: ingest raw text submitted from dashboard or chat."""
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    data     = request.json or {}
    title    = data.get("title", "Pasted Document")
    text     = data.get("text", "")
    tags     = data.get("tags", "")
    category = data.get("category", "documentation")
    status   = data.get("status", "published")
    if not text.strip():
        return jsonify({"error": "text required"}), 400
    ids = _kb_seed.ingest_text(title=title, text=text, tags=tags,
                               category=category, status=status)
    return jsonify({"ids": ids, "count": len(ids)})

@app.route("/api/kb/seed", methods=["POST"])
def api_kb_seed():
    """Seed KB from AGENTS.md — idempotent."""
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    _kb_seed.seed_from_agents_md()
    arts = _kb.list_articles(status=None, limit=1000)
    return jsonify({"ok": True, "total": len(arts)})

@app.route("/api/kb/reembed", methods=["POST"])
def api_kb_reembed():
    """Rebuild all embeddings (background thread)."""
    if not _KB_AVAILABLE:
        return jsonify({"error": "KB unavailable"}), 503
    threading.Thread(target=_kb.reembed_all, daemon=True).start()
    return jsonify({"ok": True, "message": "Re-embedding started in background"})

@app.route("/api/kb/token", methods=["GET", "POST"])
def api_kb_token():
    """GET: check whether a token is saved. POST: save/clear the token."""
    import kb_sync as _kb_sync
    token_file = _kb_sync.TOKEN_FILE
    if request.method == "POST":
        data  = request.json or {}
        token = data.get("token", "").strip()
        if token:
            _kb_sync.save_token(token)
            return jsonify({"ok": True, "saved": True})
        else:
            try:
                token_file.unlink(missing_ok=True)
            except Exception:
                pass
            return jsonify({"ok": True, "saved": False})
    # GET
    has_token = token_file.exists() and bool(token_file.read_text().strip())
    return jsonify({"has_token": has_token})


@app.route("/api/kb/contribute/<int:article_id>", methods=["POST"])
def api_kb_contribute(article_id):
    """Push a published article to the shared POD-Automator-KB GitHub repo."""
    import kb_sync as _kb_sync
    if not _KB_AVAILABLE:
        return jsonify({"ok": False, "message": "KB unavailable"}), 503
    data  = request.json or {}
    token = data.get("token", "").strip()
    if not token:
        token = _kb_sync._load_token()
    if not token:
        return jsonify({"ok": False, "message": "No GitHub token — enter one in KB Settings"}), 400
    result = _kb_sync.push_article(article_id, token=token)
    # If caller supplied token and push succeeded, persist it for future use
    if result["ok"] and data.get("token"):
        _kb_sync.save_token(data["token"])
    return jsonify(result), 200 if result["ok"] else 400


KB_IMAGES_DIR = Path(__file__).parent / "data" / "kb_images"
KB_IMAGES_DIR.mkdir(parents=True, exist_ok=True)

@app.route("/api/kb/image-upload", methods=["POST"])
def api_kb_image_upload():
    """Upload a screenshot or file attachment for a KB article. Saves to data/kb_images/."""
    import uuid as _uuid
    f = request.files.get("image") or request.files.get("file")
    if not f:
        return jsonify({"ok": False, "error": "No file provided"}), 400
    ext = Path(f.filename).suffix.lower() or ".bin"
    # Blocked extensions for security
    blocked = {".exe", ".bat", ".sh", ".ps1", ".cmd", ".msi", ".dll", ".so"}
    if ext in blocked:
        return jsonify({"ok": False, "error": f"File type {ext} not allowed"}), 400
    filename = _uuid.uuid4().hex[:8] + "_" + Path(f.filename).name
    # Sanitise filename
    filename = "".join(c if c.isalnum() or c in "-_." else "_" for c in filename)
    dest = KB_IMAGES_DIR / filename
    f.save(str(dest))
    img_exts = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
    return jsonify({"ok": True, "filename": filename, "is_image": ext in img_exts})


@app.route("/api/kb/image/<path:filename>")
def api_kb_image_serve(filename):
    """Serve a locally-stored KB article image."""
    import flask
    safe = Path(filename).name  # strip any path traversal
    return flask.send_from_directory(str(KB_IMAGES_DIR), safe)


@app.route("/api/update")
def api_update():
    """SSE stream — runs update.sh and streams output line by line."""
    import subprocess, os
    script = os.path.join(os.path.dirname(__file__), "update.sh")
    def generate():
        try:
            proc = subprocess.Popen(
                ["bash", script],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
                cwd=os.path.dirname(__file__)
            )
            for line in proc.stdout:
                line = line.rstrip("\n")
                yield f"data: {line}\n\n"
            proc.wait()
            if proc.returncode != 0:
                yield "data: ERROR:update.sh exited with non-zero status\n\n"
        except Exception as e:
            yield f"data: ERROR:{e}\n\n"
    return app.response_class(generate(), mimetype="text/event-stream",
                              headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── Container image staleness ────────────────────────────────────────────────
# ise_integrations.py and duo_automation.py are COPYd into pod-automator:latest
# (docker/Dockerfile) and the ISE steps run INSIDE that container. If the image
# is older than the source, edits have no effect whatsoever: the code changes,
# the run repeats the identical failure, and nothing indicates why.
#
# That is not hypothetical. On 2026-08-30 the image was 27 days old, so every
# ISE fix made in that window silently did nothing -- ise_integrations.py was
# 143 lines behind and duo_automation.py 4,663. Debugging against a stale image
# is indistinguishable from debugging code that does not work.
IMAGE_NAME = "pod-automator:latest"


def _docker_up() -> bool:
    """Whether the Docker daemon answers."""
    try:
        return subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                              capture_output=True, text=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _startup_image_check(wait_s: int = 300, poll_s: int = 5) -> None:
    """Report image staleness once Docker is up, without holding up startup."""
    deadline = time.time() + wait_s
    while not _docker_up():
        if time.time() >= deadline:
            print(f"[image] Docker still not running after {wait_s}s — "
                  f"image check skipped (GET /api/image-status rechecks)", flush=True)
            return
        time.sleep(poll_s)
    st = _warn_if_image_stale()
    if not st["stale"] and not st.get("docker_down"):
        print(f"[image] {IMAGE_NAME} is current (built {st['image_built']})", flush=True)


def _image_staleness(image: str = IMAGE_NAME) -> dict:
    """Compare the image's build time against the sources the Dockerfile COPYs.

    Returns {stale, reason, image_built, newer} — newer lists the files that
    changed after the build, most recent first. Never raises: a broken check
    must not stop the dashboard starting.
    """
    import datetime as _dt
    import re as _re

    out = {"stale": False, "reason": "", "image_built": None, "newer": [],
           "docker_down": False}
    try:
        r = subprocess.run(["docker", "image", "inspect", image, "--format", "{{.Created}}"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            # A failed inspect is only "not found" if Docker itself answered.
            # At login launchd starts the dashboard before Docker Desktop is
            # up, and every boot logged "image not found — build it" for an
            # image that was there (2026-10-12).
            if not _docker_up():
                out["docker_down"] = True
                out["reason"] = "Docker is not running — cannot check the image"
                return out
            out["reason"] = f"image {image} not found — build it"
            out["stale"] = True
            return out
        built_raw = r.stdout.strip()
        # Docker prints RFC3339 with nanoseconds, which %f cannot parse.
        built = _dt.datetime.fromisoformat(
            _re.sub(r"\.(\d{6})\d+", r".\1", built_raw).replace("Z", "+00:00"))
        out["image_built"] = built.astimezone().strftime("%Y-%m-%d %H:%M")

        # Read the COPY lines so this stays right if the Dockerfile changes.
        # `data/` is COPYd too, but it holds the SQLite DB and every debug
        # screenshot -- it changes on every run, and the container gets it as a
        # bind mount anyway, so counting it would report "stale" permanently and
        # the warning would be ignored. Only code decides staleness.
        CODE_SUFFIXES = {".py", ".sh", ".csv", ".txt", ".cfg", ".conf"}
        SKIP_DIRS = {"data"}
        df = DATA_DIR / "docker" / "Dockerfile"
        targets: list = []
        if df.exists():
            for line in df.read_text(encoding="utf-8").splitlines():
                if not line.startswith("COPY "):
                    continue
                # last token is the destination
                for tok in line.split()[1:-1]:
                    tok = tok.rstrip("/")
                    if tok in SKIP_DIRS:
                        continue
                    targets.append(tok)
        if not targets:
            targets = ["ise_integrations.py", "duo_automation.py", "onboard.py"]

        cutoff = built.timestamp()
        newer = []
        for t in targets:
            path = DATA_DIR / t
            if not path.exists():
                continue
            files = ([path] if path.is_file()
                     else [f for f in path.rglob("*") if f.is_file()])
            for f in files:
                if f.suffix.lower() not in CODE_SUFFIXES:
                    continue
                try:
                    m = f.stat().st_mtime
                except OSError:
                    continue
                if m > cutoff:
                    newer.append((f.name, m))
        newer.sort(key=lambda x: -x[1])
        out["newer"] = [n for n, _ in newer[:12]]
        if newer:
            out["stale"] = True
            out["reason"] = (f"{len(newer)} source file(s) newer than the image "
                             f"(built {out['image_built']}) — "
                             f"run: docker compose -f docker-compose.yml build")
    except Exception as e:            # never block startup on this check
        out["reason"] = f"staleness check failed: {e}"
    return out


def _warn_if_image_stale(pod_id: str = None) -> dict:
    """Log the staleness verdict. Pass pod_id to put it in that POD's log too."""
    st = _image_staleness()
    if st["stale"]:
        msg = f"[image] STALE IMAGE: {st['reason']}"
        if st["newer"]:
            msg += f" | newer: {', '.join(st['newer'])}"
        print(msg, flush=True)
        if pod_id:
            try:
                log(pod_id, msg)
            except Exception:
                pass
    return st


@app.route("/api/image-status")
def api_image_status():
    """Is pod-automator:latest behind the source it was built from?"""
    return jsonify(_image_staleness())


if __name__ == "__main__":
    threading.Thread(target=_startup_image_check, daemon=True,
                     name="startup-image-check").start()
    app.run(host="0.0.0.0", port=5050, debug=False, use_reloader=False)
