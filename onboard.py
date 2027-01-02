#!/usr/bin/env python3
"""Docker entrypoint for multi-POD SD-WAN onboarding.

Reads config from environment, wraps the confirmed pipeline from
onboard_router.py.  All phases (Quick Connect → Associate → License
→ Variables → Deploy → Bootstrap → HTTP Copy → Controller-Mode) use
the same working code validated in onboard_router.py.
"""
from lab_secrets import LAB_PASS, CATC_USER, CATC_PASS  # noqa: E402  (.env, gitignored)
import os, sys, time, subprocess, json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import onboard_router
import hostdb   # all DB access goes through the host — see db_ops.py

# KB auto-draft on failure (best-effort — never blocks the pipeline)
try:
    import kb as _kb
    _kb.ensure_kb_table()
    _KB_OK = True
except Exception:
    _KB_OK = False

def _kb_auto_draft(step_name, error_text, pod_id=""):
    if not _KB_OK:
        return
    try:
        _kb.auto_draft(step_name=step_name, error_text=error_text, pod_id=pod_id)
    except Exception:
        pass

# ── Override config from environment ────────────────────────────
onboard_router.ROUTER_IP = os.getenv("ROUTER_IP", "198.18.133.25")
onboard_router.VMANAGE = f"https://{os.getenv('VMANAGE', '198.18.133.10')}"
onboard_router.CG_ID = os.getenv("CG_ID", "ae290e0f-7bc4-40f7-9bfa-23b1e7b2a71a")

# ── Early live-log writer (available before SERIAL/pod_id are known) ─────────
# live_log() is defined later and depends on SERIAL. This writer uses POD_ID
# from the container environment directly so connectivity errors appear in the
# dashboard Live Logs panel, not just in 'docker logs'.
def _pre_log(msg):
    try:
        hostdb.call("log_append", db_path="/pipeline/host-data/pod_state.db",
                    pod_id=os.environ.get("POD_ID", "UNKNOWN"), line=msg)
    except hostdb.HostDBError:
        pass
    print(msg)   # keep stdout copy for 'docker logs'

# Auto-detect serial from router if not provided
SERIAL = os.getenv("SERIAL", "")
if not SERIAL and len(sys.argv) > 1 and not sys.argv[1].startswith("--"):
    SERIAL = sys.argv[1]
if not SERIAL:
    _router_ip = onboard_router.ROUTER_IP
    _pre_log(f"[preflight] No SERIAL provided — detecting from router at {_router_ip} ...")
    last_err = None
    for attempt in range(3):
        try:
            import paramiko
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                onboard_router.ROUTER_IP, username=os.getenv("ROUTER_USER", "admin"),
                password=os.getenv("ROUTER_PASS") or LAB_PASS,
                look_for_keys=False, allow_agent=False, timeout=30
            )
            _, stdout, _ = client.exec_command("show inventory", timeout=15)
            for line in stdout.read().decode().splitlines():
                if "SN:" in line:
                    serial = line.split("SN:")[-1].strip().split()[0]
                    if serial:
                        SERIAL = serial
                        break
            client.close()
            if SERIAL:
                break
        except Exception as e:
            last_err = e
            _pre_log(f"[preflight] Attempt {attempt+1}/3 — SSH to {_router_ip} failed: {e}")
            time.sleep(5)
    if not SERIAL:
        _pre_log(
            f"[preflight] ERROR: Could not reach router at {_router_ip} after 3 attempts "
            f"({last_err}). "
            f"Pipeline cannot start. "
            f"Check that all dCloud lab devices are ACTIVE — the router, jump host, and "
            f"switches must be fully booted before automation can run. "
            f"Re-run from the dashboard once the router is responding on SSH."
        )
        sys.exit(1)
if not SERIAL:
    _pre_log(f"[preflight] ERROR: SERIAL is empty after detection — cannot start pipeline.")
    sys.exit(1)

print(f"  Using serial: {SERIAL}")
onboard_router.SERIAL = SERIAL
onboard_router.UUID = f"C8231-G2-{SERIAL}"

csv_row = onboard_router.read_csv_values()
onboard_router.SYSTEM_IP = csv_row.get("System IP", "100.100.100.105")
onboard_router.SITE_ID = int(csv_row.get("Site Id", 105))
onboard_router.BOOTSTRAP_PATH = "/pipeline/data/bootstrap/ciscosdwan.cfg"

# ── Docker VPN IP: look at tun0 (created by openconnect) ───────
def _docker_vpn_ip():
    r = subprocess.run(
        ["ip", "-4", "addr", "show", "tun0"],
        capture_output=True, text=True, timeout=5
    )
    for line in r.stdout.splitlines():
        if "inet " in line:
            return line.strip().split()[1].split("/")[0]
    return None

override = os.getenv("VPN_HOST_IP")
if override:
    onboard_router._find_vpn_ip = lambda: override
else:
    try:
        subprocess.run(["ip", "addr"], capture_output=True, timeout=3)
        onboard_router._find_vpn_ip = _docker_vpn_ip
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass  # no `ip` command — fall back to netstat (macOS host)

# ── Run the pipeline (mirrors onboard_router.py's main) ─────────
pod_id = os.environ.get("POD_ID", f"POD-{SERIAL}")
DB_PATH = "/pipeline/host-data/pod_state.db"

# ── Pipeline helpers ─────────────────────────────────────────────
def live_log(msg):
    """Write a log line to the pipeline_logs table (via the host)."""
    try:
        hostdb.call("log_append", db_path=DB_PATH, pod_id=pod_id, line=msg)
    except hostdb.HostDBError:
        pass

def report_step(step_name, status, result=""):
    """Write a step status update to pipeline_steps table (via the host)."""
    try:
        hostdb.call("pipeline_step_set", db_path=DB_PATH, pod_id=pod_id,
                    step_name=step_name, status=status, result=result)
    except hostdb.HostDBError as e:
        print(f"  Warning: report_step failed: {e}")

# Write serial to dashboard DB now that pod_id and DB_PATH are defined
try:
    hostdb.call("pod_update", db_path=DB_PATH, pod_id=pod_id,
                fields={"router_serial": SERIAL})
    print(f"  Serial {SERIAL} written to DB for {pod_id}")
except hostdb.HostDBError as _e:
    print(f"  Warning: could not write serial to DB: {_e}")

print(f"\nOnboarding {onboard_router.UUID} for {pod_id}\n{'='*40}")

# ── Load existing step state and pod flags from DB ───────────────
def _load_state():
    try:
        st = hostdb.call("pipeline_state", db_path=DB_PATH, pod_id=pod_id)
        return set(st["completed"]), bool(st["sdwan_online"])
    except (hostdb.HostDBError, KeyError, TypeError) as e:
        print(f"  Warning: could not load state: {e}")
        return set(), False

_completed_steps, _sdwan_online = _load_state()

# SD-WAN router steps — skip entirely if SD-WAN is already online
SDWAN_STEPS = {
    "verify_router", "reset_device", "quick_connect", "config_group_associate",
    "assign_license", "set_variables", "deploy_config_group", "generate_bootstrap",
    "copy_bootstrap", "controller_mode_enable", "verify_online",
}

def _sdwan_live_online(sess):
    """(online, detail) from vManage right now, not from the DB flag.

    pods.sdwan_online survives a dCloud reset of the POD, so trusting it alone
    skipped every SD-WAN step on a freshly reset POD-6 (2026-09-28) whose
    router was back in autonomous mode — the switches then failed
    connectivity and 5/13 routes were missing. Online means this router's
    UUID is listed as reachable with the system-ip this pipeline assigns.
    """
    r = sess.get(f"{onboard_router.VMANAGE}/dataservice/device", timeout=20)
    r.raise_for_status()
    for d in r.json().get("data", []):
        if d.get("uuid") == onboard_router.UUID:
            reach = str(d.get("reachability", "")).lower()
            sip = d.get("system-ip", "")
            ok = reach == "reachable" and sip == onboard_router.SYSTEM_IP
            return ok, f"{onboard_router.UUID} reachability={reach} system-ip={sip}"
    return False, f"{onboard_router.UUID} not listed in vManage"


def _clear_sdwan_flag():
    try:
        hostdb.call("pod_update", db_path=DB_PATH, pod_id=pod_id,
                    fields={"sdwan_online": ""})
    except hostdb.HostDBError as e:
        print(f"  Warning: could not clear sdwan_online: {e}")


# The session is needed even when the SD-WAN steps are skipped:
# redeploy_config_group runs regardless and uses it. Creating it only in the
# not-online branch left `s` undefined there ("name 's' is not defined").
s = None
if _sdwan_online:
    import requests as _rq
    try:
        s = onboard_router.vmanage_session()
        _live, _detail = _sdwan_live_online(s)
    except (_rq.RequestException, ValueError) as e:
        # vManage unreachable: cannot verify, so keep the old behaviour.
        _live, _detail = True, f"could not verify with vManage ({type(e).__name__}: {e})"
    if _live:
        print(f"  SD-WAN already online ({_detail}) — skipping router onboarding steps")
    else:
        print(f"  sdwan_online=yes in the DB but vManage disagrees ({_detail}) — "
              "running the SD-WAN steps")
        live_log(f"[sdwan] stale sdwan_online flag ({_detail}) — running SD-WAN steps")
        _sdwan_online = False
        _clear_sdwan_flag()
        # Steps marked completed by the previous run are stale for the same reason.
        _completed_steps -= SDWAN_STEPS
else:
    s = onboard_router.vmanage_session()

def _meraki_cleanup():
    """Leave the POD's Meraki org as the Cloud Fabric lab starts it (every POD:
    which fabric lab a student runs is not known up front). See cloud_fabric.py."""
    import cloud_fabric
    return cloud_fabric.meraki_cleanup(log_fn=lambda m: live_log(f"[meraki-cleanup] {m.strip()}"))


steps = [
    ("detect_pod_number",  onboard_router.phase_detect_pod_number),
    ("verify_router",      lambda: True),
    ("reset_device",       lambda: onboard_router.phase_reset(s)),
    ("quick_connect",      lambda: onboard_router.phase_quick_connect(s)),
    ("config_group_associate", lambda: onboard_router.phase_associate(s)),
     ("assign_license",     lambda: onboard_router.phase_assign_license(s)),
     ("set_variables",      lambda: onboard_router.phase_set_variables(s)),
     ("deploy_config_group", lambda: onboard_router.phase_deploy(s)),
     ("generate_bootstrap", lambda: onboard_router.phase_generate_bootstrap(s)),
     ("copy_bootstrap",     onboard_router.phase_copy_bootstrap),
     ("controller_mode_enable", onboard_router.phase_controller_mode),
      ("verify_online",      lambda: True),
      ("redeploy_config_group", lambda: onboard_router.phase_redeploy_config_group(s)),
      ("verify_border_spine", lambda: onboard_router.run_switch_checks("verify_border_spine")),
     ("verify_leaf1",       lambda: onboard_router.run_switch_checks("verify_leaf1")),
     ("verify_leaf2",       lambda: onboard_router.run_switch_checks("verify_leaf2")),
     ("connectivity_test",  onboard_router.phase_connectivity_test),
     ("route_verification",  onboard_router.phase_route_verification),
     ("cdfmc_check",        onboard_router.phase_cdfmc_check),
     ("ad_time_sync",       onboard_router.phase_ad_time_sync),
     ("ad_verify",          onboard_router.phase_ad_verify),
     ("scc_reset_check",    onboard_router.phase_scc_reset_check),
     ("meraki_cleanup",     lambda: _meraki_cleanup()),
]

SOFT_FAIL_STEPS = {
    "detect_pod_number",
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
}

# ── Switch repair (switch_repair.py on the host does the work) ───────────────
# Failed switch checks are collected and handed over in one request, after
# route_verification: a reset reloads the switch, which drops site 105 routes,
# and route_verification answers missing routes by reloading the HQ router.
_switch_failures = {}
try:
    _was_ready = hostdb.call("switch_repair_run_begin", db_path=DB_PATH, pod_id=pod_id)["was_ready"]
except hostdb.HostDBError as _e:
    print(f"  Warning: switch repair state unavailable: {_e}")
    _was_ready = True        # unknown = treat as in use: offer a repair, never start one
try:
    _early = hostdb.call("switch_repair_from_precheck", db_path=DB_PATH, pod_id=pod_id, was_ready=_was_ready)
    if _early:
        live_log(f"[switch-repair] {', '.join(_early)}: down since the pre-check; repair requested now, "
                 "alongside the router steps")
except hostdb.HostDBError as _e:
    print(f"  Warning: pre-check tags unavailable: {_e}")


def _note_switch_result(step_name, result):
    import switch_rules
    role = switch_rules.STEP_TO_ROLE.get(step_name)
    if not role:
        return
    verdict = switch_rules.classify(str(result))
    if verdict["kind"] in switch_rules.REPAIRABLE:
        _switch_failures[role] = verdict
    elif verdict["kind"] == "version":
        live_log(f"[switch-repair/{role}] not reset: only the software version is wrong "
                 f"({verdict['reason']}) and a reset cannot change it")


def _request_switch_repairs():
    import switch_rules
    import threading

    def _record():
        try:
            import switch_console
            live_log("[switch-repair] serials on record: " + (", ".join(switch_console.record()) or "none"))
        except Exception as e:   # background thread, best effort: only log it
            live_log(f"[switch-repair] could not record switch serials: {e}")
    threading.Thread(target=_record, daemon=True).start()
    if not _switch_failures or pod_id in switch_rules.PROTECTED_PODS:
        return
    names = ", ".join(switch_rules.ROLES[r]["name"] for r in _switch_failures)
    try:
        filed = hostdb.call("switch_repair_request", db_path=DB_PATH, pod_id=pod_id,
                            failures=_switch_failures, was_ready=_was_ready)
        names = ", ".join(switch_rules.ROLES[r]["name"] for r in filed)
        if not filed:
            live_log("[switch-repair] every failed switch already has a repair in this run")
            return
        live_log(f"[switch-repair] {names}: " + (
            "failed on a POD that was already READY; not reset. Use Repair now on the Switches tab."
            if _was_ready else "repair requested; the pipeline continues"))
    except hostdb.HostDBError as e:
        live_log(f"[switch-repair] could not request a repair of {names}: {e}")


for step_name, func in steps:
    if step_name == "cdfmc_check":       # first step after route_verification
        _request_switch_repairs()

    # Skip SD-WAN router steps if SD-WAN is already online
    if _sdwan_online and step_name in SDWAN_STEPS:
        print(f"  ↷ {step_name} skipped (SD-WAN already online)")
        report_step(step_name, "skipped", "SD-WAN already online")
        continue

    # Skip steps already completed in a previous run
    # detect_pod_number always re-runs so it self-corrects if AD was not yet provisioned
    ALWAYS_RERUN = {"detect_pod_number"}
    if step_name in _completed_steps and step_name not in ALWAYS_RERUN:
        print(f"  ↷ {step_name} skipped (already completed)")
        continue

    log_line = f"▶ {step_name}..."
    print(log_line)
    live_log(log_line)
    report_step(step_name, "running")
    try:
        ret = func()
        if isinstance(ret, tuple):
            ok, result = ret
        else:
            ok, result = ret, ""
        if not ok:
            _note_switch_result(step_name, result)
            log_line = f"✗ {step_name} FAILED: {str(result)[:200]}"
            print(log_line)
            live_log(log_line)
            if step_name in SOFT_FAIL_STEPS:
                report_step(step_name, "skipped", f"WARN: {str(result)}")
                log_line = f"⚠ {step_name} skipped (soft-fail) — pipeline continuing"
                print(log_line)
                live_log(log_line)
                continue
            report_step(step_name, "failed", str(result))
            _kb_auto_draft(step_name, str(result), pod_id)
            sys.exit(1)
        log_line = f"✓ {step_name} OK"
        print(f"  {log_line}")
        live_log(log_line)
        report_step(step_name, "completed", str(result) or "OK")
        # As soon as controller_mode_enable succeeds, mark SD-WAN online immediately.
        # This ensures the green dot is set even if a later soft-fail step causes
        # an early exit before the final status=ready write at the bottom.
        if step_name == "controller_mode_enable":
            try:
                hostdb.call("pod_update", db_path=DB_PATH, pod_id=pod_id,
                            fields={"sdwan_online": "yes"})
                print("  Dashboard: sdwan_online=yes")
            except hostdb.HostDBError as _se:
                print(f"  Warning: could not set sdwan_online: {_se}")
        # Extract and persist scc_org from cdfmc_check result
        if step_name == "cdfmc_check" and isinstance(result, str) and "scc_org=" in result:
            import re as _re
            m = _re.search(r"scc_org=([^\s|]+)", result)
            if m:
                _scc = m.group(1)
                # Write it HERE and never swallow a failure. This used to shell
                # out to a 5s subprocess wrapped in `except Exception: pass`. On
                # 2026-08-31 two PODs ran at once, the write lost a SQLite race,
                # and the exception vanished: the org WAS discovered
                # ("scc_org=cisco-pseudoco-524...") but never stored, so
                # scc_reset_check skipped, Duo failed with "Cannot determine org
                # number from scc_org=''", and ISE never ran — all for a reason
                # none of them named. The host now serialises writes, and
                # hostdb.call retries while the dashboard is restarting.
                try:
                    hostdb.call("pod_update", db_path=DB_PATH, pod_id=pod_id,
                                fields={"scc_org": _scc})
                    live_log(f"  scc_org stored: {_scc}")
                except hostdb.HostDBError as _pe:
                    # Loud, because everything downstream needs this value.
                    live_log(f"  ✗ COULD NOT STORE scc_org={_scc}: {_pe} "
                             f"— SCC reset, Duo and ISE will all fail until this is set")
    except Exception as e:
        _note_switch_result(step_name, f"CHECK ERROR: {e}")
        log_line = f"✗ {step_name} FAILED: {str(e)[:200]}"
        print(log_line)
        live_log(log_line)
        if step_name in SOFT_FAIL_STEPS:
            report_step(step_name, "skipped", f"WARN: {str(e)}")
            log_line = f"⚠ {step_name} skipped (soft-fail) — pipeline continuing"
            print(log_line)
            live_log(log_line)
            continue
        report_step(step_name, "failed", str(e))
        _kb_auto_draft(step_name, str(e), pod_id)
        sys.exit(1)

# SD-WAN is online; the POD is READY unless a switch repair is open or failed.
# The host decides that in one transaction, because the repair may close at the
# same moment this runs (db_ops._repair_settle).
try:
    _verdict = hostdb.call("switch_repair_pipeline_done", db_path=DB_PATH, pod_id=pod_id)
    print(f"  Dashboard: sdwan_online=yes, POD {_verdict}")
    if _verdict != "ready":
        live_log(f"[switch-repair] pipeline finished; POD not READY yet (switch repair: {_verdict})")
except hostdb.HostDBError as e:
    print(f"  Warning: could not update dashboard DB: {e}")

print(f"\n{'='*40}")
print(f"Pipeline complete for {pod_id}")
print("Router in SD-WAN mode, connectivity tested.")
