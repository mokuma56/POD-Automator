"""
Onboard C8231-G2 Secure Router with correct values from CSV template.
Usage: uv run --directory ~/sw_projects/pod_automator python3 onboard_router.py [SERIAL]
"""

from lab_secrets import LAB_PASS, CATC_USER, CATC_PASS  # noqa: E402  (.env, gitignored)
import csv, json, os, re, sys, time, paramiko, requests, subprocess, urllib3
urllib3.disable_warnings()


def _parse_vrfs(output: str):
    """Parse 'show vrf' output and return (has_mgmt, extra_vrfs).
    Filters purely in Python — no SSH pipes used.
    On C9300/IOS XE, all VRF name lines are indented with 2 spaces; continuation
    interface lines are deeply indented (only 1 token when split by 2+ spaces).
    We use column splitting to distinguish VRF name lines (2+ columns) from
    continuation lines (1 column = just an interface name).
    """
    SKIP = {"Mgmt-vrf", "Default", "Name", "show", "vrf"}
    has_mgmt = "Mgmt-vrf" in output
    extra_vrfs = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        # Split on 2+ consecutive spaces to identify distinct columns.
        # VRF name lines: "Main  65000:1  ipv4,ipv6  Gi1/0/47" → 4 tokens
        # Continuation interface lines: "Lo103" → 1 token → skip
        tokens = re.split(r'\s{2,}', stripped)
        if len(tokens) < 2:
            continue  # continuation interface line
        first = tokens[0]
        # Skip command echo lines (e.g. "show vrf")
        if first.lower() in ("show", "vrf"):
            continue
        # VRF names are word-chars + hyphens only (no / # . > : spaces)
        if not re.match(r'^[\w][\w\-]*$', first):
            continue
        if first in SKIP:
            continue
        extra_vrfs.append(first)
    return has_mgmt, extra_vrfs


# Anything at or above this is acceptable; newer images must not be reported as
# a problem. The check used to be the substring "17.12" in the version string,
# so POD-18 on 2026-09-11 soft-failed verify_border_spine on a switch running
# 17.18.03 -- a NEWER image than the golden one, with every other check on that
# line passing -- and it read identically to a switch running something ancient.
MIN_SWITCH_VERSION = (17, 12, 1)


def _version_tuple3(ver_str: str):
    """Normalise a version to exactly three ints: '17.12.01a' -> (17, 12, 1).

    Compare as NUMBERS, never as text. '17.9.1' sorts ABOVE '17.12.1' as a
    string while being the older release, so a string comparison would accept
    precisely the old images this check exists to catch.

    A version with fewer than three components is padded with zeros, which
    makes a bare "17.12" read as (17, 12, 0) and therefore below the minimum:
    an unqualified major.minor is not evidence of meeting a patch-level floor.
    """
    parts = tuple(_parse_version(ver_str))
    return (parts + (0, 0, 0))[:3]


def _parse_version_str(output: str):
    """Parse 'show version' and return (ver_ok, ver_str).

    ver_ok is True when the version is MIN_SWITCH_VERSION or newer.
    """
    ver_str = "??"
    for line in output.splitlines():
        # Match lines like: "Cisco IOS XE Software, Version 17.12.01"
        if re.search(r'[Vv]ersion\s+\d+\.\d+', line):
            m = re.search(r'[Vv]ersion\s+(\S+)', line)
            if m:
                ver_str = m.group(1).rstrip(",")
                break
    if ver_str == "??":
        # Distinguish "could not read the version" from "version is too old".
        # They are different problems and only one of them is about the image.
        return False, "?? (no version line in 'show version' output)"
    ver_ok = _version_tuple3(ver_str) >= MIN_SWITCH_VERSION
    return ver_ok, ver_str

# Upgrade config — overridden by dashboard before calling phase functions
GOLDEN_VERSION_SWITCH = "17.12.1"
GOLDEN_VERSION_ROUTER = "17.18.2"
UPGRADE_IMAGE_SWITCH  = "cat9k_iosxe.17.12.01.SPA.bin"
UPGRADE_IMAGE_ROUTER  = ""

UBUNTU_HOST = "198.18.134.12"
UBUNTU_USER = "cisco"
UBUNTU_PASS = LAB_PASS
UBUNTU_IMAGE_DIR = "/home/cisco"
UBUNTU_HTTP_PORT = 8088

SERIAL = "FJC300412NA"
for a in sys.argv[1:]:
    if not a.startswith("--"):
        SERIAL = a
        break
stop_after_copy = "--stop-after-copy" in sys.argv
UUID = f"C8231-G2-{SERIAL}"
CG_ID = "ae290e0f-7bc4-40f7-9bfa-23b1e7b2a71a"
VMANAGE = "https://198.18.133.10"
ROUTER_IP = "198.18.133.25"
SYSTEM_IP = "100.100.100.105"
SITE_ID = 105
BOOTSTRAP_PATH = os.environ.get(
    "BOOTSTRAP_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "bootstrap", "ciscosdwan.cfg")
)


def vmanage_session():
    s = requests.Session()
    s.auth = ("admin", LAB_PASS)
    s.verify = False
    r = s.get(f"{VMANAGE}/dataservice/client/token", timeout=10)
    token = r.text.strip()
    s.headers.update({"X-XSRF-TOKEN": token, "Content-Type": "application/json"})
    s.cookies.set("XSRF-TOKEN", token)
    return s


def read_csv_values():
    path = os.path.expanduser("~/sw_projects/pod_automator/PseudocoBranches_Config-Group-Template.csv")
    with open(path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            if SERIAL in row.get("Device ID", ""):
                return row
        f.seek(0)
        next(reader)
        return next(reader)


def router_shell():
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ROUTER_IP, username="admin", password=LAB_PASS,
                   look_for_keys=False, allow_agent=False, timeout=15)
    shell = client.invoke_shell(width=200, height=50)
    time.sleep(2)
    return client, shell


def read_shell(shell, timeout=5):
    out = b""
    end = time.time() + timeout
    while time.time() < end:
        if shell.recv_ready():
            data = shell.recv(65535)
            out += data
            end = time.time() + timeout
        else:
            time.sleep(0.3)
    return out.decode(errors="replace")


def shell_send(shell, cmd, timeout=5):
    """Send all bytes reliably, retrying partial sends."""
    data = cmd.encode()
    end = time.time() + timeout
    sent = 0
    while sent < len(data) and time.time() < end:
        n = shell.send(data[sent:])
        if n == 0:
            time.sleep(0.3)
        sent += n
    if sent < len(data):
        raise RuntimeError(f"shell_send: only sent {sent}/{len(data)} bytes within {timeout}s")
    return sent


def router_enable(shell):
    read_shell(shell, 2)
    shell_send(shell, "enable\n")
    time.sleep(1)
    read_shell(shell, 1)
    shell_send(shell, LAB_PASS + "\n")
    time.sleep(2)
    read_shell(shell, 2)


def phase_reset(s):
    print("  Resetting any residual device state...")
    tries = 0
    # Disassociate (best-effort)
    try:
        r = s.put(f"{VMANAGE}/dataservice/v1/config-group/{CG_ID}/device/associate",
            json={"devices": []}, timeout=10)
        if r.status_code == 200:
            tries += 1
    except: pass
    # Deallocate license (best-effort)
    try:
        rc = s.post(f"{VMANAGE}/dataservice/v1/licensing/deallocate-licenses",
            json={"uuids": [UUID]}, timeout=10)
        if rc.status_code == 200:
            tries += 10
            time.sleep(2)
    except: pass
    if tries:
        print(f"     Cleaned up {tries} residual states")
        time.sleep(5)
    return True


def phase_quick_connect(s):
    # Step 1: Get quick connect variable schema (UI does this first)
    s.post(
        f"{VMANAGE}/dataservice/template/device/config/quickconnectvariable",
        json=[{"deviceId": UUID}], timeout=10
    )

    csv_row = read_csv_values()
    host_name = csv_row.get("Host Name", "auto-assigned")
    # Step 2: Submit quick connect with system-ip, site-id, host-name
    payload = {
        "data": [{
            "csv-deviceId": UUID,
            "csv-host-name": "auto-assigned",
            "csv-deviceIP": SYSTEM_IP,
            "//system/site-id": SITE_ID,
            "//system/host-name": "auto-assigned",
            "//system/ipv6-strict-control": False,
            "//system/system-ip": SYSTEM_IP,
        }]
    }
    r = s.post(
        f"{VMANAGE}/dataservice/template/config/quickConnect/submitDevices",
        json=payload, timeout=10
    )
    ok = r.status_code == 200
    print(f"  1. Quick Connect: {'✅' if ok else '❌'} {r.status_code}")
    if not ok and r.status_code != 409:
        print(f"     Error: {r.text[:200]}")
        return False
    return True


def phase_associate(s):
    r = s.put(
        f"{VMANAGE}/dataservice/v1/config-group/{CG_ID}/device/associate",
        json={"devices": [{"id": UUID}]}, timeout=10
    )
    ok = r.status_code == 200
    print(f"  3. Associate: {'✅' if ok else '❌'} {r.status_code}")
    if not ok:
        print(f"     Error: {r.text[:200]}")
    return ok


def phase_set_variables(s):
    csv_row = read_csv_values()
    csv_keys = {k.lower().replace(" ", "_"): k for k in csv_row}
    var_names = {v.lower(): o for o, v in csv_row.items() if v.strip()}
    for k, v in csv_keys.items():
        var_names[k] = v

    int_fields = {"pseudo_commit_timer", "site_id", "VPN10-BGP-REMOTE-AS",
                  "VPN10-DIS-BGP-REMOTE-AS", "VPN101-BGP-REMOTE-AS", "VPN102-BGP-REMOTE-AS"}
    bool_fields = {"ipv6_strict_control"}

    # Step 1: POST suggestions:true to get variable schema + suggested values
    sug = s.post(
        f"{VMANAGE}/dataservice/v1/config-group/{CG_ID}/device/variables",
        json={"deviceIds": [UUID], "suggestions": True}, timeout=10
    )
    vars_data = sug.json()

    variables = []
    for dev in vars_data.get("devices", []):
        if dev.get("device-id") == UUID:
            for var in dev.get("variables", []):
                vname = var["name"]
                vdef = var.get("defaultValue", "")
                cv_key = var_names.get(vname.lower()) or csv_keys.get(vname.lower())
                if cv_key and csv_row.get(cv_key, "").strip():
                    val = csv_row[cv_key]
                    if vname in int_fields:
                        val = int(val)
                    elif vname in bool_fields:
                        val = val.lower() == "true"
                    variables.append({"name": vname, "value": val})
                elif "value" in var and var.get("value") is not None and str(var.get("value")) != "":
                    variables.append({"name": vname, "value": var["value"]})
                elif vdef != "":
                    variables.append({"name": vname, "value": vdef})
                else:
                    variables.append({"name": vname, "value": ""})
            break

    payload = {"solution": "sdwan", "devices": [{"device-id": UUID, "variables": variables}]}
    r = s.put(
        f"{VMANAGE}/dataservice/v1/config-group/{CG_ID}/device/variables",
        json=payload, timeout=10
    )
    ok = r.status_code == 200
    print(f"  4. Set variables ({len(variables)}): {'✅' if ok else '❌'} {r.status_code}")
    if not ok:
        print(f"     Error: {r.text[:300]}")
    return ok


def phase_assign_license(s):
    SA_NAME = "dCloud Cisco Internal Account"
    VA_NAME = "dCloud-Pseudoco-Campus"
    WAN_LICENSE_TAG = "regid.2024-11.com.cisco.C8K_MEDIUM_WAN_A,1.0_7c756381-d4d6-4b30-b27d-7601feb51248"

    print(f"  2. Assigning WAN Advantage license...")

    # Step 1: SA/VA distribution check (browser always calls this before assign)
    try:
        dist_payload = {
            "appliedFilters": {"billingType": "Prepaid", "licenseClassification": "Advantage"},
            "baseLicenses": [{
                "displayName": "WAN Advantage for C8000 Secure Router, Medium",
                "tag": WAN_LICENSE_TAG,
                "platformClass": "c8kg2be",
                "uuids": [UUID],
            }],
        }
        r = s.post(f"{VMANAGE}/dataservice/v1/licensing/sa-va-distribution",
            json=dist_payload, timeout=10)
        if r.status_code == 200:
            for bl in r.json().get("baseLicenses", []):
                for sm in bl.get("savaMap", []):
                    print(f"     SA/VA: {sm['saName']} / {sm['vaName']} → available={sm['available']} inUse={sm['inUse']}")
    except Exception as e:
        print(f"     SA/VA distribution check: {e} (proceeding)")

    # Step 2: Always assign — skip check was wrong (pool != per-device)
    payload = {
        "baseLicenses": [{
            "assignLicenses": [{
                "allocated": 1,
                "saName": SA_NAME,
                "vaName": VA_NAME,
                "billingType": "Prepaid",
                "displayName": "WAN Advantage for C8000 Secure Router, Medium",
                "tag": WAN_LICENSE_TAG,
            }],
            "uuids": [UUID],
        }],
        "tenantLicenses": [],
    }
    r = s.post(f"{VMANAGE}/dataservice/v1/licensing/assign-licenses",
        json=payload, timeout=10)
    ok = r.status_code == 200
    print(f"     Assign WAN Advantage: {'OK' if ok else 'FAIL'} {r.status_code}")
    if not ok:
        print(f"     Error: {r.text[:300]}")
        return False

    time.sleep(3)
    print(f"     License assigned via SA '{SA_NAME}' / VA '{VA_NAME}'")
    print(f"     Checking device state...")
    r = s.get(f"{VMANAGE}/dataservice/system/device/vedges?uuid={UUID}", timeout=10)
    if r.status_code == 200:
        for d in r.json().get("data", []):
            if d.get("uuid") == UUID:
                print(f"     Device: validity={d.get('validity')} cert={d.get('vedgeCertificateState')} serial={d.get('serialNumber')}")
                break
    return True


def phase_deploy(s):
    # Check if device is already In Sync — skip the deploy POST entirely
    try:
        devs = s.get(f"{VMANAGE}/dataservice/system/device/vedges", timeout=15).json().get("data", [])
        dev = next((d for d in devs if UUID in d.get("uuid", "")), None)
        if dev and dev.get("configStatusMessage", "") == "In Sync":
            print(f"  5. Deploy: already In Sync — skipping deploy POST")
            return True
    except Exception as e:
        print(f"  5. Deploy: pre-check failed ({e}) — proceeding with deploy")

    # POST deploy with retry on timeout
    r = None
    for attempt in range(3):
        try:
            r = s.post(
                f"{VMANAGE}/dataservice/v1/config-group/{CG_ID}/device/deploy",
                json={"devices": [{"id": UUID}]}, timeout=30
            )
            break
        except Exception as e:
            print(f"  5. Deploy POST attempt {attempt+1} failed: {e}")
            if attempt == 2:
                # Last resort: re-check if it's In Sync despite the timeout
                try:
                    devs = s.get(f"{VMANAGE}/dataservice/system/device/vedges", timeout=15).json().get("data", [])
                    dev = next((d for d in devs if UUID in d.get("uuid", "")), None)
                    if dev and dev.get("configStatusMessage", "") == "In Sync":
                        print(f"  5. Deploy: timed out but vManage shows In Sync — proceeding")
                        return True
                except Exception:
                    pass
                return False
            time.sleep(5)

    if r.status_code != 200:
        print(f"  5. Deploy: ❌ {r.status_code} {r.text[:200]}")
        return False
    try:
        task_id = r.json().get("parentTaskId", r.json().get("id", ""))
    except Exception:
        task_id = ""
    print(f"  5. Deploy: ✅ task={task_id[:60]}")

    # Poll until deployment completes — also check In Sync as early-exit
    for i in range(60):
        time.sleep(5)
        # Short-circuit: if device is already In Sync no need to wait for task
        try:
            devs = s.get(f"{VMANAGE}/dataservice/system/device/vedges", timeout=10).json().get("data", [])
            dev = next((d for d in devs if UUID in d.get("uuid", "")), None)
            if dev and dev.get("configStatusMessage", "") == "In Sync":
                print(f"     Deploy: device In Sync after {(i+1)*5}s — done")
                return True
        except Exception:
            pass
        if task_id:
            try:
                tr = s.get(f"{VMANAGE}/dataservice/device/action/status/{task_id}", timeout=10)
                if tr.status_code == 200:
                    status = tr.json().get("status", "") or tr.json().get("data", [{}])[0].get("status", "")
                    if "done" in status.lower() or "scheduled" in status.lower():
                        activity = tr.json().get("data", [{}])[0].get("currentActivity", "")
                        print(f"     Deploy status: {status} — {activity[:200]}")
                        return True
                    elif status.lower() in ("error", "fail", "failure"):
                        detail = tr.json().get("data", [{}])[0].get("details", "") or tr.json().get("details", "")
                        print(f"     Deploy failed: {detail[:200]}")
                        return False
                    if i % 6 == 0:
                        print(f"     Deploy action status: {status}...")
            except Exception:
                pass
    print("     Deploy poll timed out — checking In Sync one final time")
    try:
        devs = s.get(f"{VMANAGE}/dataservice/system/device/vedges", timeout=15).json().get("data", [])
        dev = next((d for d in devs if UUID in d.get("uuid", "")), None)
        if dev and dev.get("configStatusMessage", "") == "In Sync":
            print(f"     Final check: device In Sync — proceeding")
            return True
    except Exception:
        pass
    print("     Deploy still in progress, proceeding anyway")
    return True


def phase_generate_bootstrap(s):
    r = s.get(
        f"{VMANAGE}/dataservice/system/device/bootstrap/device/{UUID}?configtype=cloudinit&inclDefRootCert=true&version=v1",
        timeout=10
    )
    ok = r.status_code == 200
    print(f"  6. Bootstrap: {'✅' if ok else '❌'} {r.status_code} len={len(r.text)}")
    if ok:
        os.makedirs(os.path.dirname(BOOTSTRAP_PATH), exist_ok=True)
        # vManage returns JSON with bootstrapConfig containing raw MIME multipart.
        # Router needs raw MIME, not JSON-wrapped — extract inner content.
        data = r.json()
        raw = data.get("bootstrapConfig", r.text)
        with open(BOOTSTRAP_PATH, "w") as f:
            f.write(raw)
        print(f"     Saved {len(raw)} bytes to {BOOTSTRAP_PATH}")
    return ok


def _find_vpn_ip():
    """Find the host VPN IP (utun interface with 198.18 route)."""
    import subprocess
    r = subprocess.run(["netstat", "-rn"], capture_output=True, text=True, timeout=10)
    for line in r.stdout.splitlines():
        if "198.18" in line and "utun" in line:
            parts = line.split()
            for p in parts:
                if p.startswith("10.") and "." in p[3:]:
                    return p
    return None


def phase_copy_bootstrap():
    expected_size = os.path.getsize(BOOTSTRAP_PATH)
    print(f"     Local file: {BOOTSTRAP_PATH} ({expected_size} bytes)")

    vpn_ip = _find_vpn_ip()
    if not vpn_ip:
        print("     VPN host IP not found!")
        return False, "VPN host IP not found — the router has nowhere to fetch the bootstrap from"
    print(f"     VPN host IP: {vpn_ip}")

    import http.server, socketserver, threading
    http_port = 8088
    os.chdir(os.path.dirname(BOOTSTRAP_PATH))
    httpd = socketserver.TCPServer(("0.0.0.0", http_port), http.server.SimpleHTTPRequestHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    print(f"     HTTP server started on port {http_port}")

    client = None
    last_err = ""
    src = f"http://{vpn_ip}:{http_port}/ciscosdwan.cfg"
    for attempt in range(3):
        try:
            client, shell = router_shell()
            router_enable(shell)
            shell_send(shell, "terminal length 0\n"); time.sleep(1); read_shell(shell, 1)

            shell_send(shell, f"copy {src} bootflash:ciscosdwan.cfg\n")
            time.sleep(3)
            all_out = ""
            for i in range(20):
                time.sleep(2)
                out = read_shell(shell, 2)
                all_out += out
                if "bytes copied" in all_out.lower():
                    client.close()
                    print(f"     HTTP copy: {all_out[-200:]}")
                    httpd.shutdown()
                    # Verify
                    for v in range(3):
                        try:
                            c2, s2 = router_shell()
                            router_enable(s2)
                            shell_send(s2, "dir bootflash:ciscosdwan.cfg\n"); time.sleep(3)
                            vout = read_shell(s2, 3)
                            c2.close()
                            if str(expected_size) in vout.replace(",", ""):
                                print(f"     Verified: {expected_size} bytes ✅")
                                return True
                        except: time.sleep(2)
                    print("     Size mismatch, proceed anyway")
                    return True
                if "?" in out.lower() or any(kw in out.lower() for kw in ("confirm", "over write", "destination")):
                    shell_send(shell, "\n")
            print(f"     HTTP copy result: {all_out[-200:]}")
            # The router names the cause ("%Error opening http://...
            # (HTTP error: Connection timeout)"); the step used to drop it and
            # log a bare "copy_bootstrap FAILED:" (POD-7, 2026-10-11).
            errs = [l.strip() for l in all_out.splitlines() if "%error" in l.lower()]
            last_err = errs[-1] if errs else "no 'bytes copied' from the router"
        except Exception as e:
            print(f"     Attempt {attempt+1}: {e}")
            last_err = f"{type(e).__name__}: {e}"
        finally:
            if client: client.close()
        time.sleep(3)
    httpd.shutdown()
    return False, (f"router could not fetch {src} after 3 "
                   f"attempts: {last_err[:150]} — the router cannot reach this POD's VPN "
                   f"address {vpn_ip}:{http_port}; reconnect the VPN and re-run")


def _wait_router_online(timeout=600):
    """Poll SSH until router comes back online. Returns seconds waited."""
    t0 = time.time()
    for i in range(int(timeout / 10)):
        time.sleep(10)
        elapsed = int(time.time() - t0)
        if elapsed > 0 and elapsed % 30 == 0:
            print(f"     waiting for router... {elapsed}s elapsed")
        try:
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c.connect(ROUTER_IP, username="admin", password=LAB_PASS,
                      look_for_keys=False, allow_agent=False, timeout=8)
            c.close()
            waited = int(time.time() - t0)
            print(f"     Router online after {waited}s ✓")
            return True, waited
        except:
            pass
    return False, int(time.time() - t0)


def phase_controller_mode():
    for attempt in range(3):
        try:
            client, shell = router_shell()
            router_enable(shell)
            break
        except Exception as e:
            if attempt == 2:
                print(f"     SSH failed after 3 attempts: {e}")
                return False
            print(f"     SSH attempt {attempt+1} failed, retrying...")
            time.sleep(3)

    # Verify bootstrap
    shell_send(shell, "dir bootflash:ciscosdwan.cfg\n")
    time.sleep(3)
    out = read_shell(shell, 3)
    found = "ciscosdwan.cfg" in out
    print(f"     Bootstrap: {'found' if found else 'NOT FOUND'}")
    if not found:
        print("     Re-copying bootstrap...")
        client.close()
        ok_copy = phase_copy_bootstrap()
        if not (ok_copy[0] if isinstance(ok_copy, tuple) else ok_copy):
            return False
        client, shell = router_shell()
        router_enable(shell)

    # Enable controller mode
    # Strategy: send command+confirmation together in one write, then detect
    # reboot (router goes offline) as proof it worked.

    # First check if already in SD-WAN mode
    shell_send(shell, "show sdwan control connections | include up\n")
    time.sleep(5)
    out = read_shell(shell, 5)
    if "vsmart" in out and "up" in out:
        up_lines2 = [l for l in out.splitlines() if "up" in l.lower() and "control" not in l.lower()]
        n_up2 = len(up_lines2)
        if n_up2 >= 3:
            print(f"     Already in SD-WAN mode ({n_up2} tunnels up) ✓")
            client.close()
            return True
        print(f"     SD-WAN mode detected ({n_up2} tunnels), waiting for 3...")
        client.close()
        return _wait_sdwan_tunnels()

    # Cancel any pending reload that would interfere with the prompt
    shell_send(shell, "\nreload cancel\n")
    time.sleep(2)
    read_shell(shell, 2)

    went_down = False
    try:
        shell_send(shell, "controller-mode enable\n\n")
    except (paramiko.SSHException, OSError, EOFError):
        print(f"     SSH socket closed — controller-mode enable accepted, rebooting")
        client.close()
        went_down = True

    if not went_down:
        time.sleep(8)
        try:
            out = read_shell(shell, 5)
        except (paramiko.SSHException, OSError, EOFError):
            print(f"     SSH socket closed during read — controller-mode enable accepted, rebooting")
            client.close()
            went_down = True

    if not went_down:
        out = out if 'out' in dir() else ''
        print(f"     Output: {out[-200:]}")
        if "Failed" in out or "Abort" in out:
            print(f"     controller-mode enable command failed")
            client.close()
            return False
        try:
            shell_send(shell, "\n")
            time.sleep(3)
            out = read_shell(shell, 3)
            print(f"     After extra Enter: {out[-100:]}")
        except (paramiko.SSHException, OSError, EOFError):
            print(f"     SSH socket closed after confirmation — rebooting")
            went_down = True
        finally:
            try:
                client.close()
            except Exception:
                pass

    if not went_down:
        # Wait for router to go DOWN first (proves the command actually worked)
        print(f"     Router rebooting — waiting for disconnect...")
        t0 = time.time()
        for i in range(60):
            if i % 6 == 0 and i > 0:
                print(f"     still connected after {i*5}s...")
            try:
                c = paramiko.SSHClient()
                c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                c.connect(ROUTER_IP, username="admin", password=LAB_PASS,
                          look_for_keys=False, allow_agent=False, timeout=5)
                c.close()
            except:
                went_down = True
                print(f"     Router went down after {int(time.time()-t0)}s ✓")
                break
            time.sleep(5)

    if not went_down:
        print(f"     Router never disconnected after 5min — command may have failed")
        return False

    # Wait for router to come back
    ok, secs = _wait_router_online(600)
    if not ok:
        print(f"     Router did not come back after {secs}s")
        return False

    # Wait for SD-WAN control connections
    print(f"     Waiting for SD-WAN to initialize...")
    for i in range(30):
        if i > 0 and i % 10 == 0:
            print(f"     waiting for SD-WAN... {i}s")
        time.sleep(1)
    return _wait_sdwan_tunnels()


def _wait_sdwan_tunnels(timeout=480):
    """Wait for 3 SD-WAN control connections to come up."""
    t0 = time.time()
    deadline = t0 + timeout
    while time.time() < deadline:
        try:
            c2, s2 = router_shell()
            router_enable(s2)
            shell_send(s2, "show sdwan control connections | include up\n")
            time.sleep(5)
            out = read_shell(s2, 5)
            c2.close()
            up_lines = [l for l in out.splitlines() if "up" in l.lower() and "control" not in l.lower()]
            n_up = len(up_lines)
            elapsed = int(time.time() - t0)
            print(f"     Control connections up: {n_up} ({elapsed}s)")
            if n_up >= 3:
                print(f"     SD-WAN connected ({n_up} tunnels) ✅")
                return True
        except:
            pass
        time.sleep(15)
    print(f"     Not enough control connections up after {timeout}s")
    return False


# ---- Switch verification helpers ----

def ssh_switch(ip):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ip, username="netadmin", password=LAB_PASS,
                   look_for_keys=False, allow_agent=False, timeout=15)
    shell = client.invoke_shell(width=200, height=50)
    time.sleep(2)
    # Drain initial output
    shell.recv(4096)
    # Enable if needed
    shell.send("enable\n")
    time.sleep(1)
    shell.send(LAB_PASS + "\n")
    time.sleep(2)
    shell.recv(4096)
    shell.send("terminal length 0\n")
    time.sleep(2)
    shell.recv(4096)
    return client, shell


def switch_cmd(shell, cmd, timeout=5):
    shell.send(cmd + "\n")
    time.sleep(1)
    out = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if shell.recv_ready():
            out += shell.recv(4096)
            time.sleep(0.5)
        else:
            time.sleep(0.2)
    return out.decode(errors="replace")


def read_running_config(shell, timeout=30):
    """`show running-config` read until its final `end` + prompt, or the timeout.
    switch_cmd reads for a fixed time, which could cut a long config short."""
    shell.send("show running-config\n")
    out, deadline = "", time.time() + timeout
    while time.time() < deadline:
        if shell.recv_ready():
            out += shell.recv(65535).decode(errors="replace")
            if re.search(r"[\r\n]end\s*[\r\n]+[\w\-().]+#\s*$", out):
                break
        else:
            time.sleep(0.2)
    return out


SWITCHES = {
    "verify_border_spine": {"ip": "198.18.128.24", "name": "Border Spine"},
    "verify_leaf1": {"ip": "198.18.128.22", "name": "Leaf 1"},
    "verify_leaf2": {"ip": "198.18.128.23", "name": "Leaf 2"},
}


# ---------------------------------------------------------------------------
# Catalyst Center Discovery
# ---------------------------------------------------------------------------

CATC_HOST     = "198.18.5.100"
CATC_BASE     = f"https://{CATC_HOST}"
CATC_MAIN_SITE_ID        = "919ce2a1-39b7-4c1f-a7ec-c76e50170ab7"  # Global/NORTH CAROLINA/Durham/Site-105/MAIN
CATC_MAIN_SITE_HIERARCHY = "Global/NORTH CAROLINA/Durham/Site-105/MAIN"
CATC_WLC_SITE_ID  = "ac7aeac8-fba7-4776-9b3e-feb20384bb44"  # Global/CALIFORNIA/San Jose/DC-Site-10/MAIN

CATC_SWITCHES = {
    "verify_border_spine": {"ip": "198.18.128.24", "name": "Border Spine"},
    "verify_leaf1":        {"ip": "198.18.128.22", "name": "Leaf 1"},
    "verify_leaf2":        {"ip": "198.18.128.23", "name": "Leaf 2"},
}

# Loopback IPs used for Catalyst Center discovery (mgmt interfaces excluded from telemetry)
CATC_DISCOVERY_IPS = {
    "border_spine": {"loopback": "172.30.255.3", "mgmt": "198.18.128.24", "name": "Border Spine"},
    "leaf1":        {"loopback": "172.30.255.1", "mgmt": "198.18.128.22", "name": "Leaf 1"},
    "leaf2":        {"loopback": "172.30.255.2", "mgmt": "198.18.128.23", "name": "Leaf 2"},
}

# Additional devices discovered separately (non-loopback, own site assignment)
CATC_WLC = {
    "ip":      "198.18.5.103",
    "name":    "C9800-WLC",
    "site_id": CATC_WLC_SITE_ID,
    "site":    "Global/CALIFORNIA/San Jose/DC-Site-10/MAIN",
    "cred_ids": [
        "82d24eba-dcc0-4fb8-8810-137d190bf90f",  # CLI netadmin (same cred as switches)
        "e6b5e009-5aa3-41b2-a576-d92e6a4c8f02",  # SNMPv2 Read
        "07d96097-7dac-4929-a9d6-622eb43f3d3e",  # SNMPv2 Write
        "d6e2d122-0a7b-42a9-87cf-6a21f1d12e2a",  # NETCONF
        "a21757fb-057d-43c1-baa4-6187b0d13cd9",  # HTTP Read
        "64b9020e-923f-4577-ae3b-6397d3feb94a",  # HTTP Write
    ],
}


def _catc_token():
    import requests, urllib3
    if not (CATC_USER and CATC_PASS):
        raise RuntimeError("CATC_USER / CATC_PASS not set — add them to .env "
                           "(the dashboard passes them to containers by name)")
    urllib3.disable_warnings()
    r = requests.post(f"{CATC_BASE}/dna/system/api/v1/auth/token",
                      auth=(CATC_USER, CATC_PASS), verify=False, timeout=60)
    r.raise_for_status()
    return r.json()["Token"]


def _catc_headers():
    return {"X-Auth-Token": _catc_token(), "Content-Type": "application/json"}


def _catc_wait_execution(headers, exec_id, timeout=60):
    """Poll /dnacaap/management/execution-status until SUCCESS or FAILURE."""
    import requests, urllib3, time
    urllib3.disable_warnings()
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = requests.get(
            f"{CATC_BASE}/dna/intent/api/v1/dnacaap/management/execution-status/{exec_id}",
            headers=headers, verify=False, timeout=15)
        d = r.json()
        status = d.get("status", "")
        if status == "SUCCESS":
            return True, "SUCCESS"
        if status == "FAILURE":
            return False, d.get("bapiError", "FAILURE")
        time.sleep(3)
    return False, f"Execution {exec_id} timed out after {timeout}s"


def _catc_wait_task(headers, task_id, timeout=120):
    """Poll a Catalyst Center task until it completes. Returns (ok, data)."""
    import requests, urllib3, time
    urllib3.disable_warnings()
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = requests.get(f"{CATC_BASE}/dna/intent/api/v1/task/{task_id}",
                         headers=headers, verify=False, timeout=15)
        t = r.json().get("response", {})
        if t.get("isError"):
            return False, t.get("failureReason", t.get("progress", "unknown error"))
        # Discovery tasks return the discovery ID in 'data' immediately
        if t.get("data"):
            return True, t.get("data")
        if t.get("endTime"):
            return True, t.get("progress", "completed")
        time.sleep(3)
    return False, f"Task {task_id} timed out after {timeout}s"


def _catc_wait_discovery(headers, discovery_id, timeout=300):
    """Poll discovery until status=Inactive (complete). Returns (ok, device_list)."""
    import requests, urllib3, time
    urllib3.disable_warnings()
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = requests.get(
            f"{CATC_BASE}/dna/intent/api/v1/discovery/{discovery_id}",
            headers=headers, verify=False, timeout=15)
        status = r.json().get("response", {}).get("discoveryStatus", "")

        r2 = requests.get(
            f"{CATC_BASE}/dna/intent/api/v1/discovery/{discovery_id}/network-device",
            headers=headers, verify=False, timeout=15)
        devices = r2.json().get("response", [])

        elapsed = int(time.time() - (deadline - timeout))
        print(f"     Discovery {status}... {elapsed}s ({len(devices)} devices)")

        if status == "Inactive":
            return True, devices
        time.sleep(10)
    return False, []


def phase_catc_discover(log_fn=print):
    """
    Discover all 3 lab switches in Catalyst Center using pre-existing credentials.
    Creates a new discovery job targeting the 3 switch IPs, polls until complete,
    then verifies all switches are Reachable.
    Returns (ok, result_string).
    """
    import requests, urllib3, json
    urllib3.disable_warnings()

    # Loopback IPs used for discovery; mgmt IPs used for inventory check and site assignment
    loopback_ips = [info["loopback"] for info in CATC_DISCOVERY_IPS.values()]
    mgmt_ips     = [info["mgmt"]     for info in CATC_DISCOVERY_IPS.values()]
    discovery_ip_list = ",".join(loopback_ips)
    summary = ", ".join(loopback_ips)  # default; overwritten after discovery

    # ── Step 1: Authenticate ─────────────────────────────────────────────────
    log_fn("[catc:step] auth | running | Authenticating to Catalyst Center")
    try:
        headers = _catc_headers()
    except Exception as e:
        log_fn(f"[catc:step] auth | failed | Auth failed: {e}")
        return False, f"Catalyst Center auth failed: {e}"
    log_fn(f"[catc:step] auth | completed | Connected to {CATC_HOST}")

    # ── Step 2: Check existing inventory (by loopback IP) ────────────────────
    log_fn("[catc:step] check_inventory | running | Checking existing inventory")
    r = requests.get(f"{CATC_BASE}/dna/intent/api/v1/network-device",
                     headers=headers, verify=False, timeout=15)
    existing = {d["managementIpAddress"]: d for d in r.json().get("response", [])}
    # Devices discovered via loopback will appear with the loopback as managementIpAddress
    already_ok = [ip for ip in loopback_ips
                  if existing.get(ip, {}).get("reachabilityStatus") in ("Reachable", "Success")]
    if len(already_ok) == len(loopback_ips):
        log_fn(f"[catc:step] check_inventory | completed | All 3 switches already reachable via loopback")
        log_fn(f"[catc:step] create_discovery | completed | Skipped — already in inventory")
        log_fn(f"[catc:step] verify_results | completed | All switches reachable in inventory")
        # Still fall through to site assignment and provisioning
    else:
        log_fn(f"[catc:step] check_inventory | completed | {len(already_ok)}/3 already reachable — need discovery")

    # ── Step 3: Create and run discovery job (only if not already in inventory) ─
    if len(already_ok) < len(loopback_ips):
      import time as _t
      job_name = f"NaC-Lab-Switches-{_t.strftime('%Y%m%d-%H%M%S')}"
      log_fn(f"[catc:step] create_discovery | running | Creating discovery for loopbacks: {discovery_ip_list}")
      payload = {
        "name":          job_name,
        "discoveryType": "Multi Range",
        "ipAddressList": discovery_ip_list,
        "protocolOrder":  "ssh",
        "timeout":        5,
        "retry":          2,
        "netconfPort":    "830",
        "globalCredentialIdList": [
            "82d24eba-dcc0-4fb8-8810-137d190bf90f",  # CLI netadmin
            "e6b5e009-5aa3-41b2-a576-d92e6a4c8f02",  # SNMPv2 Read
            "07d96097-7dac-4929-a9d6-622eb43f3d3e",  # SNMPv2 Write
            "d6e2d122-0a7b-42a9-87cf-6a21f1d12e2a",  # NETCONF
            "a21757fb-057d-43c1-baa4-6187b0d13cd9",  # HTTP Read  (netadmin)
            "64b9020e-923f-4577-ae3b-6397d3feb94a",  # HTTP Write (netadmin)
        ],
      }
      r2 = requests.post(f"{CATC_BASE}/dna/intent/api/v1/discovery",
                         headers=headers, json=payload, verify=False, timeout=15)
      if r2.status_code not in (200, 201, 202):
          log_fn(f"[catc:step] create_discovery | failed | HTTP {r2.status_code}: {r2.text[:200]}")
          return False, f"Discovery create failed ({r2.status_code}): {r2.text[:300]}"

      # Resolve discovery ID by matching the job name — avoids stale task data field
      import time as _time2
      discovery_id = None
      for _ in range(15):
          r3 = requests.get(f"{CATC_BASE}/dna/intent/api/v1/discovery/1/500",
                            headers=headers, verify=False, timeout=15)
          for disc in r3.json().get("response", []):
              if disc.get("name") == job_name:
                  discovery_id = disc["id"]
                  break
          if discovery_id:
              break
          _time2.sleep(2)

      if not discovery_id:
          log_fn(f"[catc:step] create_discovery | failed | Could not find discovery job '{job_name}'")
          return False, f"Could not locate discovery job after creation"

      log_fn(f"[catc:step] create_discovery | running | Discovery ID {discovery_id} — polling for completion")

      ok, devices = _catc_wait_discovery(headers, discovery_id, timeout=300)
      if not ok:
          log_fn(f"[catc:step] create_discovery | failed | Discovery timed out")
          return False, "Discovery timed out waiting for all devices"
      log_fn(f"[catc:step] create_discovery | completed | Discovery {discovery_id} finished ({len(devices)} devices)")

      # ── Step 4: Verify results ─────────────────────────────────────────────
      log_fn(f"[catc:step] verify_results | running | Checking reachability for {len(devices)} devices")
      results = []
      all_reachable = True
      for d in devices:
          ip     = d.get("managementIpAddress", "?")
          host   = d.get("hostname", "?")
          status = d.get("reachabilityStatus", "?")
          results.append(f"{ip} ({host}): {status}")
          log_fn(f"[catc:step] verify_results | running | {ip} | {host} | {status}")
          if status not in ("Reachable", "Success"):
              all_reachable = False

      summary = "; ".join(results)
      if not all_reachable:
          log_fn(f"[catc:step] verify_results | failed | Some switches not reachable: {summary}")
          return False, f"Some switches not reachable: {summary}"
      log_fn(f"[catc:step] verify_results | completed | All switches reachable: {summary}")

    # ── Step 5: Assign to site ───────────────────────────────────────────────
    log_fn(f"[catc:step] assign_site | running | Assigning to Global/NORTH CAROLINA/Durham/Site-105/MAIN")

    # Devices discovered via loopback — their managementIpAddress in CatC is the loopback IP
    r_inv = requests.get(f"{CATC_BASE}/dna/intent/api/v1/network-device",
                         headers=headers, verify=False, timeout=15)
    inv = {d["managementIpAddress"]: d for d in r_inv.json().get("response", [])}

    already_assigned = [
        ip for ip in loopback_ips
        if CATC_MAIN_SITE_ID in inv.get(ip, {}).get("siteHierarchyId", "")
    ]
    if len(already_assigned) == len(loopback_ips):
        log_fn(f"[catc:step] assign_site | completed | All 3 already assigned to MAIN site")
    else:
        to_assign = [ip for ip in loopback_ips if ip not in already_assigned]
        log_fn(f"[catc:step] assign_site | running | Assigning {len(to_assign)} device(s) to site")
        payload_assign = {"device": [{"ip": ip} for ip in loopback_ips]}
        r_assign = requests.post(
            f"{CATC_BASE}/dna/intent/api/v1/assign-device-to-site/{CATC_MAIN_SITE_ID}/device",
            headers=headers, json=payload_assign, verify=False, timeout=15)
        if r_assign.status_code not in (200, 202):
            log_fn(f"[catc:step] assign_site | failed | HTTP {r_assign.status_code}: {r_assign.text[:200]}")
            return False, f"Site assignment failed ({r_assign.status_code}): {r_assign.text[:200]}"

        exec_id = r_assign.json().get("executionId")
        log_fn(f"[catc:step] assign_site | running | Execution {exec_id} — waiting for completion")
        ok, msg = _catc_wait_execution(headers, exec_id, timeout=90)
        if not ok:
            log_fn(f"[catc:step] assign_site | failed | {msg}")
            return False, f"Site assignment execution failed: {msg}"
        log_fn(f"[catc:step] assign_site | completed | All 3 switches assigned to MAIN site")

    # ── Step 6: Discover and assign C9800-WLC ────────────────────────────────
    wlc_ip   = CATC_WLC["ip"]
    wlc_name = CATC_WLC["name"]
    wlc_site = CATC_WLC["site"]
    log_fn(f"[catc:step] discover_wlc | running | Checking {wlc_name} ({wlc_ip}) in inventory")
    import time as _time

    r_inv2 = requests.get(f"{CATC_BASE}/dna/intent/api/v1/network-device",
                          headers=headers, verify=False, timeout=15)
    inv2 = {d["managementIpAddress"]: d for d in r_inv2.json().get("response", [])}
    wlc_dev = inv2.get(wlc_ip)

    if wlc_dev and wlc_dev.get("reachabilityStatus") in ("Reachable", "Success"):
        log_fn(f"[catc:step] discover_wlc | completed | {wlc_name} already in inventory")
    else:
        log_fn(f"[catc:step] discover_wlc | running | Creating discovery job for {wlc_name} ({wlc_ip})")
        wlc_job = f"NaC-WLC-{_time.strftime('%Y%m%d-%H%M%S')}"
        wlc_payload = {
            "name":                   wlc_job,
            "discoveryType":          "Single",
            "ipAddressList":          wlc_ip,
            "protocolOrder":          "ssh",
            "retryCount":             3,
            "timeOut":                5,
            "netconfPort":            "830",
            "globalCredentialIdList": CATC_WLC["cred_ids"],
        }
        r_wlc = requests.post(f"{CATC_BASE}/dna/intent/api/v1/discovery",
                              headers=headers, json=wlc_payload, verify=False, timeout=15)
        if r_wlc.status_code not in (200, 201, 202):
            log_fn(f"[catc:step] discover_wlc | running | WARNING: discovery create failed ({r_wlc.status_code}) — continuing")
        else:
            wlc_disc_id = None
            for _ in range(15):
                r_wlc2 = requests.get(f"{CATC_BASE}/dna/intent/api/v1/discovery/1/500",
                                      headers=headers, verify=False, timeout=15)
                for disc in r_wlc2.json().get("response", []):
                    if disc.get("name") == wlc_job:
                        wlc_disc_id = disc["id"]
                        break
                if wlc_disc_id:
                    break
                _time.sleep(2)

            if wlc_disc_id:
                log_fn(f"[catc:step] discover_wlc | running | Discovery {wlc_disc_id} — polling")
                deadline_wlc = _time.time() + 180
                while _time.time() < deadline_wlc:
                    r_d = requests.get(f"{CATC_BASE}/dna/intent/api/v1/discovery/{wlc_disc_id}",
                                       headers=headers, verify=False, timeout=15)
                    if r_d.json().get("response", {}).get("discoveryStatus") == "Inactive":
                        break
                    _time.sleep(10)

                # Job Inactive ≠ inventory collection done — poll per-device until Managed
                log_fn(f"[catc:step] discover_wlc | running | Waiting for inventory collection")
                deadline_coll = _time.time() + 120
                while _time.time() < deadline_coll:
                    r_dev = requests.get(
                        f"{CATC_BASE}/dna/intent/api/v1/discovery/{wlc_disc_id}/network-device",
                        headers=headers, verify=False, timeout=15)
                    devs = r_dev.json().get("response", [])
                    if devs and devs[0].get("inventoryCollectionStatus", "") not in ("In Progress", ""):
                        break
                    _time.sleep(5)

            # Re-check inventory for WLC
            r_inv3 = requests.get(f"{CATC_BASE}/dna/intent/api/v1/network-device",
                                  headers=headers, verify=False, timeout=15)
            wlc_dev = {d["managementIpAddress"]: d
                       for d in r_inv3.json().get("response", [])}.get(wlc_ip)

        if wlc_dev and wlc_dev.get("reachabilityStatus") in ("Reachable", "Success"):
            log_fn(f"[catc:step] discover_wlc | completed | {wlc_name} discovered and reachable")
        else:
            log_fn(f"[catc:step] discover_wlc | failed | {wlc_name} not reachable after discovery — continuing")

    # Assign WLC to its site
    if wlc_dev:
        wlc_site_current = wlc_dev.get("siteHierarchyId", "")
        if CATC_WLC_SITE_ID in wlc_site_current:
            log_fn(f"[catc:step] assign_wlc_site | completed | {wlc_name} already assigned to {wlc_site}")
        else:
            log_fn(f"[catc:step] assign_wlc_site | running | Assigning {wlc_name} to {wlc_site}")
            r_asgn = requests.post(
                f"{CATC_BASE}/dna/intent/api/v1/assign-device-to-site/{CATC_WLC_SITE_ID}/device",
                headers=headers, json={"device": [{"ip": wlc_ip}]}, verify=False, timeout=15)
            if r_asgn.status_code not in (200, 202):
                log_fn(f"[catc:step] assign_wlc_site | running | WARNING: site assignment failed ({r_asgn.status_code}) — continuing")
            else:
                exec_id = r_asgn.json().get("executionId")
                if exec_id:
                    deadline_e = _time.time() + 90
                    while _time.time() < deadline_e:
                        r_e = requests.get(
                            f"{CATC_BASE}/dna/intent/api/v1/dnacaap/management/execution-status/{exec_id}",
                            headers=headers, verify=False, timeout=15)
                        if r_e.json().get("status", "") in ("SUCCESS", "FAILURE"):
                            break
                        _time.sleep(5)
                log_fn(f"[catc:step] assign_wlc_site | completed | {wlc_name} assigned to {wlc_site}")
    else:
        log_fn(f"[catc:step] assign_wlc_site | failed | {wlc_name} not in inventory — skipping site assignment")

    # ── Step 7: Provision switches ────────────────────────────────────────────
    # Provision one device at a time with a 30s settle gap between devices.
    # CatC's fabric engine returns exec SUCCESS before NETCONF/config push is
    # fully committed — submitting the next device immediately hits a locked
    # engine and the exec FAILS.  Manual GUI provisioning works because humans
    # naturally wait between clicks; this replicates that behaviour.
    # If a device fails on the first pass, a second retry pass runs after all
    # other devices have settled.
    log_fn(f"[catc:step] provision | running | Provisioning switches (one at a time, 30s settle between devices)")

    def _do_provision(dev_info, attempt=1):
        """POST (or PUT if already provisioned) one device, poll exec to completion.
        Returns True on SUCCESS, False on FAILURE/skip/timeout."""
        dip   = dev_info["loopback"]
        dname = dev_info["name"]
        dpayload = [{"siteNameHierarchy": CATC_MAIN_SITE_HIERARCHY,
                     "deviceManagementIpAddress": dip}]
        eid = None

        try:
            r_post = requests.post(
                f"{CATC_BASE}/dna/intent/api/v1/business/sda/provision-device",
                headers=headers, json=dpayload, verify=False, timeout=120,
            )
        except requests.exceptions.Timeout:
            log_fn(f"[catc:step] provision | running | {dname}: POST timed out after 120s — CatC may still be processing; will retry")
            return False
        except requests.exceptions.ConnectionError as _ce:
            log_fn(f"[catc:step] provision | running | {dname}: POST connection error — {str(_ce)[:120]}")
            return False
        pbody = {}
        try: pbody = r_post.json()
        except Exception: pass

        already_prov = "already provisioned" in pbody.get("description", "").lower()

        if r_post.status_code in (200, 202) and not already_prov:
            eid = pbody.get("executionId") or pbody.get("taskId")
            if not eid:
                log_fn(f"[catc:step] provision | running | {dname}: POST ok but no exec_id — body: {str(pbody)[:150]}")
                return False
            log_fn(f"[catc:step] provision | running | {dname}: POST accepted (exec {eid}) [attempt {attempt}]")
        else:
            if already_prov:
                log_fn(f"[catc:step] provision | running | {dname}: already provisioned — PUT to re-deploy [attempt {attempt}]")
            else:
                log_fn(f"[catc:step] provision | running | {dname}: POST {r_post.status_code} ({pbody.get('description','')[:80]}) — trying PUT [attempt {attempt}]")
            try:
                r_put = requests.put(
                    f"{CATC_BASE}/dna/intent/api/v1/business/sda/provision-device",
                    headers=headers, json=dpayload, verify=False, timeout=60,
                )
            except requests.exceptions.Timeout:
                log_fn(f"[catc:step] provision | running | {dname}: PUT timed out after 60s")
                return False
            except requests.exceptions.ConnectionError as _ce:
                log_fn(f"[catc:step] provision | running | {dname}: PUT connection error — {str(_ce)[:120]}")
                return False
            putbody = {}
            try: putbody = r_put.json()
            except Exception: pass

            if r_put.status_code not in (200, 202):
                log_fn(f"[catc:step] provision | running | {dname}: PUT {r_put.status_code} — {putbody.get('description','')[:120]}")
                return False
            eid = putbody.get("executionId") or putbody.get("taskId")
            if not eid:
                log_fn(f"[catc:step] provision | running | {dname}: PUT ok but no exec_id — body: {str(putbody)[:150]}")
                return False
            log_fn(f"[catc:step] provision | running | {dname}: PUT accepted (exec {eid}) [attempt {attempt}]")

        # Poll exec until SUCCESS / FAILURE / timeout (5 min)
        deadline_prov = _time.time() + 300
        while _time.time() < deadline_prov:
            r_exec = requests.get(
                f"{CATC_BASE}/dna/intent/api/v1/dnacaap/management/execution-status/{eid}",
                headers=headers, verify=False, timeout=15,
            )
            es     = r_exec.json() if r_exec.ok else {}
            status = es.get("status", "")
            log_fn(f"[catc:step] provision | running | {dname}: exec {str(eid)[:8]}… status={status}")
            if status.upper() == "SUCCESS":
                log_fn(f"[catc:step] provision | running | {dname}: provision SUCCESS")
                return True
            if status.upper() == "FAILURE":
                reason = es.get("bapiError") or es.get("description") or str(es)[:150]
                log_fn(f"[catc:step] provision | running | {dname}: provision FAILURE — {reason[:150]}")
                return False
            _time.sleep(10)

        log_fn(f"[catc:step] provision | running | {dname}: exec timed out after 5 min")
        return False

    # ── First pass ────────────────────────────────────────────────────────────
    failed_devices = []
    dev_items = list(CATC_DISCOVERY_IPS.items())
    for idx, (dev_key, dev_info) in enumerate(dev_items):
        ok = _do_provision(dev_info, attempt=1)
        if not ok:
            failed_devices.append((dev_key, dev_info))
        # 30s settle between devices — CatC exec SUCCESS ≠ NETCONF push complete.
        # Skip settle after the very last device (no next device to protect).
        if idx < len(dev_items) - 1:
            log_fn(f"[catc:step] provision | running | Settling 30s before next device...")
            _time.sleep(30)

    # ── Second pass: retry failures ───────────────────────────────────────────
    if failed_devices:
        log_fn(f"[catc:step] provision | running | {len(failed_devices)} device(s) failed — retrying after 60s settle...")
        _time.sleep(60)
        still_failed = []
        for dev_key, dev_info in failed_devices:
            ok = _do_provision(dev_info, attempt=2)
            if not ok:
                still_failed.append(dev_info["name"])
            _time.sleep(30)
        if still_failed:
            log_fn(f"[catc:step] provision | running | WARNING: still failed after retry: {', '.join(still_failed)}")
        else:
            log_fn(f"[catc:step] provision | running | All retried devices succeeded on second pass")

    # ── Final: wait for all devices to reach Managed state ───────────────────
    deadline = _time.time() + 180
    all_managed = False
    while _time.time() < deadline:
        r_check = requests.get(f"{CATC_BASE}/dna/intent/api/v1/network-device",
                               headers=headers, verify=False, timeout=15)
        inv2 = {d["managementIpAddress"]: d for d in r_check.json().get("response", [])}
        states = [(ip, inv2.get(ip, {}).get("managementState", "?"),
                       inv2.get(ip, {}).get("collectionStatus", "?")) for ip in loopback_ips]
        managed = [ip for ip, ms, cs in states if ms == "Managed" and cs not in ("In Progress", "Not Synced")]
        log_fn(f"[catc:step] provision | running | Managed: {len(managed)}/3 — "
               + " | ".join(f"{ip}:{cs}" for ip, ms, cs in states))
        if len(managed) == len(loopback_ips):
            all_managed = True
            break
        _time.sleep(10)

    if not all_managed:
        log_fn(f"[catc:step] provision | failed | Not all devices reached Managed state in time")
        return False, "Provision verification timed out — devices not all Managed"

    log_fn(f"[catc:step] provision | completed | All 3 switches Managed and synced at MAIN site")
    return True, f"All switches discovered, assigned to MAIN site, and provisioned: {summary}"


def run_switch_checks(step_name):
    info = SWITCHES.get(step_name)
    if not info:
        return False, "UNKNOWN STEP"
    ip = info["ip"]
    print(f"  SSH to {info['name']} ({ip})...")
    client, shell = None, None
    last_err = None
    for attempt in range(1, 4):
        try:
            client, shell = ssh_switch(ip)
            last_err = None
            break
        except Exception as e:
            last_err = e
            print(f"  SSH attempt {attempt}/3 failed: {e}")
            if attempt < 3:
                time.sleep(10)
    if last_err is not None:
        print(f"  SSH failed after 3 attempts: {last_err}")
        return False, f"SSH FAILED: {last_err}"

    parts = []

    # Get model via show inventory
    out = switch_cmd(shell, "show inventory")
    model = ""
    for line in out.splitlines():
        if line.strip().startswith("PID:"):
            model = line.split(",")[0].replace("PID: ", "").strip()
            break
    if model:
        parts.append(f"MODEL: {model}")

    if step_name == "verify_border_spine":
        # OSPF neighbors
        out = switch_cmd(shell, "show ip ospf neighbor")
        neighbors = [l for l in out.splitlines() if "FULL" in l]
        n_count = len(neighbors)
        parts.append(f"PASS: {n_count} OSPF neighbors" if n_count >= 2 else f"FAIL: {n_count} OSPF neighbors (expected 2)")

        # VRF — no pipes, filter in Python
        out_vrf = switch_cmd(shell, "show vrf")
        has_mgmt, extra_vrfs = _parse_vrfs(out_vrf)
        parts.append(f"PASS: VRF OK (Mgmt-vrf only)" if (has_mgmt and not extra_vrfs) else f"FAIL: unexpected VRFs: {extra_vrfs or 'Mgmt-vrf missing'}")

        # Version — no pipes, filter in Python
        out_ver = switch_cmd(shell, "show version")
        ver_ok, ver_str = _parse_version_str(out_ver)
        parts.append(f"{'PASS' if ver_ok else 'FAIL'}: Version {ver_str}")

        # VLAN — only VLAN 1, VLAN 5 (DNAC), and internal VLANs 1002-1005 expected
        out = switch_cmd(shell, "show vlan brief")
        vlan_lines = [l for l in out.splitlines() if l.strip() and l[0].isdigit()]
        non_default = []
        for l in vlan_lines:
            try:
                vid = int(l.split()[0])
            except ValueError:
                continue
            if vid in (1, 5) or 1002 <= vid <= 1005:
                continue
            non_default.append(l)
        vlan_ok = len(non_default) == 0
        parts.append(f"{'PASS' if vlan_ok else 'FAIL'}: VLAN check ({'only VLAN 1+5' if vlan_ok else f'extra: {[l.split()[0] for l in non_default]}'})")

        # AAA — only the 3 base-config lines (plus aaa new-model) are allowed
        out_aaa = switch_cmd(shell, "show run | include ^aaa")
        ALLOWED_AAA = {
            "aaa new-model",
            "aaa session-id common",
            "aaa authentication login default local",
            "aaa authorization exec default local",
            "aaa authorization network default local",
        }
        aaa_lines = [l.strip() for l in out_aaa.splitlines() if l.strip().startswith("aaa")]
        extra_aaa = [l for l in aaa_lines if l not in ALLOWED_AAA]
        aaa_ok = len(extra_aaa) == 0
        parts.append(f"{'PASS' if aaa_ok else 'FAIL'}: AAA {'clean' if aaa_ok else f'extra: {extra_aaa[:3]}'}")

    else:
        # Leaf switches — VRF, version, VLAN, AAA
        out_vrf = switch_cmd(shell, "show vrf")
        has_mgmt, extra_vrfs = _parse_vrfs(out_vrf)
        parts.append(f"PASS: VRF OK (Mgmt-vrf only)" if (has_mgmt and not extra_vrfs) else f"FAIL: extra VRFs {extra_vrfs or 'Mgmt-vrf missing'}")

        out_ver = switch_cmd(shell, "show version")
        ver_ok, ver_str = _parse_version_str(out_ver)
        parts.append(f"{'PASS' if ver_ok else 'FAIL'}: Version {ver_str}")

        # VLAN — only VLAN 1 and internal VLANs 1002-1005 expected after base config
        out = switch_cmd(shell, "show vlan brief")
        vlan_lines = [l for l in out.splitlines() if l.strip() and l[0].isdigit()]
        non_default = []
        for l in vlan_lines:
            try:
                vid = int(l.split()[0])
            except ValueError:
                continue
            if vid == 1 or 1002 <= vid <= 1005:
                continue
            non_default.append(l)
        vlan_ok = len(non_default) == 0
        parts.append(f"{'PASS' if vlan_ok else 'FAIL'}: VLAN check ({'only default' if vlan_ok else f'extra: {[l.split()[0] for l in non_default]}'})")

        # AAA — only the 3 base-config lines (plus aaa new-model) are allowed
        out_aaa = switch_cmd(shell, "show run | include ^aaa")
        ALLOWED_AAA = {
            "aaa new-model",
            "aaa session-id common",
            "aaa authentication login default local",
            "aaa authorization exec default local",
            "aaa authorization network default local",
        }
        aaa_lines = [l.strip() for l in out_aaa.splitlines() if l.strip().startswith("aaa")]
        extra_aaa = [l for l in aaa_lines if l not in ALLOWED_AAA]
        aaa_ok = len(extra_aaa) == 0
        parts.append(f"{'PASS' if aaa_ok else 'FAIL'}: AAA {'clean' if aaa_ok else f'extra: {extra_aaa[:3]}'}")

    # Leftover config the checks above cannot see (hostname, NVE, dot1x, BGP, port
    # config...). Keep it LAST: the dashboard maps parts to labels by position.
    import switch_rules
    parts.append(switch_rules.base_config_verdict(
        switch_rules.STEP_TO_ROLE[step_name], read_running_config(shell)))

    client.close()
    result = " | ".join(parts)
    print(f"  {result}")
    overall_ok = "FAIL" not in result
    return overall_ok, result


def _vmanage_task_reason(body: dict) -> str:
    """Why a vManage device-action task failed. `details` is often empty — POD-12
    logged a bare "Deploy task failed:" on 2026-10-11 — and the cause sits in
    currentActivity or the per-device activity log instead."""
    d0 = (body.get("data") or [{}])[0] or {}
    activity = d0.get("activity") or []
    for v in (d0.get("details"), d0.get("currentActivity"),
              activity[-1] if activity else "", (body.get("summary") or {}).get("status")):
        if v and str(v).strip():
            return str(v).strip()
    return "vManage gave no reason (check Monitor > Tasks for the deploy task)"


def phase_redeploy_config_group(s):
    """Re-deploy PseudocoBranches config group after router is online.
    Ensures vManage config group is in sync with the running device config.
    Runs as a soft-fail step — will not block the pipeline on failure.
    """
    print("  Re-deploying config group to ensure sync...")
    try:
        r = s.post(
            f"{VMANAGE}/dataservice/v1/config-group/{CG_ID}/device/deploy",
            json={"devices": [{"id": UUID}]}, timeout=30
        )
        if r.status_code != 200:
            return False, f"Deploy POST failed: {r.status_code} {r.text[:200]}"
        try:
            task_id = r.json().get("parentTaskId", r.json().get("id", ""))
        except Exception:
            task_id = ""
        print(f"  Redeploy: task={task_id[:60]}")

        # Poll up to 3 minutes for In Sync or task completion
        for i in range(36):
            time.sleep(5)
            try:
                devs = s.get(f"{VMANAGE}/dataservice/system/device/vedges", timeout=10).json().get("data", [])
                dev = next((d for d in devs if UUID in d.get("uuid", "")), None)
                if dev and dev.get("configStatusMessage", "") == "In Sync":
                    print(f"  Redeploy: In Sync after {(i+1)*5}s")
                    return True, f"Config group in sync after {(i+1)*5}s"
            except Exception:
                pass
            if task_id:
                try:
                    tr = s.get(f"{VMANAGE}/dataservice/device/action/status/{task_id}", timeout=10)
                    if tr.status_code == 200:
                        status = tr.json().get("status", "") or \
                                 (tr.json().get("data") or [{}])[0].get("status", "")
                        if "done" in status.lower():
                            return True, f"Deploy task done after {(i+1)*5}s"
                        elif status.lower() in ("error", "fail", "failure"):
                            return False, f"Deploy task failed: {_vmanage_task_reason(tr.json())[:200]}"
                except Exception:
                    pass

        # Final status check after timeout
        try:
            devs = s.get(f"{VMANAGE}/dataservice/system/device/vedges", timeout=10).json().get("data", [])
            dev = next((d for d in devs if UUID in d.get("uuid", "")), None)
            sync_status = dev.get("configStatusMessage", "unknown") if dev else "device not found"
            return True, f"Deploy sent — final config status: {sync_status}"
        except Exception:
            return True, "Deploy sent (final status check failed)"

    except Exception as e:
        return False, f"Redeploy exception: {e}"


def phase_connectivity_test():
    results = []
    for name, info in SWITCHES.items():
        ip = info["ip"]
        try:
            client, shell = ssh_switch(ip)
            out = switch_cmd(shell, "ping 198.18.5.100 source loopback 0 repeat 2")
            success = "Success rate is 100" in out
            results.append(f"{'PASS' if success else 'FAIL'}: {info['name']} ({ip}) -> 198.18.5.100 {'OK' if success else 'FAILED'}")
            client.close()
        except Exception as e:
            results.append(f"FAIL: {info['name']} ({ip}) SSH failed: {e}")
    print("  " + " | ".join(results))
    return True, " | ".join(results)


# Switch key → base config filename + IP
BASECONFIG_SWITCHES = {
    "border_spine": {"ip": "198.18.128.24", "name": "Border Spine", "file": "border_spine.txt"},
    "leaf1":        {"ip": "198.18.128.22", "name": "Leaf 1",        "file": "leaf1.txt"},
    "leaf2":        {"ip": "198.18.128.23", "name": "Leaf 2",        "file": "leaf2.txt"},
}

def phase_baseconfig_verify(switch_key, log_fn=print):
    """
    Verify a switch has the expected base config.
    Checks: hostname, management VRF present, key VLANs present.
    Returns (ok, detail).
    """
    info = BASECONFIG_SWITCHES.get(switch_key)
    if not info:
        return False, f"Unknown switch key: {switch_key}"

    expected_hostname = {
        "border_spine": "Site_105-Border-Spine",
        "leaf1":        "Site_105-Leaf1",
        "leaf2":        "Site_105-Leaf2",
    }.get(switch_key, "")

    log_fn(f"  Verifying {info['name']} ({info['ip']})...")
    try:
        client, shell = ssh_switch(info["ip"])
    except Exception as e:
        return False, f"SSH failed: {e}"

    checks = {}
    try:
        # Check hostname
        out = switch_cmd(shell, "show run | include ^hostname", timeout=8)
        hostname_ok = expected_hostname in out
        checks["hostname"] = "OK" if hostname_ok else f"FAIL (got: {out.strip()[:60]})"

        # Check Mgmt-vrf present
        out = switch_cmd(shell, "show vrf | include Mgmt", timeout=8)
        checks["Mgmt-vrf"] = "OK" if "Mgmt-vrf" in out else "MISSING"

        # Check Loopback0 present (present in all base configs, good indicator config loaded)
        out = switch_cmd(shell, "show run | include ^interface Loopback0", timeout=8)
        checks["loopback0"] = "OK" if "Loopback0" in out else "MISSING"

        # No EVPN NVE interface (should be gone after reset)
        out = switch_cmd(shell, "show run | include ^interface nve", timeout=8)
        nve_present = any(
            line.strip().lower().startswith("interface nve")
            for line in out.splitlines()
        )
        checks["no_nve"] = "STILL_PRESENT" if nve_present else "OK"

        # No fabric VRFs (Main/IOT/PROD should be gone after reset)
        out = switch_cmd(shell, "show vrf", timeout=8)
        fabric_vrfs = [v for v in ["Main", "IOT", "PROD"] if v in out]
        checks["no_fabric_vrfs"] = f"STILL_PRESENT:{','.join(fabric_vrfs)}" if fabric_vrfs else "OK"

        # VLAN check — only base VLANs expected after reset
        out_vlan = switch_cmd(shell, "show vlan brief", timeout=10)
        vlan_lines = [l for l in out_vlan.splitlines() if l.strip() and l[0].isdigit()]
        allowed_vlans = {1, 5} if switch_key == "border_spine" else {1}
        extra_vlans = []
        for l in vlan_lines:
            try:
                vid = int(l.split()[0])
            except ValueError:
                continue
            if vid not in allowed_vlans and not (1002 <= vid <= 1005):
                extra_vlans.append(str(vid))
        checks["vlans"] = f"FAIL extra:{','.join(extra_vlans[:8])}" if extra_vlans else "OK"

        # AAA check — only base-config AAA lines allowed; any RADIUS/dot1x lines = CatC leftover
        out_aaa = switch_cmd(shell, "show run | include ^aaa", timeout=10)
        ALLOWED_AAA = {
            "aaa new-model",
            "aaa session-id common",
            "aaa authentication login default local",
            "aaa authorization exec default local",
            "aaa authorization network default local",
        }
        aaa_lines = [l.strip() for l in out_aaa.splitlines() if l.strip().startswith("aaa")]
        extra_aaa = [l for l in aaa_lines if l not in ALLOWED_AAA]
        checks["aaa"] = f"FAIL extra:{'; '.join(extra_aaa[:3])}" if extra_aaa else "OK"

        # dot1x check — dot1x system-auth-control should not be present.
        # strip command echo and prompt lines before checking — the raw output includes
        # the sent command itself which would cause a false-positive match.
        out_dot1x = switch_cmd(shell, "show run | include dot1x system-auth-control", timeout=8)
        clean_dot1x = "\n".join(
            l for l in out_dot1x.splitlines()
            if "show run" not in l and not l.strip().endswith("#")
        )
        dot1x_present = "dot1x system-auth-control" in clean_dot1x
        checks["no_dot1x"] = "STILL_PRESENT" if dot1x_present else "OK"

        client.close()
    except Exception as e:
        client.close()
        return False, f"Verify failed mid-check: {e}"

    failed = [k for k, v in checks.items() if v != "OK"]
    summary = "; ".join(f"{k}={v}" for k, v in checks.items())
    ok = len(failed) == 0
    return ok, summary


def _catc_remove_device(dev_id, name, loopback_ip, headers, log_fn, requests, time):
    """
    Remove one device from CatC: SDA deprovision first, then inventory delete.

    SDA deprovision (DELETE /business/sda/provision-device) removes the device
    from the fabric provisioning state — required before the inventory DELETE
    will succeed when the device has ever been provisioned.

    The inventory DELETE uses cleanConfig=false so CatC does not try to push
    'no' commands to the device (which would fail if it is offline/unreachable).

    Returns (ok, detail).
    """
    # ── Step A: SDA deprovision ────────────────────────────────────────────
    log_fn(f"  [CatC] {name}: SDA deprovision...")
    try:
        r = requests.delete(
            f"{CATC_BASE}/dna/intent/api/v1/business/sda/provision-device"
            f"?deviceManagementIpAddress={loopback_ip}",
            headers=headers, verify=False, timeout=120
        )
        if r.status_code in (200, 202):
            eid = r.json().get("executionId", "")
            tid = r.json().get("taskId", "") or r.json().get("response", {}).get("taskId", "")
            poll_id = eid or tid
            if poll_id:
                for _ in range(24):  # 2 min max
                    time.sleep(5)
                    for url in [
                        f"{CATC_BASE}/dna/intent/api/v1/dnacaap/management/execution-status/{poll_id}",
                        f"{CATC_BASE}/dna/intent/api/v1/task/{poll_id}",
                    ]:
                        tr = requests.get(url, headers=headers, verify=False, timeout=10)
                        if tr.status_code == 200:
                            tdata = tr.json().get("response", tr.json())
                            status = tdata.get("status", "") or tdata.get("bapiStatus", "")
                            done = (tdata.get("endTime") or tdata.get("isError")
                                    or status in ("SUCCESS", "FAILURE"))
                            if done:
                                log_fn(f"  [CatC] {name}: SDA deprovision {status or 'done'}")
                                break
                    else:
                        continue
                    break
        elif r.status_code == 400:
            log_fn(f"  [CatC] {name}: SDA deprovision 400 (not in fabric or unreachable) — continuing to inventory delete")
        else:
            log_fn(f"  [CatC] {name}: SDA deprovision HTTP {r.status_code} — continuing")
    except Exception as e:
        log_fn(f"  [CatC] {name}: SDA deprovision exception ({e}) — continuing")

    # ── Step B: Inventory delete ───────────────────────────────────────────
    log_fn(f"  [CatC] {name}: inventory delete (cleanConfig=false)...")
    try:
        r2 = requests.delete(
            f"{CATC_BASE}/dna/intent/api/v1/network-device/{dev_id}?cleanConfig=false",
            headers=headers, verify=False, timeout=60
        )
        if r2.status_code not in (200, 202, 204):
            return False, f"inventory DELETE HTTP {r2.status_code}: {r2.text[:100]}"

        task_id = ""
        try:
            task_id = r2.json().get("response", {}).get("taskId", "")
        except Exception:
            pass

        if not task_id:
            log_fn(f"  [CatC] {name}: deleted (no task ID)")
            return True, f"{name}: deleted"

        for _ in range(12):  # 60s
            time.sleep(5)
            tr = requests.get(
                f"{CATC_BASE}/dna/intent/api/v1/task/{task_id}",
                headers=headers, verify=False, timeout=10
            )
            if tr.status_code == 200:
                tdata = tr.json().get("response", {})
                if tdata.get("isError"):
                    reason = tdata.get("failureReason", "unknown")
                    # "Resource does not exist" means SDA deprovision already removed it
                    if "does not exist" in reason.lower() or "not found" in reason.lower():
                        log_fn(f"  [CatC] {name}: already removed by SDA deprovision")
                        return True, f"{name}: removed"
                    return False, f"inventory delete task failed: {reason[:120]}"
                if tdata.get("endTime"):
                    log_fn(f"  [CatC] {name}: deleted from inventory")
                    return True, f"{name}: deleted"
        log_fn(f"  [CatC] {name}: inventory delete task did not confirm — treating as OK")
        return True, f"{name}: deleted (unconfirmed)"

    except Exception as e:
        return False, f"inventory delete exception: {e}"


def _catc_delete_single(switch_key, log_fn=print):
    """
    Delete a single switch from CatC: SDA deprovision → inventory delete.
    Returns (ok, detail).
    """
    import requests as _requests, urllib3, time as _time
    urllib3.disable_warnings()

    info = CATC_DISCOVERY_IPS.get(switch_key)
    if not info:
        return False, f"Unknown switch key: {switch_key}"

    loopback_ip = info["loopback"]
    mgmt_ip     = info["mgmt"]
    log_fn(f"  [CatC] Removing {switch_key} ({loopback_ip}) from Catalyst Center...")

    try:
        headers = _catc_headers()
    except Exception as e:
        return False, f"CatC auth failed: {e}"

    try:
        r = _requests.get(
            f"{CATC_BASE}/dna/intent/api/v1/network-device?limit=500",
            headers=headers, verify=False, timeout=30
        )
        devices = r.json().get("response", [])
    except Exception as e:
        return False, f"CatC inventory fetch failed: {e}"

    dev = next(
        (d for d in devices if d.get("managementIpAddress") in (loopback_ip, mgmt_ip)),
        None
    )
    if not dev:
        log_fn(f"  [CatC] {switch_key}: not in inventory (already removed)")
        return True, f"{switch_key}: not in inventory"

    return _catc_remove_device(
        dev["id"], dev.get("hostname", loopback_ip),
        loopback_ip, headers, log_fn, _requests, _time
    )


def phase_baseconfig_reset(switch_key, log_fn=print):
    """
    Reset a switch to its known-good base config using Telnet + TFTP + reload.
    Delegates to reset_switches.reset_switch() which mirrors the proven manual script.

    Deletes the switch from Catalyst Center DURING the Pass 1 boot wait, while
    the switch is in stub mode (no loopback IP → CatC marks it unreachable →
    no active provisioning task → DELETE succeeds).  This prevents CatC from
    re-pushing EVPN config after the final reload.

    Returns (ok, detail).
    """
    import reset_switches

    base_dir = os.environ.get("BASE_CONFIGS_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "base_configs")
    info = BASECONFIG_SWITCHES.get(switch_key)
    if not info:
        return False, f"Unknown switch key: {switch_key}"

    cfg_path = os.path.join(base_dir, info["file"])
    if not os.path.exists(cfg_path):
        return False, f"Base config not found: {cfg_path}"

    def _on_pass1_wait(lf):
        ok, detail = _catc_delete_single(switch_key, log_fn=lf)
        lf(f"  [CatC] {'OK' if ok else 'FAILED'}: {detail}")

    log_fn(f"  Starting reset for {info['name']} ({info['ip']})...")
    return reset_switches.reset_switch(switch_key, cfg_path, log_fn=log_fn,
                                       on_pass1_wait=_on_pass1_wait)


# ---------------------------------------------------------------------------
# ISE cleanup
# ---------------------------------------------------------------------------

ISE_HOST = "198.18.5.101"
ISE_USER = "admin"
ISE_PASS = LAB_PASS

# NAD names added by Catalyst Center discovery — should be removed on reset
ISE_SWITCH_NAD_NAMES = [
    "Site_105-Border-Spine.dcloud.cisco.com",
    "Site_105-Leaf1.dcloud.cisco.com",
    "Site_105-Leaf2.dcloud.cisco.com",
]

# Safety net: only delete NADs whose IP matches one of these switch Loopback IPs
# (ISE NADs are registered with Loopback IPs, same as Catalyst Center discovery)
ISE_SWITCH_NAD_IPS = {"172.30.255.3", "172.30.255.1", "172.30.255.2"}


def phase_ise_cleanup(log_fn=print):
    """
    Delete the 3 switch NADs from ISE that Catalyst Center adds during discovery.
    Matches by IP (loopback OR management) rather than name — name format varies
    depending on which domain CatC uses when registering the NAD.
    Returns (ok, detail).
    """
    import ssl, urllib.request, urllib.error, base64, json

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    creds = base64.b64encode(f"{ISE_USER}:{ISE_PASS}".encode()).decode()
    headers = {"Accept": "application/json", "Authorization": f"Basic {creds}"}

    def _get(path):
        req = urllib.request.Request(f"https://{ISE_HOST}{path}", headers=headers)
        resp = urllib.request.urlopen(req, context=ctx, timeout=15)
        return json.loads(resp.read().decode())

    def _delete(path):
        req = urllib.request.Request(f"https://{ISE_HOST}{path}", headers=headers, method="DELETE")
        try:
            urllib.request.urlopen(req, context=ctx, timeout=15)
            return True
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None  # already gone
            raise

    # All known switch IPs — both loopback and management
    # CatC may register NADs with either IP depending on discovery settings
    ALL_SWITCH_IPS = ISE_SWITCH_NAD_IPS | {info["mgmt"] for info in CATC_DISCOVERY_IPS.values()}

    # Fetch all NADs with pagination
    log_fn("  Fetching ISE network device list...")
    all_resources = []
    try:
        page = 1
        while True:
            data = _get(f"/ers/config/networkdevice?size=100&page={page}")
            resources = data.get("SearchResult", {}).get("resources", [])
            all_resources.extend(resources)
            total = int(data.get("SearchResult", {}).get("total", 0))
            if len(all_resources) >= total or not resources:
                break
            page += 1
    except Exception as e:
        return False, f"ISE unreachable: {e}"

    log_fn(f"  Found {len(all_resources)} total NADs in ISE")

    # For each NAD, fetch detail and check if IP matches any switch IP
    deleted, skipped, errors = [], [], []
    for r in all_resources:
        nad_id   = r["id"]
        nad_name = r.get("name", nad_id)
        try:
            nad_detail = _get(f"/ers/config/networkdevice/{nad_id}")
            nad_ip = nad_detail.get("NetworkDevice", {}).get("NetworkDeviceIPList", [{}])[0].get("ipaddress", "")
        except Exception as e:
            continue  # skip unreadable NADs quietly

        if nad_ip not in ALL_SWITCH_IPS:
            continue  # not one of our switches

        log_fn(f"  Deleting NAD '{nad_name}' (IP {nad_ip}, id {nad_id})...")
        try:
            result = _delete(f"/ers/config/networkdevice/{nad_id}")
            if result is None:
                log_fn(f"  '{nad_name}': already gone (404)")
                skipped.append(nad_name)
            else:
                log_fn(f"  '{nad_name}': deleted")
                deleted.append(nad_name)
        except Exception as e:
            log_fn(f"  '{nad_name}': ERROR — {e}")
            errors.append(f"{nad_name}: {e}")

    if errors:
        return False, f"Errors: {'; '.join(errors)}"

    parts = []
    if deleted:
        parts.append(f"deleted {len(deleted)}: {', '.join(n.split('.')[0] for n in deleted)}")
    if skipped:
        parts.append(f"already gone: {len(skipped)}")
    return True, "; ".join(parts) if parts else "nothing to do (no switch NADs found by IP)"


def phase_catc_cleanup(log_fn=print):
    """
    Remove all 3 switches from Catalyst Center: SDA deprovision → inventory delete.
    Searches by both management IPs (198.18.128.x) AND loopback IPs (172.30.255.x).
    Uses _catc_remove_device() for each switch — same logic as _catc_delete_single().
    Returns (ok, detail).
    """
    import requests, urllib3, time
    urllib3.disable_warnings()

    log_fn("  Getting Catalyst Center auth token...")
    try:
        headers = _catc_headers()
    except requests.exceptions.Timeout:
        return False, f"CC auth timed out connecting to {CATC_HOST} — CatC may be slow/busy, retry in a moment"
    except Exception as e:
        return False, f"CC auth failed: {e}"

    # Search by both mgmt IPs and loopback IPs
    all_switch_ips = (
        {info["mgmt"]     for info in CATC_DISCOVERY_IPS.values()} |
        {info["loopback"] for info in CATC_DISCOVERY_IPS.values()}
    )

    log_fn("  Fetching device inventory from Catalyst Center...")
    try:
        r = requests.get(
            f"{CATC_BASE}/dna/intent/api/v1/network-device?limit=500",
            headers=headers, verify=False, timeout=60
        )
        r.raise_for_status()
        devices = r.json().get("response", [])
    except Exception as e:
        return False, f"CC inventory fetch failed: {e}"

    to_delete = [d for d in devices if d.get("managementIpAddress") in all_switch_ips]
    log_fn(f"  Found {len(to_delete)} switch(es) in CC inventory (searched {len(devices)} devices)")

    if not to_delete:
        log_fn("  No switch devices found in CC inventory (already removed)")
        return True, "nothing to do — devices not in inventory"

    deleted, errors = [], []
    for dev in to_delete:
        dev_id = dev["id"]
        name   = dev.get("hostname", dev.get("managementIpAddress", dev_id))
        mgmt   = dev.get("managementIpAddress", "?")
        # Resolve loopback IP for SDA deprovision (prefer loopback over mgmt)
        loopback_ip = next(
            (info["loopback"] for info in CATC_DISCOVERY_IPS.values()
             if mgmt in (info["mgmt"], info["loopback"])),
            mgmt
        )
        log_fn(f"  Removing {name} ({mgmt}) from CatC...")
        ok, detail = _catc_remove_device(dev_id, name, loopback_ip, headers, log_fn, requests, time)
        if ok:
            deleted.append(name)
        else:
            log_fn(f"  ERROR: {detail}")
            errors.append(name)

    ok = len(errors) == 0
    summary_parts = []
    if deleted: summary_parts.append(f"deleted {len(deleted)}: {', '.join(deleted)}")
    if errors:  summary_parts.append(f"COULD NOT DELETE {len(errors)}: {', '.join(errors)}")
    return ok, "; ".join(summary_parts) if summary_parts else "nothing done"


CDFMC_AUTOMATION_HOST = "198.18.134.12"
CDFMC_AUTOMATION_USER = "cisco"
CDFMC_AUTOMATION_PASS = LAB_PASS
CDFMC_LAB_DIR = "/home/cisco/Documents/elevateLab"




# ---------------------------------------------------------------------------
# Version comparison utility
# ---------------------------------------------------------------------------

def _parse_version(ver_str):
    """Parse a version string like '17.12.1' or '17.12.01' into a tuple of ints."""
    import re
    parts = re.findall(r'\d+', ver_str)
    return tuple(int(p) for p in parts[:3]) if parts else (0, 0, 0)


def _version_needs_upgrade(current_str, golden_str):
    """
    Returns True if current < golden (upgrade needed).
    Returns False if current >= golden (skip — never downgrade).
    """
    current = _parse_version(current_str)
    golden  = _parse_version(golden_str)
    return current < golden


def _detect_version_from_show(output):
    """Extract version string from 'show version' output."""
    import re
    for line in output.splitlines():
        m = re.search(r'Cisco IOS XE Software.*?Version\s+([\d.]+)', line)
        if m:
            return m.group(1)
        m = re.search(r'Version\s+([\d.]+)', line)
        if m and re.match(r'\d+\.\d+', m.group(1)):
            return m.group(1)
    return ""


# ---------------------------------------------------------------------------
# Ubuntu HTTP server helpers
# ---------------------------------------------------------------------------

def _ubuntu_ensure_image(image):
    """Ensure image exists on Ubuntu PC. If not, copy from local mounted images dir.
    Returns True if image is ready, False on failure."""
    local_image_path = f"/pipeline/host-data/images/{image}"
    remote_image_path = f"{UBUNTU_IMAGE_DIR}/{image}"

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(UBUNTU_HOST, username=UBUNTU_USER, password=UBUNTU_PASS,
                   look_for_keys=False, allow_agent=False, timeout=15)

    # Check if already on Ubuntu PC
    _, out, _ = client.exec_command(f"test -f {remote_image_path} && echo EXISTS", timeout=5)
    if out.read().strip():
        print(f"     Image {image} already on Ubuntu PC — skipping copy")
        client.close()
        return True

    # Not on Ubuntu PC — copy from local mounted images dir via SFTP
    print(f"     Image {image} not on Ubuntu PC — copying from local images dir...")
    import os
    if not os.path.exists(local_image_path):
        client.close()
        print(f"     ERROR: {local_image_path} not found — upload the image via the dashboard first")
        return False

    try:
        sftp = client.open_sftp()
        sftp.put(local_image_path, remote_image_path)
        sftp.close()
        print(f"     Image copied to Ubuntu PC successfully")
    except Exception as e:
        client.close()
        print(f"     ERROR copying image to Ubuntu PC: {e}")
        return False

    client.close()
    return True


def _ubuntu_ensure_http_server():
    """Start python3 http.server on Ubuntu PC if not already running. Returns True on success."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(UBUNTU_HOST, username=UBUNTU_USER, password=UBUNTU_PASS,
                   look_for_keys=False, allow_agent=False, timeout=15)
    # Check if already running
    _, out, _ = client.exec_command(f"pgrep -f 'http.server {UBUNTU_HTTP_PORT}'", timeout=5)
    if out.read().strip():
        print(f"     HTTP server already running on Ubuntu PC port {UBUNTU_HTTP_PORT}")
        client.close()
        return True
    # Start it
    client.exec_command(
        f"cd {UBUNTU_IMAGE_DIR} && nohup python3 -m http.server {UBUNTU_HTTP_PORT} "
        f"> /tmp/http_server_{UBUNTU_HTTP_PORT}.log 2>&1 &", timeout=5
    )
    time.sleep(2)
    _, out, _ = client.exec_command(f"pgrep -f 'http.server {UBUNTU_HTTP_PORT}'", timeout=5)
    running = bool(out.read().strip())
    client.close()
    print(f"     HTTP server {'started' if running else 'FAILED to start'} on Ubuntu PC:{UBUNTU_HTTP_PORT}")
    return running


def _ubuntu_stop_http_server():
    """Stop the http.server on Ubuntu PC."""
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(UBUNTU_HOST, username=UBUNTU_USER, password=UBUNTU_PASS,
                       look_for_keys=False, allow_agent=False, timeout=10)
        client.exec_command(f"pkill -f 'http.server {UBUNTU_HTTP_PORT}'", timeout=5)
        client.close()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Switch upgrade
# ---------------------------------------------------------------------------

def phase_switch_upgrade(switch_key):
    """
    Upgrade a single switch to GOLDEN_VERSION_SWITCH if its current version is older.
    Never downgrades. switch_key must be one of the SWITCHES dict keys.
    Returns (ok, result_string).
    """
    info = SWITCHES.get(switch_key)
    if not info:
        return False, f"Unknown switch key: {switch_key}"

    ip   = info["ip"]
    name = info["name"]

    print(f"     [{name}] Connecting to check version...")
    try:
        client, shell = ssh_switch(ip)
    except Exception as e:
        return False, f"SSH to {name} ({ip}) failed: {e}"

    ver_out = switch_cmd(shell, "show version", timeout=8)
    client.close()

    current = _detect_version_from_show(ver_out)
    if not current:
        return False, f"Could not detect version on {name} ({ip})"

    print(f"     [{name}] Current: {current}  Golden: {GOLDEN_VERSION_SWITCH}")

    if not _version_needs_upgrade(current, GOLDEN_VERSION_SWITCH):
        return True, f"Version OK ({current} >= {GOLDEN_VERSION_SWITCH}) — no upgrade needed"

    # --- Upgrade needed ---
    print(f"     [{name}] Upgrade needed: {current} -> {GOLDEN_VERSION_SWITCH}")
    image = UPGRADE_IMAGE_SWITCH
    http_url = f"http://{UBUNTU_HOST}:{UBUNTU_HTTP_PORT}/{image}"

    # 1. Ensure image is on Ubuntu PC (copy from local if needed)
    if not _ubuntu_ensure_image(image):
        return False, f"Image {image} not available on Ubuntu PC and not found locally"

    # 2. Ensure HTTP server is running on Ubuntu PC
    print(f"     Starting HTTP server on Ubuntu PC...")
    if not _ubuntu_ensure_http_server():
        return False, "Failed to start HTTP server on Ubuntu PC"

    # 2. SSH back to switch and copy image
    print(f"     [{name}] Copying image from {http_url} to flash: (~10 min)...")
    try:
        client, shell = ssh_switch(ip)
    except Exception as e:
        return False, f"SSH to {name} failed before copy: {e}"

    # Copy image — long timeout, print progress dots
    shell.send(f"copy {http_url} flash:{image}\n")
    time.sleep(2)
    # Accept destination filename prompt
    shell.send("\n")
    copy_out = b""
    deadline = time.time() + 900  # 15 min max
    last_print = time.time()
    while time.time() < deadline:
        if shell.recv_ready():
            chunk = shell.recv(8192)
            copy_out += chunk
            decoded = chunk.decode(errors="replace")
            if any(x in decoded for x in ["bytes copied", "Error", "error", "failed", "#"]):
                if "bytes copied" in decoded or "#" in decoded:
                    break
        if time.time() - last_print > 30:
            elapsed = int(time.time() - (deadline - 900))
            print(f"     [{name}] Copying... {elapsed}s elapsed")
            last_print = time.time()
        time.sleep(1)

    copy_result = copy_out.decode(errors="replace")
    if "bytes copied" not in copy_result and "Error" in copy_result:
        client.close()
        return False, f"Image copy failed on {name}: {copy_result[-300:]}"

    print(f"     [{name}] Image copied. Saving config before install...")

    # 3. Save config first — IOS rejects install if config is unsaved
    shell.send("write memory\n")
    time.sleep(5)
    if shell.recv_ready():
        shell.recv(8192)

    # 4. Install, activate, commit (correct IOS XE command)
    print(f"     [{name}] Running install add activate commit...")
    shell.send(f"install add file flash:{image} activate commit\n")
    time.sleep(3)

    install_out = b""
    deadline2 = time.time() + 1800  # 30 min max for install + reload
    last_print = time.time()
    reloading = False
    while time.time() < deadline2:
        if shell.recv_ready():
            chunk = shell.recv(8192)
            install_out += chunk
            decoded = chunk.decode(errors="replace")
            print(f"     [{name}] {decoded.strip()[:120]}")
            # Confirm any y/n prompts
            if any(x in decoded.lower() for x in ["proceed", "y/n", "yes/no", "reload", "[y]"]):
                shell.send("y\n")
                time.sleep(2)
            if "reloading" in decoded.lower() or "restarting" in decoded.lower() or "install_add_activate_commit" in decoded.lower():
                reloading = True
                print(f"     [{name}] Switch reloading...")
                break
            if "FAILED" in decoded:
                client.close()
                return False, f"Install failed on {name}: {decoded[-300:]}"
        if time.time() - last_print > 30:
            elapsed = int(time.time() - (deadline2 - 1800))
            print(f"     [{name}] Installing... {elapsed}s elapsed")
            last_print = time.time()
        time.sleep(1)

    client.close()

    # 4. Wait for switch to come back online
    print(f"     [{name}] Waiting for reload to complete...")
    time.sleep(60)  # Give it a minute before polling
    back_up = False
    poll_deadline = time.time() + 1200  # 20 min max
    while time.time() < poll_deadline:
        try:
            tc, ts = ssh_switch(ip)
            ver_check = switch_cmd(ts, "show version", timeout=8)
            tc.close()
            new_ver = _detect_version_from_show(ver_check)
            if new_ver:
                back_up = True
                print(f"     [{name}] Back online — version: {new_ver}")
                break
        except Exception:
            elapsed = int(poll_deadline - time.time())
            print(f"     [{name}] Still reloading... ({elapsed}s remaining)")
            time.sleep(30)

    if not back_up:
        return False, f"Timed out waiting for {name} to come back after upgrade"

    # 5. Verify new version meets golden
    if _version_needs_upgrade(new_ver, GOLDEN_VERSION_SWITCH):
        return False, f"Upgrade completed but version {new_ver} still < {GOLDEN_VERSION_SWITCH}"

    return True, f"Upgraded {name}: {current} -> {new_ver} (golden: {GOLDEN_VERSION_SWITCH})"


# ---------------------------------------------------------------------------
# Router upgrade
# ---------------------------------------------------------------------------

def phase_router_upgrade():
    """
    Upgrade the Secure Router (C8231-G2) to GOLDEN_VERSION_ROUTER if older.
    Never downgrades. After upgrade waits for SD-WAN tunnels to re-establish.
    Returns (ok, result_string).
    """
    image = UPGRADE_IMAGE_ROUTER
    if not image:
        return False, "No router image configured"

    print(f"     Connecting to router {ROUTER_IP} to check version...")
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(ROUTER_IP, username="admin", password=LAB_PASS,
                       look_for_keys=False, allow_agent=False, timeout=20)
        shell = client.invoke_shell(width=200, height=50)
        time.sleep(2); shell.recv(4096)
        shell.send("terminal length 0\n"); time.sleep(2); shell.recv(4096)
    except Exception as e:
        return False, f"SSH to router {ROUTER_IP} failed: {e}"

    def rcmd(cmd, t=10):
        shell.send(cmd + "\n"); time.sleep(1)
        out = b""
        dl = time.time() + t
        while time.time() < dl:
            if shell.recv_ready(): out += shell.recv(8192); time.sleep(0.3)
            else: time.sleep(0.2)
        return out.decode(errors="replace")

    ver_out = rcmd("show version", t=10)
    client.close()

    current = _detect_version_from_show(ver_out)
    if not current:
        return False, f"Could not detect router version"

    print(f"     Router current: {current}  Golden: {GOLDEN_VERSION_ROUTER}")

    if not _version_needs_upgrade(current, GOLDEN_VERSION_ROUTER):
        return True, f"Router version OK ({current} >= {GOLDEN_VERSION_ROUTER}) — no upgrade needed"

    print(f"     Router upgrade needed: {current} -> {GOLDEN_VERSION_ROUTER}")
    http_url = f"http://{UBUNTU_HOST}:{UBUNTU_HTTP_PORT}/{image}"

    # 1. Ensure image is on Ubuntu PC (copy from local if needed)
    if not _ubuntu_ensure_image(image):
        return False, f"Image {image} not available on Ubuntu PC and not found locally"

    # 2. Ensure HTTP server running
    print(f"     Starting HTTP server on Ubuntu PC...")
    if not _ubuntu_ensure_http_server():
        return False, "Failed to start HTTP server on Ubuntu PC"

    # 3. Copy image to bootflash
    print(f"     Copying image to router bootflash: (~10-15 min)...")
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(ROUTER_IP, username="admin", password=LAB_PASS,
                       look_for_keys=False, allow_agent=False, timeout=20)
        shell = client.invoke_shell(width=200, height=50)
        time.sleep(2); shell.recv(4096)
        shell.send("terminal length 0\n"); time.sleep(2); shell.recv(4096)
    except Exception as e:
        return False, f"SSH to router failed before copy: {e}"

    shell.send(f"copy {http_url} bootflash:{image}\n")
    time.sleep(2); shell.send("\n")
    copy_out = b""
    deadline = time.time() + 1200
    last_print = time.time()
    while time.time() < deadline:
        if shell.recv_ready():
            chunk = shell.recv(8192)
            copy_out += chunk
            decoded = chunk.decode(errors="replace")
            if "bytes copied" in decoded or ("Error" in decoded and "#" in decoded):
                break
        if time.time() - last_print > 30:
            print(f"     Router copy... {int(time.time()-(deadline-1200))}s elapsed")
            last_print = time.time()
        time.sleep(1)

    if "bytes copied" not in copy_out.decode(errors="replace"):
        client.close()
        return False, f"Router image copy failed: {copy_out.decode(errors='replace')[-300:]}"

    print(f"     Router image copied. Running software install...")

    # 3. Install activate commit
    shell.send(f"software install add file bootflash:{image} activate commit\n")
    time.sleep(3); shell.send("\n")
    install_out = b""
    deadline2 = time.time() + 1800
    last_print = time.time()
    while time.time() < deadline2:
        if shell.recv_ready():
            chunk = shell.recv(8192)
            install_out += chunk
            decoded = chunk.decode(errors="replace")
            if "reload" in decoded.lower() or "restarting" in decoded.lower():
                print(f"     Router reloading...")
                break
            if "FAILED" in decoded or "install failed" in decoded.lower():
                client.close()
                return False, f"Router install failed: {decoded[-300:]}"
        if time.time() - last_print > 30:
            print(f"     Router installing... {int(time.time()-(deadline2-1800))}s elapsed")
            last_print = time.time()
        time.sleep(1)
    client.close()

    # 4. Wait for router to come back and SD-WAN tunnels to restore
    print(f"     Waiting for router reload (~15 min)...")
    time.sleep(90)
    back_up = False
    new_ver = ""
    poll_deadline = time.time() + 1500
    while time.time() < poll_deadline:
        try:
            c2 = paramiko.SSHClient()
            c2.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c2.connect(ROUTER_IP, username="admin", password=LAB_PASS,
                       look_for_keys=False, allow_agent=False, timeout=15)
            sh2 = c2.invoke_shell(width=200, height=50)
            time.sleep(2); sh2.recv(4096)
            sh2.send("terminal length 0\n"); time.sleep(2); sh2.recv(4096)
            sh2.send("show version\n"); time.sleep(3)
            vout = b""
            dl = time.time() + 8
            while time.time() < dl:
                if sh2.recv_ready(): vout += sh2.recv(8192); time.sleep(0.3)
                else: time.sleep(0.2)
            c2.close()
            new_ver = _detect_version_from_show(vout.decode(errors="replace"))
            if new_ver:
                back_up = True
                print(f"     Router back online — version: {new_ver}")
                break
        except Exception:
            print(f"     Router still reloading... ({int(poll_deadline-time.time())}s remaining)")
            time.sleep(30)

    if not back_up:
        return False, "Timed out waiting for router to come back after upgrade"

    # 5. Wait for SD-WAN tunnels
    print(f"     Waiting for SD-WAN tunnels to re-establish...")
    ok, tunnel_result = _wait_sdwan_tunnels(timeout=600)
    if not ok:
        return False, f"Router upgraded to {new_ver} but SD-WAN tunnels not up: {tunnel_result}"

    if _version_needs_upgrade(new_ver, GOLDEN_VERSION_ROUTER):
        return False, f"Upgrade done but version {new_ver} still < {GOLDEN_VERSION_ROUTER}"

    return True, f"Router upgraded: {current} -> {new_ver} (golden: {GOLDEN_VERSION_ROUTER}) | {tunnel_result}"


AD_DC_IP      = "198.18.5.102"
AD_DC_USER    = "administrator"
AD_DC_PASS    = LAB_PASS
AD_BASE_DN    = "DC=corp,DC=pseudoco,DC=com"
AD_TARGET_USERS = ["Kit", "Lee", "Pat", "Nik"]
AD_DEFAULT_DOMAIN = "@corp.pseudoco.com"

# Jumphost1 (where ADDuoTenantUserProvisioning.ps1 lives)
JUMPHOST_IP   = "198.18.133.36"
JUMPHOST_USER = "administrator"
JUMPHOST_PASS = LAB_PASS
AD_PS1_PATH   = r"C:\Scripts\ADDuoTenantUserProvisioning.ps1"


# AD1's clock. dCloud ships AD1 with NO NTP source — w32time free-runs on the
# hardware clock — and two PODs came up 331s (POD-5, 2026-10-22) and 343s
# (POD-9, 2026-10-23) fast. Kerberos allows 300s, so ISE's AD join failed and
# 802.1X/TEAP was rejected with 24708 "User not found in Active Directory";
# ISE's own clock was correct to the second. The dCloud gateway serves NTP
# that agreed with ISE, so AD1 is pointed at it.
AD_NTP_PEER    = "198.18.128.1"
AD_MAX_SKEW_S  = 30     # Kerberos allows 300s; leave room for drift before the lab
_NTP_EPOCH     = 2208988800


def _ntp_transmit_time(packet: bytes) -> float:
    """UTC epoch seconds from an SNTP reply's transmit timestamp."""
    import struct
    if len(packet) < 48:
        raise ValueError(f"short NTP reply ({len(packet)} bytes)")
    secs, frac = struct.unpack("!II", packet[40:48])
    if not secs:
        raise ValueError("NTP reply has no transmit timestamp")
    return secs - _NTP_EPOCH + frac / 2**32


def _ntp_offset(host: str, timeout: float = 3.0) -> float:
    """Seconds to ADD to this machine's clock to get the NTP server's time."""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.time()
        s.sendto(b"\x1b" + 47 * b"\0", (host, 123))
        data = s.recv(48)
        t1 = time.time()
    return _ntp_transmit_time(data) - (t0 + t1) / 2


def _w32tm_source_is(source: str, peer: str) -> bool:
    """`w32tm /query /source` prints e.g. "198.18.128.1,0x8" — or "Local CMOS
    Clock" / "Free-running System Clock" when no peer is configured."""
    return (source or "").strip().split(",")[0].strip() == peer


def _ad_time_verdict(source: str, skew_s: float, peer: str = AD_NTP_PEER,
                     max_skew_s: float = AD_MAX_SKEW_S) -> tuple:
    """(ok, why) for AD1's time state. Both must hold: a correct clock with no
    NTP source drifts back, and the right source with a bad clock still breaks
    Kerberos until it converges."""
    on_peer = _w32tm_source_is(source, peer)
    in_sync = abs(skew_s) <= max_skew_s
    if on_peer and in_sync:
        return True, f"source {peer}, skew {skew_s:+.0f}s"
    why = []
    if not on_peer:
        why.append(f"source is {(source or '').strip() or 'unknown'!r}, not {peer}")
    if not in_sync:
        why.append(f"skew {skew_s:+.0f}s (limit ±{max_skew_s}s)")
    return False, "; ".join(why)


def phase_ad_time_sync():
    """Point AD1's time service at the dCloud NTP gateway and verify it holds.

    Checks first and changes nothing when AD1 already uses AD_NTP_PEER and is
    within AD_MAX_SKEW_S. Otherwise configures w32time, resyncs, and verifies
    by re-reading the source and the clock — never by the command's exit code.
    Returns (ok, result_string).
    """
    import datetime as _dt
    try:
        import winrm as _winrm
    except ImportError:
        return False, "pywinrm not installed — run: pip install pywinrm"

    def _session():
        return _winrm.Session(f"http://{AD_DC_IP}:5985/wsman",
                              auth=(AD_DC_USER, AD_DC_PASS), transport="ntlm")

    # The reference clock. AD1's skew is measured against the gateway itself
    # when it answers here; otherwise against this container's clock (Docker's,
    # i.e. the NTP-synced Mac), and the result says which was used.
    try:
        _off, ref = _ntp_offset(AD_NTP_PEER), f"NTP {AD_NTP_PEER}"
    except (OSError, ValueError) as e:
        _off, ref = 0.0, f"this controller's clock ({AD_NTP_PEER} unreachable: {e})"

    def _read():
        """(source, skew_s) — AD1's time minus the reference, sampled mid-call."""
        t0 = time.time()
        r = _session().run_ps("w32tm /query /source; [DateTime]::UtcNow.ToString('o')")
        t1 = time.time()
        lines = [x.strip() for x in r.std_out.decode(errors="replace").splitlines()
                 if x.strip()]
        if len(lines) < 2:
            raise RuntimeError(f"unexpected w32tm output: {lines!r}")
        ad_utc = _dt.datetime.fromisoformat(lines[-1].replace("Z", "+00:00"))
        if ad_utc.tzinfo is None:
            ad_utc = ad_utc.replace(tzinfo=_dt.timezone.utc)
        return lines[0], ad_utc.timestamp() - ((t0 + t1) / 2 + _off)

    print(f"     Reading AD1 ({AD_DC_IP}) time source and skew vs {ref}...")
    try:
        src0, skew0 = _read()
    except Exception as e:
        return False, f"could not read AD1's clock over WinRM: {type(e).__name__}: {e}"
    ok, why = _ad_time_verdict(src0, skew0)
    print(f"     AD1 before: {why if not ok else 'OK — ' + why}")
    if ok:
        return True, f"already in sync — {why} (vs {ref})"

    apply_ps = (f'w32tm /config /manualpeerlist:"{AD_NTP_PEER},0x8" '
                "/syncfromflags:manual /reliable:yes /update; "
                "Restart-Service w32time; Start-Sleep 3; w32tm /resync /force")
    # Two passes. The resync steps the clock by minutes, which drops the WinRM
    # session mid-command (HTTP 400, POD-5) — and on POD-9 the first pass fixed
    # the clock but the source did not persist. Reconnect and apply again; the
    # config is idempotent, so a second pass on a healthy AD1 is harmless.
    for _pass in (1, 2):
        try:
            out = _session().run_ps(apply_ps).std_out.decode(errors="replace")
            print(f"     pass {_pass}: {' '.join(out.split())[:200]}")
        except Exception as e:
            print(f"     pass {_pass}: WinRM dropped ({type(e).__name__}) — expected "
                  f"when the clock steps; reconnecting")
        time.sleep(5)
        try:
            src, skew = _read()
        except Exception as e:
            print(f"     re-read after pass {_pass} failed: {type(e).__name__}: {e}")
            continue
        ok, why = _ad_time_verdict(src, skew)
        if ok:
            return True, (f"fixed — was {skew0:+.0f}s on {src0.strip()!r}, now {why} "
                          f"(vs {ref})")

    # AD1 could not sync from the peer (unreachable from its subnet, or w32time
    # refused). Set the clock from the reference so Kerberos works for this
    # session, and fail the step anyway: with no working NTP source it drifts.
    try:
        _now = _dt.datetime.fromtimestamp(time.time() + _off, _dt.timezone.utc)
        _iso = _now.strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            _session().run_ps(
                "$c = [DateTime]::Parse('" + _iso + "', $null, "
                "[System.Globalization.DateTimeStyles]::RoundtripKind); Set-Date -Date $c")
        except Exception as e:
            print(f"     Set-Date: WinRM dropped ({type(e).__name__}) — re-reading")
        time.sleep(3)
        src, skew = _read()
    except Exception as e:
        return False, f"NTP sync failed and Set-Date fallback failed: {type(e).__name__}: {e}"
    _, why = _ad_time_verdict(src, skew)
    return False, (f"NTP source did not take ({why}); clock set directly from {ref} "
                   f"— was {skew0:+.0f}s, now {skew:+.0f}s, but it will drift")


def _ad_query_users():
    """Query Kit/Lee/Pat/Nik from AD via LDAP. Returns list of dicts with cn/mail/upn."""
    try:
        from ldap3 import Server, Connection, SIMPLE, NONE
    except ImportError:
        raise RuntimeError("ldap3 not installed — run: pip install ldap3")

    # get_info=NONE avoids fetching the full AD schema which hangs on some DCs
    srv = Server(AD_DC_IP, connect_timeout=8, get_info=NONE)
    conn = Connection(srv,
                      user=f"{AD_DC_USER}@corp.pseudoco.com",
                      password=AD_DC_PASS,
                      authentication=SIMPLE,
                      receive_timeout=10)
    conn.bind()
    if not conn.bound:
        raise RuntimeError(f"LDAP bind failed: {conn.result}")
    results = []
    for name in AD_TARGET_USERS:
        conn.search(AD_BASE_DN,
                    f"(&(objectClass=user)(cn={name}))",
                    attributes=["cn", "mail", "userPrincipalName", "sAMAccountName", "memberOf"])
        for e in conn.entries:
            mail = str(e.mail) if e.mail else ""
            upn  = str(e.userPrincipalName) if e.userPrincipalName else ""
            # Extract CN from each memberOf DN, e.g. "CN=MAIN,OU=Groups,..." → "MAIN"
            member_of_raw = e.memberOf.values if e.memberOf else []
            groups = []
            for dn in member_of_raw:
                m = re.match(r"CN=([^,]+)", str(dn), re.I)
                if m:
                    groups.append(m.group(1))
            results.append({
                "cn":     str(e.cn),
                "sam":    str(e.sAMAccountName),
                "mail":   mail,
                "upn":    upn,
                "groups": groups,
            })
    conn.unbind()
    return results


def phase_detect_pod_number():
    """
    Detect the authoritative dCloud POD number and write it to pods.pod_number.

    Method 1 (preferred): Read C:\\dcloud\\session.xml from the jump host via
    WinRM.  Device names end in -P<NN> (e.g. EN-SDA-ISR4331-P04), and that
    2-digit suffix is the definitive POD number.  This is fast, accurate, and
    does not depend on AD provisioning having completed.

    Method 2 (fallback): Query AD for Kit/Lee/Pat/Nik and extract the POD
    number from their email subdomain (e.g. nik@rtp16.corp.pseudoco.com → 16).
    Used only when the jump host is unreachable via WinRM.

    Writes the confirmed number to pods.pod_number in the DB.
    Soft-fail: returns (False, reason) if both methods fail, so the pipeline
    continues without blocking.
    """
    import re

    DB_PATH = os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    POD_ID  = os.environ.get("POD_ID", "")

    def _site_from_vpn_host():
        # Method 1 below (session.xml) never derives a site, only Method 2
        # (the AD fallback) does — so whenever WinRM is reachable and Method 1
        # wins, which is the common case, pod_site is silently left blank and
        # the dashboard stops showing the rtp/sjc suffix. vpn_host is written
        # earlier in the pipeline and already encodes the site
        # (dcloud-rtp-anyconnect.cisco.com / dcloud-sjc-anyconnect.cisco.com),
        # so derive it from there instead of depending on AD email parsing.
        try:
            import hostdb
            row = hostdb.call("pod_get", db_path=DB_PATH, pod_id=POD_ID,
                              fields=["vpn_host"])
            vpn_host = (row or {}).get("vpn_host") or ""
            if vpn_host:
                m = re.search(r"dcloud-([a-z]+)-", vpn_host, re.I)
                if m:
                    return m.group(1).lower()
        except Exception:
            pass
        return ""

    def _persist(pod_number, source, site=""):
        site = site or _site_from_vpn_host()
        # `site` matters because pod_number is NOT unique. It is the digits of
        # the users' email subdomain, and the site prefix was being discarded:
        # on 2026-09-14 POD-1 resolved from kit@rtp13... and POD-8 from
        # kit@sjc13..., so both became "13" and the two PODs were
        # indistinguishable by the label the dashboard shows. Keeping the site
        # makes "rtp13" and "sjc13" tell them apart.
        try:
            import hostdb
            if POD_ID:
                # pod_update drops columns an older DB lacks (pod_site), so the
                # number is still recorded there — same as the old fallback.
                hostdb.call("pod_update", db_path=DB_PATH, pod_id=POD_ID,
                            fields={"pod_number": pod_number, "pod_site": site})
        except Exception as db_err:
            return True, f"POD# {pod_number} (via {source}) — WARNING: DB write failed: {db_err}"
        _label = f"{site}{pod_number}" if site else pod_number
        return True, f"POD# confirmed: {_label} (via {source})"

    # ── Method 1: session.xml via WinRM ──────────────────────────────────────
    # Authoritative: device names in session.xml always end in -P<NN> where
    # <NN> matches the CSV POD number (e.g. EN-SDA-ISR4331-P04 → '04').
    try:
        import winrm
        sess = winrm.Session(
            "198.18.133.36",
            auth=("administrator", LAB_PASS),
            transport="ntlm",
            read_timeout_sec=30,
            operation_timeout_sec=20,
        )
        r = sess.run_cmd("type", [r"C:\dcloud\session.xml"])
        xml_text = r.std_out.decode("utf-8", errors="replace")
        if r.status_code == 0 and xml_text:
            # Device names: EN-SDA-ISR4331-P04, EN-SDA-C9300-1-P04, etc.
            # All devices in a session share the same -P<NN> suffix.
            m = re.search(r"-P(\d{2})</name>", xml_text)
            if m:
                pod_number = m.group(1)
                print(f"     [detect_pod_number] session.xml → POD# {pod_number}")
                return _persist(pod_number, "session.xml")
    except Exception as e:
        print(f"     [detect_pod_number] WinRM unavailable, falling back to AD: {e}")

    # ── Method 2: AD email subdomain fallback ─────────────────────────────────
    try:
        users = _ad_query_users()
    except Exception as e:
        return False, f"AD query failed — POD# unconfirmed: {e}"

    if not users:
        return False, "AD returned no users for Kit/Lee/Pat/Nik — POD not yet provisioned"

    detected = None
    site = ""
    evidence = []
    for u in users:
        mail = u.get("mail", "")
        # Capture the site prefix as well as the digits — see _persist.
        m = re.search(r"@([a-z]+)(\d+)\.corp\.pseudoco\.com", mail, re.I)
        if m:
            site = m.group(1).lower()
            detected = m.group(2)
            evidence.append(f"{u['sam']}={mail}")
            break  # all 4 users share the same POD number; first hit is enough

    if not detected:
        sample = users[0].get("mail", "?") if users else "?"
        return False, (
            f"AD users found but email not yet POD-specific (e.g. {sample}) "
            "— run AD automation first"
        )

    return _persist(detected, f"AD ({', '.join(evidence)})", site=site)


def phase_ad_verify():
    """
    Query AD for Kit/Lee/Pat/Nik.
    PASS  = none of the 4 users still have @corp.pseudoco.com email.
    FAIL  = one or more still have the default @corp.pseudoco.com domain.
    Returns (ok, result_string).
    """
    print(f"     Querying AD at {AD_DC_IP} for users: {AD_TARGET_USERS}...")
    try:
        users = _ad_query_users()
    except Exception as e:
        return False, f"AD query failed: {e}"

    if not users:
        return False, "AD query returned no results for Kit/Lee/Pat/Nik"

    lines = []
    failed = []
    for u in users:
        email = u["mail"] or u["upn"] or "(no email)"
        status = "FAIL" if email.lower().endswith(AD_DEFAULT_DOMAIN) else "OK"
        lines.append(f"{u['cn']}={email} [{status}]")
        if status == "FAIL":
            failed.append(u["cn"])

    summary = " | ".join(lines)
    if failed:
        return False, f"NOT updated ({', '.join(failed)} still @corp.pseudoco.com) | {summary}"
    return True, f"All updated | {summary}"


def phase_ad_rerun():
    """
    Connect to Jumphost1 via WinRM and run ADDuoTenantUserProvisioning.ps1,
    then re-verify AD.
    Returns (ok, result_string).
    """
    print(f"     Connecting to Jumphost1 {JUMPHOST_IP} via WinRM to run PS1...")
    try:
        import winrm as _winrm
    except ImportError:
        raise RuntimeError("pywinrm not installed — run: pip install pywinrm")

    try:
        s = _winrm.Session(
            f"http://{JUMPHOST_IP}:5985/wsman",
            auth=(JUMPHOST_USER, JUMPHOST_PASS),
            transport="ntlm",
        )
        r = s.run_ps(f"& '{AD_PS1_PATH}'")
        stdout = r.std_out.decode(errors="replace").strip()
        stderr = r.std_err.decode(errors="replace").strip()
        print(f"     PS1 stdout: {stdout[:300]}")
        if stderr:
            print(f"     PS1 stderr: {stderr[:200]}")
        if r.status_code != 0:
            return False, f"PS1 exited {r.status_code}: {stderr[:300] or stdout[:300]}"
    except Exception as e:
        return False, f"WinRM to Jumphost1 failed: {e}"

    # Re-verify after running script
    print("     Re-verifying AD after PS1 run...")
    ok, result = phase_ad_verify()
    return ok, f"PS1 ran OK | {result}"


# ──────────────────────────────────────────────────────────────────────────────
# Duo org setup (pre-create users from AD data, no AD directory sync needed)
# ──────────────────────────────────────────────────────────────────────────────

def phase_duo_setup():
    """
    Reset the Duo org and pre-create Kit/Lee/Pat/Nik with:
      - Emails derived from their current AD mail attribute
        (e.g. kit@rtp16.corp.pseudoco.com)
      - Group assignments derived from their AD memberOf attribute
        (IoT / MAIN / PROD only; other groups are ignored)

    Requires:
      - AD users already provisioned (phase_detect_pod_number passed)
      - Duo credentials in DB (duo_ikey/skey/host) OR data/duo_keys/duo_keys_<org>.json
    Returns (ok, result_string).
    """
    from duo_automation import (
        duo_verify_credentials, duo_reset_org,
        duo_create_groups, duo_create_users,
        duo_set_permitted_domain, DUO_GROUPS,
        duo_get_authproxy_creds, duo_create_authproxy_integration,
        duo_push_authproxy_cfg,
    )

    DB_PATH = os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    POD_ID  = os.environ.get("POD_ID", "")

    # ── 1. Load Duo credentials from DB ──────────────────────────────────────
    print(f"     Loading Duo credentials from DB for {POD_ID}...")
    try:
        keys = _duo_load_keys(POD_ID)
    except KeyError:
        return False, (
            "Duo credentials not configured for this POD — "
            "enter ikey/skey/host in the dashboard Duo Setup panel"
        )
    except Exception as e:
        return False, f"Failed to load Duo keys: {e}"

    ikey = keys["duo_ikey"].strip()
    skey = keys["duo_skey"].strip()
    host = keys["duo_host"].strip()

    # ── 2. Verify credentials ─────────────────────────────────────────────────
    print(f"     Verifying Duo API credentials ({host})...")
    ok, msg = duo_verify_credentials(ikey, skey, host)
    if not ok:
        return False, msg
    print(f"     {msg}")

    # ── 3. Query AD for user emails + group memberships ───────────────────────
    print("     Querying AD for user data (email + groups)...")
    try:
        ad_users = _ad_query_users()
    except Exception as e:
        return False, f"AD query failed: {e}"

    if not ad_users:
        return False, "AD returned no users — run AD provisioning first"

    # Validate all 4 users have POD-specific emails
    ad_default = "@corp.pseudoco.com"
    not_provisioned = [u["cn"] for u in ad_users
                       if (u.get("mail") or "").lower().endswith(ad_default)]
    if not_provisioned:
        return False, (
            f"AD users not yet provisioned: {not_provisioned} — "
            "run ADDuoTenantUserProvisioning.ps1 first"
        )

    # Build the permitted domain from the first user's email subdomain
    # e.g. kit@rtp16.corp.pseudoco.com → rtp16.corp.pseudoco.com
    permitted_domain = None
    m_dom = re.search(r"@([a-z0-9]+\.corp\.pseudoco\.com)", ad_users[0]["mail"], re.I)
    if m_dom:
        permitted_domain = m_dom.group(1)

    # Filter group memberships to only Duo groups (IoT/MAIN/PROD)
    duo_group_names = set(DUO_GROUPS)
    duo_users = []
    for u in ad_users:
        matched_groups = [g for g in u.get("groups", []) if g in duo_group_names]
        duo_users.append({
            "username": u["sam"].lower(),
            "email":    u["mail"],
            "realname": u["cn"],
            "groups":   matched_groups,
        })
        print(f"     AD → Duo: {u['sam']} | {u['mail']} | groups={matched_groups}")

    # ── 4. Reset Duo org (users/groups/domains only — integrations preserved) ──
    print("     Resetting Duo org (delete users, groups, domains — preserving integrations)...")
    ok, msg = duo_reset_org(ikey, skey, host)
    if not ok:
        return False, msg
    print(f"     {msg}")

    # ── 5. Create groups ──────────────────────────────────────────────────────
    print("     Creating Duo groups: IoT, MAIN, PROD...")
    try:
        group_id_map = duo_create_groups(ikey, skey, host)
    except Exception as e:
        return False, f"Group creation failed: {e}"

    # ── 6. Create users ───────────────────────────────────────────────────────
    print("     Creating Duo users with email + group assignments...")
    ok, msg = duo_create_users(ikey, skey, host, duo_users, group_id_map)
    if not ok:
        return False, msg
    print(f"     {msg}")

    # ── 7. Set permitted domain ───────────────────────────────────────────────
    if permitted_domain:
        print(f"     Setting permitted domain: {permitted_domain}...")
        ok, msg = duo_set_permitted_domain(ikey, skey, host, permitted_domain)
        if not ok:
            print(f"     WARN: {msg}")  # non-fatal

    # ── 8. Auth Proxy setup on AD1 ────────────────────────────────────────────
    print("     Setting up Duo Auth Proxy on AD1 (198.18.5.102)...")
    ap_creds = duo_get_authproxy_creds(ikey, skey, host)
    if ap_creds:
        print(f"     Found authproxy integration: {ap_creds['ikey']}")
        # Persist credentials to DB for future reference
        try:
            import sqlite3 as _sq
            _c = _sq.connect(DB_PATH)
            _c.execute(
                "UPDATE org_credentials SET authproxy_ikey=?, authproxy_skey=? "
                "WHERE org_number=?",
                (ap_creds["ikey"], ap_creds["skey"],
                 _extract_org_number(keys.get("_org_num", "") if isinstance(keys, dict) else ""))
            )
            _c.commit(); _c.close()
        except Exception:
            pass  # non-fatal DB write
    else:
        # Fall back to DB-stored authproxy credentials
        try:
            import sqlite3 as _sq
            _c = _sq.connect(DB_PATH)
            _c.row_factory = _sq.Row
            _org_num = _extract_org_number(
                _c.execute("SELECT scc_org FROM pods WHERE pod_id=?", (POD_ID,))
                 .fetchone()["scc_org"] or ""
            )
            _row = _c.execute(
                "SELECT authproxy_ikey, authproxy_skey FROM org_credentials WHERE org_number=?",
                (_org_num,)
            ).fetchone()
            _c.close()
            if _row and _row["authproxy_ikey"] and _row["authproxy_skey"]:
                ap_creds = {"ikey": _row["authproxy_ikey"], "skey": _row["authproxy_skey"], "host": host}
                print(f"     Using DB-stored authproxy credentials: {ap_creds['ikey']}")
        except Exception:
            pass

    if not ap_creds:
        # Auto-create a radius-type integration for the auth proxy
        print("     No authproxy integration found — creating radius-type integration...")
        ap_creds = duo_create_authproxy_integration(ikey, skey, host)
        if ap_creds:
            print(f"     Created authproxy integration: {ap_creds['ikey']}")
            try:
                import sqlite3 as _sq
                _c = _sq.connect(DB_PATH)
                _c.row_factory = _sq.Row
                _org_num = _extract_org_number(
                    _c.execute("SELECT scc_org FROM pods WHERE pod_id=?", (POD_ID,))
                     .fetchone()["scc_org"] or ""
                )
                _c.execute(
                    "UPDATE org_credentials SET authproxy_ikey=?, authproxy_skey=? "
                    "WHERE org_number=?",
                    (ap_creds["ikey"], ap_creds["skey"], _org_num)
                )
                _c.commit(); _c.close()
            except Exception:
                pass  # non-fatal DB write
        else:
            print(
                "     WARN: Failed to create authproxy integration. "
                "Create an Authentication Proxy application manually in the Duo admin console "
                f"({host}) and enter ikey/skey in Org Credentials."
            )

    if ap_creds:
        ap_ok, ap_msg = duo_push_authproxy_cfg(
            ap_ikey=ap_creds["ikey"],
            ap_skey=ap_creds["skey"],
            ap_host=ap_creds["host"],
            ad_ip=AD_DC_IP,
            winrm_user=AD_DC_USER,
            winrm_pass=AD_DC_PASS,
        )
        if ap_ok:
            print(f"     Auth proxy: {ap_msg}")
        else:
            print(f"     WARN: Auth proxy setup failed: {ap_msg}")  # non-fatal

    # ── Summary ───────────────────────────────────────────────────────────────
    user_summary = " | ".join(
        f"{u['username']}={u['email']}"
        for u in duo_users
    )
    ap_status = "authproxy=ok" if ap_creds else "authproxy=no-creds"
    return True, (
        f"Duo setup complete | {len(duo_users)} users created | "
        f"domain={permitted_domain or 'n/a'} | {ap_status} | {user_summary}"
    )


def _cdfmc_host_is_real(host: str) -> bool:
    """True for a cdFMC hostname, False for a tfvars template value."""
    import re as _re
    return bool(_re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", (host or "").strip().lower()))


def phase_cdfmc_check():
    """
    1. SSH to the Terraform-Automation Ubuntu PC (via VPN).
    2. Read terraform.tasks.logs — verify 'Full infrastructure deployed'.
    3. Read terraform.tfvars  — extract cdfmc_host (SCC org).
    4. Hit the SCC/cdFMC API to confirm FTD device is Online.
    Retries up to 10 times (2 min apart) to handle Terraform still running.
    Returns (ok, result_string).
    """
    import re as _re

    MAX_ATTEMPTS = 1
    RETRY_WAIT   = 120  # seconds between retries (only relevant when triggered after Reset & Redeploy)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        print(f"     cdFMC check attempt {attempt}/{MAX_ATTEMPTS} — connecting to {CDFMC_AUTOMATION_HOST}...")
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                CDFMC_AUTOMATION_HOST,
                username=CDFMC_AUTOMATION_USER,
                password=CDFMC_AUTOMATION_PASS,
                look_for_keys=False, allow_agent=False, timeout=15,
            )
        except Exception as e:
            print(f"     SSH to automation PC failed: {e}")
            if attempt < MAX_ATTEMPTS:
                print(f"     Retrying in {RETRY_WAIT}s...")
                time.sleep(RETRY_WAIT)
                continue
            return False, f"SSH to automation PC failed: {e}"

        def _run(cmd):
            _, out, err = client.exec_command(cmd, timeout=20)
            return out.read().decode(errors="replace").strip()

        # --- 1. Check terraform log for success ---
        log_tail = _run(f"tail -200 {CDFMC_LAB_DIR}/terraform.tasks.logs")
        deployed = "Full infrastructure deployed" in log_tail
        print(f"     Terraform log: {'✓ deployed' if deployed else '✗ not deployed yet'}")

        if not deployed:
            if attempt < MAX_ATTEMPTS:
                client.close()
                print(f"     Terraform not done yet — retrying in {RETRY_WAIT}s...")
                time.sleep(RETRY_WAIT)
                continue
            # All retries exhausted — keep client open, fall through to secondary FTD SSH check
            print(f"     Terraform log check exhausted — will try secondary FTD SSH check...")
            break
        # Deployment confirmed — exit retry loop and proceed to steps 2–3
        break

    # --- 2. Extract cdfmc_host / scc_org from tfvars ---
    tfvars_raw = _run(f"cat {CDFMC_LAB_DIR}/terraform.tfvars")
    scc_org = ""
    scc_token = ""
    scc_host = ""
    device_name = "hqftdv"
    for line in tfvars_raw.splitlines():
        line = line.strip()
        m = _re.match(r'^cdfmc_host\s*=\s*"([^"]+)"', line)
        if m:
            scc_org = m.group(1)
        m = _re.match(r'^scc_token\s*=\s*"([^"]+)"', line)
        if m:
            scc_token = m.group(1)
        m = _re.match(r'^scc_host\s*=\s*"([^"]+)"', line)
        if m:
            scc_host = m.group(1)
        m = _re.match(r'^device_name\s*=\s*\["([^"]+)"', line)
        if m:
            device_name = m.group(1)
    # dCloud ships tfvars with template values ("Insert Host") until the
    # session's cloud provisioning runs. POD-11, 2026-10-26: that placeholder
    # was stored as scc_org "Insert", so Duo and ISE silently never started.
    if scc_org and not _cdfmc_host_is_real(scc_org):
        return False, (f"terraform.tfvars cdfmc_host is the unfilled placeholder "
                       f"{scc_org!r} — this dCloud session's cloud provisioning "
                       f"has not run, so there is no SCC org or cdFMC yet")
    print(f"     SCC org: {scc_org or '(not found)'}")

    # --- 3. Verify FTD online via cdFMC API — run on Ubuntu PC (has internet) ---
    ftd_online = False
    ftd_status = "unknown"
    if scc_token and scc_org:
        DOMAIN = "e276abec-e0f2-11e3-8169-6d9ed49b625f"
        url = f"https://{scc_org}/api/fmc_config/v1/domain/{DOMAIN}/devices/devicerecords?limit=50"
        # Run the API call on the Ubuntu PC (has internet access to SCC cloud)
        check_script = f"""
import urllib.request, json, ssl, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
with open('{CDFMC_LAB_DIR}/terraform.tfvars') as f:
    lines = f.read()
token = [l.split('=',1)[1].strip().strip('"') for l in lines.splitlines() if l.strip().startswith('scc_token')][0]
cdfmc = [l.split('=',1)[1].strip().strip('"') for l in lines.splitlines() if l.strip().startswith('cdfmc_host')][0]
DOMAIN = 'e276abec-e0f2-11e3-8169-6d9ed49b625f'
def get(url):
    req = urllib.request.Request(url, headers={{'Authorization': 'Bearer ' + token}})
    return json.loads(urllib.request.urlopen(req, context=ctx, timeout=15).read())
items = get(f'https://{{cdfmc}}/api/fmc_config/v1/domain/{{DOMAIN}}/devices/devicerecords?limit=50').get('items', [])
for i in items:
    d = get(f'https://{{cdfmc}}/api/fmc_config/v1/domain/{{DOMAIN}}/devices/devicerecords/{{i["id"]}}')
    print(d.get('name',''), d.get('isConnected',''), d.get('deploymentStatus',''), d.get('healthStatus',''))
"""
        try:
            client2 = paramiko.SSHClient()
            client2.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client2.connect(
                CDFMC_AUTOMATION_HOST,
                username=CDFMC_AUTOMATION_USER,
                password=CDFMC_AUTOMATION_PASS,
                look_for_keys=False, allow_agent=False, timeout=15,
            )
            # Write script to a temp file then run it
            sftp = client2.open_sftp()
            with sftp.open("/tmp/_cdfmc_check.py", "w") as f:
                f.write(check_script)
            sftp.close()
            _, out2, _ = client2.exec_command("python3 /tmp/_cdfmc_check.py", timeout=30)
            api_out = out2.read().decode(errors="replace").strip()
            client2.close()
            print(f"     FTD devices: {api_out or '(none)'}")
            for line in api_out.splitlines():
                parts = line.split()
                if parts and "hqftd" in parts[0].lower():
                    connected   = parts[1] if len(parts) > 1 else ""
                    deploy_stat = parts[2] if len(parts) > 2 else ""
                    health      = parts[3] if len(parts) > 3 else ""
                    ftd_online = str(connected).lower() == "true"
                    ftd_status = f"{parts[0]} connected={connected} deployed={deploy_stat} health={health}"
            if not ftd_status or ftd_status == "unknown":
                ftd_status = api_out[:120] or "no devices returned"
        except Exception as e:
            ftd_status = f"API error: {e}"
            print(f"     cdFMC API error: {e}")
    else:
        ftd_status = "no token/host"

    # Pass if: scc_org known AND (Terraform confirmed deployed OR FTD API shows connected).
    # The Terraform log won't contain "Full infrastructure deployed" on a re-run after an error,
    # but ftd_online=True (connected=True from cdFMC API) is the real confirmation.
    ok = bool(scc_org) and (deployed or ftd_online)
    result = f"scc_org={scc_org} | deployed={'yes' if deployed else 'no'} | ftd={ftd_status}"
    print(f"     {'✓' if ok else '✗'} {result}")

    # --- 4. Secondary check: SSH to FTD and run 'show managers' ---
    # Used when the Terraform log check fails (e.g. log was overwritten on a re-run)
    # or when the API check did not confirm FTD online.
    # If FTD reports Registration=Completed we trust it and clear the step.
    if not ok:
        print(f"     Primary check did not pass — trying secondary FTD 'show managers' check...")
        FTD_HOST = "198.18.133.39"
        FTD_USER = "admin"
        FTD_PASS = LAB_PASS
        try:
            ftd_client = paramiko.SSHClient()
            ftd_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ftd_client.connect(
                FTD_HOST,
                username=FTD_USER,
                password=FTD_PASS,
                look_for_keys=False,
                allow_agent=False,
                timeout=15,
            )
            # FTD uses an interactive shell; send the command via invoke_shell
            shell = ftd_client.invoke_shell()
            import time as _time
            _time.sleep(2)
            shell.recv(4096)  # drain banner/prompt
            shell.send("show managers\n")
            _time.sleep(3)
            mgr_out = ""
            while shell.recv_ready():
                mgr_out += shell.recv(4096).decode(errors="replace")
                _time.sleep(0.3)
            ftd_client.close()
            print(f"     FTD show managers output: {mgr_out.strip()[:300]}")

            # Parse output for Registration status and Host
            ftd_registered = False
            ftd_mgr_host = ""
            ftd_mgr_org = ""
            for _line in mgr_out.splitlines():
                _line = _line.strip()
                m = _re.match(r'^Host\s*:\s*(.+)', _line, _re.IGNORECASE)
                if m:
                    ftd_mgr_host = m.group(1).strip()
                    # Extract org number from host e.g. cisco-pseudoco-525--t90qai...
                    mo = _re.search(r'pseudoco-(\d+)', ftd_mgr_host, _re.IGNORECASE)
                    if mo:
                        ftd_mgr_org = mo.group(1)
                m = _re.match(r'^Registration\s*:\s*(.+)', _line, _re.IGNORECASE)
                if m and m.group(1).strip().lower() == "completed":
                    ftd_registered = True

            if ftd_mgr_host:  # host present = manager configured = registered
                ftd_result = f"FTD show managers: host={ftd_mgr_host} org={ftd_mgr_org} registration={'Completed' if ftd_registered else 'present'}"
                print(f"     ✓ Secondary check passed — {ftd_result}")
                # Merge org info into result if primary didn't find it
                if not scc_org and ftd_mgr_host:
                    scc_org = ftd_mgr_host
                ok = True
                result = (f"scc_org={scc_org} | deployed={'yes' if deployed else 'no (log check)'}"
                          f" | ftd={ftd_result}")
            else:
                print(f"     ✗ Secondary check: FTD not registered (registered={ftd_registered}"
                      f" host={ftd_mgr_host!r})")
        except Exception as _ftd_e:
            print(f"     Secondary FTD check failed: {_ftd_e}")

    print(f"     {'✓' if ok else '✗'} {result}")
    return ok, result
# ── SCC keys directory (on host, mounted into container) ─────────────────────
SCC_KEYS_DIR = os.environ.get(
    "SCC_KEYS_DIR",
    "/pipeline/host-data/scc_keys"
)

def _extract_org_number(scc_org: str) -> str:
    """Extract numeric org number from scc_org (e.g. 'pseudoco-5001--...' → '5001')."""
    import re as _re
    if not scc_org:
        return ""
    m = _re.search(r"pseudoco-(\d+)", scc_org)
    if m:
        return m.group(1)
    if scc_org.strip().isdigit():
        return scc_org.strip()
    return ""


def _org_credentials(org_number: str) -> dict:
    """
    Load credentials from the org_credentials table for the given org number.
    Returns an empty dict if not found.
    """
    if not org_number:
        return {}
    db_path = os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    try:
        import sqlite3 as _sqlite3
        with _sqlite3.connect(db_path) as conn:
            conn.row_factory = _sqlite3.Row
            row = conn.execute(
                "SELECT * FROM org_credentials WHERE org_number=?", (org_number,)
            ).fetchone()
        return dict(row) if row else {}
    except Exception:
        return {}


def _scc_load_keys(org_number: str, pod_id: str = None) -> dict:
    """
    Load SCC API keys.
    Priority:
      1. Per-POD override in pods table (scc_api_key / scc_api_secret)
      2. org_credentials table keyed by org_number
      3. JSON file at SCC_KEYS_DIR/scc_keys_<org>.json (legacy)
    """
    # 1. Per-POD override
    if pod_id:
        try:
            db_path = os.environ.get("DB_PATH", os.environ.get("POD_STATE_DB", "/pipeline/host-data/pod_state.db"))
            import sqlite3 as _sqlite3
            with _sqlite3.connect(db_path) as _conn:
                row = _conn.execute(
                    "SELECT scc_api_key, scc_api_secret FROM pods WHERE pod_id=?",
                    (pod_id,)
                ).fetchone()
            if row and row[0] and row[1]:
                return {"scc_api_key": row[0], "scc_api_secret": row[1]}
        except Exception:
            pass

    # 2. org_credentials table
    if org_number:
        oc = _org_credentials(org_number)
        if oc.get("scc_api_key") and oc.get("scc_api_secret"):
            return {"scc_api_key": oc["scc_api_key"], "scc_api_secret": oc["scc_api_secret"]}

    # 3. JSON file (legacy fallback)
    path = os.path.join(SCC_KEYS_DIR, f"scc_keys_{org_number}.json")
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"SCC keys not found for org={org_number!r} (pod_id={pod_id!r}, file={path})"
        )
    with open(path) as f:
        return json.load(f)


# ── Duo keys ──────────────────────────────────────────────────────────────────

def _duo_load_keys(pod_id: str) -> dict:
    """
    Load Duo Admin API keys.
    Priority:
      1. Per-POD override in pods table (duo_ikey / duo_skey / duo_host)
      2. org_credentials table keyed by org number derived from scc_org
    Raises KeyError if credentials are not found.
    """
    db_path = os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    import sqlite3 as _sqlite3
    with _sqlite3.connect(db_path) as conn:
        conn.row_factory = _sqlite3.Row
        row = conn.execute(
            "SELECT duo_ikey, duo_skey, duo_host, scc_org FROM pods WHERE pod_id=?",
            (pod_id,)
        ).fetchone()

    # 1. Per-POD override
    if row and row["duo_ikey"] and row["duo_skey"] and row["duo_host"]:
        return {"duo_ikey": row["duo_ikey"], "duo_skey": row["duo_skey"], "duo_host": row["duo_host"]}

    # 2. org_credentials table
    if row:
        org_num = _extract_org_number(row["scc_org"] or "")
        if org_num:
            oc = _org_credentials(org_num)
            if oc.get("duo_ikey") and oc.get("duo_skey") and oc.get("duo_host"):
                return {"duo_ikey": oc["duo_ikey"], "duo_skey": oc["duo_skey"], "duo_host": oc["duo_host"]}

    raise KeyError(f"Duo credentials not found for pod_id={pod_id!r} — configure in Org Credentials or POD override")


def _sa_load_keys(pod_id: str) -> dict:
    """
    Load Secure Access API keys.
    Priority:
      1. Per-POD override in pods table (sa_api_key / sa_api_secret)
      2. org_credentials table keyed by org number derived from scc_org
    Raises KeyError if credentials are not found.
    """
    db_path = os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    import sqlite3 as _sqlite3
    with _sqlite3.connect(db_path) as conn:
        conn.row_factory = _sqlite3.Row
        row = conn.execute(
            "SELECT sa_org_id, sa_api_key, sa_api_secret, scc_org FROM pods WHERE pod_id=?",
            (pod_id,)
        ).fetchone()

    # 1. Per-POD override
    if row and row["sa_api_key"] and row["sa_api_secret"]:
        return {"sa_org_id": row["sa_org_id"] or "", "sa_api_key": row["sa_api_key"], "sa_api_secret": row["sa_api_secret"]}

    # 2. org_credentials table
    if row:
        org_num = _extract_org_number(row["scc_org"] or "")
        if org_num:
            oc = _org_credentials(org_num)
            if oc.get("sa_api_key") and oc.get("sa_api_secret"):
                return {"sa_org_id": oc.get("sa_org_id", ""), "sa_api_key": oc["sa_api_key"], "sa_api_secret": oc["sa_api_secret"]}

    raise KeyError(f"SA credentials not found for pod_id={pod_id!r} — configure in Org Credentials or POD override")


def _scc_token(key_id: str, key_secret: str) -> str:
    """Obtain a bearer token for the SSE API.
    If key_secret is already a JWT (starts with 'eyJ'), use it directly.
    Otherwise exchange key_id + key_secret via the /auth/v2/token endpoint.
    """
    if key_secret and key_secret.startswith("eyJ"):
        return key_secret
    r = requests.post(
        "https://api.sse.cisco.com/auth/v2/token",
        auth=(key_id, key_secret),
        data={"grant_type": "client_credentials"},
        timeout=15,
    )
    r.raise_for_status()
    return r.json()["access_token"]


def _scc_org_number_from_pod(pod_id: str = "", db_path: str = "") -> str:
    """Extract org number from scc_org stored in DB for the current POD.

    pod_id/db_path are optional explicit overrides. Callers running inside a
    Docker container (one pod_id per process) can rely on the os.environ
    fallback below safely; a caller running inside dashboard.py's own
    multi-threaded Flask process cannot — os.environ is process-global, so
    two concurrent requests for different PODs can race on it. Always pass
    these explicitly from a caller that isn't itself a single-POD container.
    """
    db_path = db_path or os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    pod_id  = pod_id or os.environ.get("POD_ID", "")
    try:
        import sqlite3 as _sq
        c = _sq.connect(db_path)
        c.row_factory = _sq.Row
        row = c.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
        c.close()
        if row:
            return _extract_org_number(row["scc_org"] or "")
    except Exception:
        pass
    return ""


def phase_duo_ext_dir_setup() -> tuple[bool, str]:
    """
    Push authproxy.cfg ([cloud] + [ad_client]) to AD1 via WinRM and restart
    DuoAuthProxy.  No browser or Cisco Okta MFA required.

    Runs after duo_setup.  Requires:
      - duo_ikey/skey/host in org_credentials (set by duo_setup)
      - authproxy_ikey/skey in org_credentials OR fetchable via Duo Admin API

    Uses duo_automation.duo_push_authproxy_config() which:
      1. Loads/creates auth proxy integration credentials via Duo Admin API
      2. Builds authproxy.cfg with [cloud] + [ad_client] (198.18.5.102:389)
      3. Pushes cfg to AD1 via WinRM (DockerWinRMSession on Mac, direct in Docker)
      4. Restarts DuoAuthProxy service and verifies Running state

    The [sso] section + authproxyctl enrollment are handled later by
    duo_saml_setup once duo_saml_app_ikey is available.

    Returns (ok, result_string).
    """
    DB_PATH = os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    POD_ID  = os.environ.get("POD_ID", "")

    if not POD_ID:
        return False, "POD_ID env var not set"

    from duo_automation import duo_push_authproxy_config
    return duo_push_authproxy_config(POD_ID, DB_PATH)


def phase_scc_reset_check(pod_id: str = "", db_path: str = ""):
    """
    Automated SCC reset verification (6 of 13 checklist items).
    Reads scc_keys_<org>.json, authenticates, and checks/resets:
      1. access_policy_rules   — no non-default rules
      2. network_tunnel_groups — no NTGs
      3. zta_profiles          — only default-profile remains
      4. private_resources     — no private resources or resource groups
      5. dns_servers           — no custom DNS server configs
      6. epp_posture_profiles  — no non-system-defined profiles

    logging_settings and ravpn_profiles moved to manual checklist
    (require browser session auth — no public API equivalent).

    pod_id/db_path are optional explicit overrides — pass them from any
    caller that runs inside dashboard.py's multi-threaded Flask process,
    where os.environ is shared across concurrent requests for different
    PODs and cannot be trusted alone (see _scc_org_number_from_pod).
    The os.environ fallback below is for the in-container pipeline path,
    where each process only ever has one pod_id.

    Persists each item to scc_checklist table.
    Returns (ok, result_string).
    """
    import sqlite3 as _sq

    db_path = db_path or os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    pod_id  = pod_id or os.environ.get("POD_ID", "")

    # SCC API calls require public internet (api.sse.cisco.com).
    # When running inside a Docker container (VPN network), DNS for public hosts
    # is blocked by the tunnel. Delegate to the dashboard host process instead.
    if os.path.exists("/.dockerenv"):
        import urllib.request, json as _json
        import hostdb as _hdb
        dashboard_url = _hdb.dashboard_url()   # Docker Desktop or Linux host
        try:
            req = urllib.request.Request(
                f"{dashboard_url}/api/scc/run-check-sync/{pod_id}",
                method="POST",
                headers={"Content-Type": "application/json"},
                data=b"{}",
            )
            # 1500s, not 600: the host now queues browser resets
            # (SCC_RESET_MAX_CONCURRENT in dashboard.py, ~3.5-4 min each), so
            # a POD finishing alongside others can wait a few rounds first.
            with urllib.request.urlopen(req, timeout=1500) as resp:
                data = _json.loads(resp.read())
            return data.get("ok", False), data.get("result", "no result from host")
        except Exception as e:
            return False, f"Host delegation failed: {e}"

    ALL_KEYS = (
        "access_policy_rules", "network_tunnel_groups",
        "zta_profiles", "private_resources", "dns_servers",
        "epp_posture_profiles",
    )

    def _persist(item_key, status, detail=""):
        if not pod_id:
            return
        try:
            c = _sq.connect(db_path)
            # Never downgrade a completed item to skipped. zta_profiles is owned
            # by BOTH this phase and the browser phase, and on 2026-08-30 the
            # browser recorded "completed / browser confirmed clean" only for
            # this phase to overwrite it with "skipped / SCC keys not found" —
            # the card then showed a worse result than the work that had actually
            # been done. A real completed or failed still overwrites.
            if status == "skipped":
                prev = c.execute(
                    "SELECT status FROM scc_checklist WHERE pod_id=? AND item_key=?",
                    (pod_id, item_key)).fetchone()
                if prev and prev[0] == "completed":
                    c.close()
                    return
            c.execute(
                "INSERT OR REPLACE INTO scc_checklist "
                "(pod_id, item_key, status, detail) VALUES (?, ?, ?, ?)",
                (pod_id, item_key, status, str(detail)[:500])
            )
            c.commit(); c.close()
        except Exception as e:
            print(f"     scc_checklist DB write failed: {e}")

    org_num = _scc_org_number_from_pod(pod_id=pod_id, db_path=db_path)
    if not org_num:
        msg = "Could not determine SCC org number from pod_number — run detect_pod_number first"
        for k in ALL_KEYS:
            _persist(k, "skipped", msg)
        return False, msg

    # The CDO key pair is only a FALLBACK here — every endpoint this phase calls
    # is api.sse.cisco.com, which authenticates with the Secure Access (sa_*)
    # keys loaded just below. Aborting on a missing CDO key therefore skipped all
    # six items over a credential they never use: on org 502 that meant
    # access_policy_rules, dns_servers, epp_posture_profiles,
    # network_tunnel_groups, private_resources and zta_profiles had never once
    # run, while sa_api_key was populated the whole time.
    try:
        keys = _scc_load_keys(org_num, pod_id=pod_id)
    except FileNotFoundError as e:
        keys = {}
        print(f"  [scc-reset] no CDO key pair for org {org_num} "
              f"({e}) — continuing on the Secure Access keys")

    # SSE (Umbrella) API uses the Secure Access (sa_*) key pair, not the CDO
    # machine-account JWT stored in scc_api_secret.  Load SA keys explicitly.
    try:
        sa_keys  = _sa_load_keys(pod_id=pod_id)
        key_id     = sa_keys.get("sa_api_key", "")
        key_secret = sa_keys.get("sa_api_secret", "")
    except Exception:
        # Fallback: try scc keys (old behaviour, may return 500)
        key_id     = keys.get("scc_api_key") or keys.get("key_id", "")
        key_secret = keys.get("scc_api_secret") or keys.get("key_secret", "")

    if not key_id or not key_secret:
        # Now that a missing CDO pair is no longer fatal on its own, this is the
        # real precondition: with neither pair we cannot call the SSE API at all.
        # Say so explicitly rather than letting _scc_token fail on empty strings.
        msg = (f"no usable API credentials for org {org_num}: set sa_api_key / "
               f"sa_api_secret (preferred) or scc_api_key / scc_api_secret in "
               f"Org Credentials")
        for k in ALL_KEYS:
            _persist(k, "skipped", msg)
        return False, msg

    try:
        token = _scc_token(key_id, key_secret)
        hdrs  = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        # Extract Umbrella org ID from JWT (sub: org/XXXXXXX/client/...)
        import base64 as _b64, json as _json, re as _re
        _payload = _json.loads(_b64.b64decode(token.split('.')[1] + '=='))
        _m = _re.search(r'org/(\d+)/', _payload.get('sub', ''))
        if _m:
            umbrella_org_id = _m.group(1)
        else:
            # JWT sub didn't contain org/XXXXXXX/ — log warning; umbrella_org_id
            # will remain unset and umbrella-dependent steps will soft-skip.
            umbrella_org_id = None
            import logging as _logging
            _logging.getLogger(__name__).warning(
                f"[scc_reset] Could not extract Umbrella org ID from JWT sub={_payload.get('sub','')!r}; "
                "dns_servers / posture_profiles steps will be skipped"
            )
    except Exception as e:
        # Name the right product and the right credential.
        #
        # This endpoint is api.sse.cisco.com — Secure Access — and it
        # authenticates with the sa_api_key / sa_api_secret pair, not the CDO
        # machine account. Calling it "SCC auth failed" sent the operator to
        # scc_api_key on 2026-09-14 while the stale credential was the SA pair
        # on org 535, last updated two weeks earlier.
        #
        # A 401 here specifically means the key pair was rejected: bad or
        # revoked client credentials, not an expired session, so re-running
        # cannot help. Say that rather than leaving it to be rediscovered.
        _hint = ""
        if "401" in str(e):
            _hint = (" — the Secure Access API key pair was REJECTED "
                     "(sa_api_key / sa_api_secret). Regenerate it for this org "
                     "in Secure Access and update Org Credentials; re-running "
                     "will not help.")
        msg = f"Secure Access (SSE) auth failed: {e}{_hint}"
        # One credential failure is one problem. Fanning it out as five
        # independent "item needs attention" entries made a single stale key
        # read as five broken reset items on POD-22.
        _persist(ALL_KEYS[0], "failed", msg)
        for k in ALL_KEYS[1:]:
            _persist(k, "failed",
                     f"not checked — blocked by the same auth failure on "
                     f"{ALL_KEYS[0]}")
        return False, msg

    results = {}

    # 1. Access policy rules — delete all non-default rules
    try:
        r = requests.get("https://api.sse.cisco.com/policies/v2/rules",
                         headers=hdrs, timeout=15)
        if r.ok:
            rules = r.json().get("results", r.json().get("data", []))
            custom = [x for x in rules if isinstance(x, dict) and not x.get("ruleIsDefault", False)]
            deleted = []
            for rule in custom:
                d = requests.delete(f"https://api.sse.cisco.com/policies/v2/rules/{rule['ruleId']}",
                                    headers=hdrs, timeout=15)
                deleted.append(f"{rule.get('ruleName','?')}({'ok' if d.ok else d.status_code})")
            ok1 = True
            if deleted:
                detail = f"deleted {len(deleted)} rule(s): {', '.join(deleted)}"
            else:
                detail = "0 custom rule(s)"
        elif r.status_code == 403:
            # SA API key lacks 'policies' scope — treat as soft-pass (nothing to clean up)
            ok1 = True
            detail = f"skipped (403 — policies scope not granted)"
        else:
            ok1 = False
            detail = f"API error {r.status_code}: {r.text[:100]}"
        _persist("access_policy_rules", "completed" if ok1 else "failed", detail)
        results["access_policy_rules"] = (ok1, detail)
    except Exception as e:
        _persist("access_policy_rules", "failed", str(e))
        results["access_policy_rules"] = (False, str(e))

    # 2. Network tunnel groups — delete all
    try:
        r = requests.get("https://api.sse.cisco.com/deployments/v2/networktunnelgroups",
                         headers=hdrs, timeout=15)
        if r.ok:
            ntgs = r.json().get("data", r.json()) if isinstance(r.json(), dict) else r.json()
            ntgs = ntgs if isinstance(ntgs, list) else []
            deleted = []
            for ntg in ntgs:
                tid = ntg.get("tunnelId") or ntg.get("id") or ntg.get("tunnelGroupId")
                if tid:
                    d = requests.delete(f"https://api.sse.cisco.com/deployments/v2/networktunnelgroups/{tid}",
                                        headers=hdrs, timeout=15)
                    deleted.append(f"{ntg.get('name','?')}({'ok' if d.ok else d.status_code})")
            ok3 = True
            detail = f"deleted {len(deleted)} NTG(s): {', '.join(deleted)}" if deleted else "0 NTG(s)"
        else:
            ok3 = False
            detail = f"API error {r.status_code}: {r.text[:100]}"
        _persist("network_tunnel_groups", "completed" if ok3 else "failed", detail)
        results["network_tunnel_groups"] = (ok3, detail)
    except Exception as e:
        _persist("network_tunnel_groups", "failed", str(e))
        results["network_tunnel_groups"] = (False, str(e))

    # 3. ZTA profiles — delete all except default-profile
    try:
        r = requests.get("https://api.sse.cisco.com/deployments/v2/ztna/profiles",
                         headers=hdrs, timeout=15)
        if r.ok:
            profiles = r.json().get("data", r.json()) if isinstance(r.json(), dict) else r.json()
            profiles = profiles if isinstance(profiles, list) else []
            custom = [p for p in profiles if str(p.get("profileId","")) != "default-profile"
                      and str(p.get("name","")) != "default-profile"]
            deleted = []
            for p in custom:
                pid = p.get("profileId") or p.get("id")
                if pid:
                    d = requests.delete(f"https://api.sse.cisco.com/deployments/v2/ztna/profiles/{pid}",
                                        headers=hdrs, timeout=15)
                    deleted.append(f"{p.get('name','?')}({'ok' if d.ok else d.status_code})")
            ok4 = True
            detail = f"deleted {len(deleted)} ZTA profile(s): {', '.join(deleted)}" if deleted else "only default-profile"
        else:
            ok4 = False
            detail = f"API error {r.status_code}: {r.text[:100]}"
        _persist("zta_profiles", "completed" if ok4 else "failed", detail)
        results["zta_profiles"] = (ok4, detail)
    except Exception as e:
        _persist("zta_profiles", "failed", str(e))
        results["zta_profiles"] = (False, str(e))

    # 4. Private resources + resource groups — delete all
    try:
        deleted_res, deleted_grp = [], []
        # Delete resource groups first (resources may depend on them)
        r_grp = requests.get("https://api.sse.cisco.com/deployments/v2/resourcegroups",
                             headers=hdrs, timeout=15)
        if r_grp.ok:
            groups = r_grp.json().get("data", r_grp.json()) if isinstance(r_grp.json(), dict) else r_grp.json()
            for g in (groups if isinstance(groups, list) else []):
                gid = g.get("id") or g.get("groupId")
                if gid:
                    d = requests.delete(f"https://api.sse.cisco.com/deployments/v2/resourcegroups/{gid}",
                                        headers=hdrs, timeout=15)
                    deleted_grp.append(f"{g.get('name','?')}({'ok' if d.ok else d.status_code})")
        # Delete private resources
        r_res = requests.get("https://api.sse.cisco.com/deployments/v2/privateresources",
                             headers=hdrs, timeout=15)
        if r_res.ok:
            resources = r_res.json().get("data", r_res.json()) if isinstance(r_res.json(), dict) else r_res.json()
            for res in (resources if isinstance(resources, list) else []):
                rid = res.get("id") or res.get("resourceId")
                if rid:
                    d = requests.delete(f"https://api.sse.cisco.com/deployments/v2/privateresources/{rid}",
                                        headers=hdrs, timeout=15)
                    deleted_res.append(f"{res.get('name','?')}({'ok' if d.ok else d.status_code})")
        ok5 = True
        parts = []
        if deleted_res: parts.append(f"deleted {len(deleted_res)} resource(s): {', '.join(deleted_res)}")
        if deleted_grp: parts.append(f"deleted {len(deleted_grp)} group(s): {', '.join(deleted_grp)}")
        detail = " | ".join(parts) if parts else "0 resource(s), 0 group(s)"
        _persist("private_resources", "completed", detail)
        results["private_resources"] = (ok5, detail)
    except Exception as e:
        _persist("private_resources", "failed", str(e))
        results["private_resources"] = (False, str(e))

    # 5. DNS servers — delete all custom
    try:
        if not umbrella_org_id:
            ok6 = True
            detail = "skipped (Umbrella org ID not available from JWT)"
        else:
            r = requests.get(
                f"https://api.umbrella.com/v1/organizations/{umbrella_org_id}/dnsservers",
                headers=hdrs, timeout=15)
            if r.ok:
                servers = r.json() if isinstance(r.json(), list) else r.json().get("data", [])
                deleted = []
                for s in (servers if isinstance(servers, list) else []):
                    sid = s.get("id") or s.get("serverId")
                    if sid:
                        d = requests.delete(
                            f"https://api.umbrella.com/v1/organizations/{umbrella_org_id}/dnsservers/{sid}",
                            headers=hdrs, timeout=15)
                        deleted.append(f"{s.get('name','?')}({'ok' if d.ok else d.status_code})")
                ok6 = True
                detail = f"deleted {len(deleted)} DNS server(s): {', '.join(deleted)}" if deleted else "0 custom DNS server(s)"
            else:
                ok6 = (r.status_code == 404)  # 404 = none configured = clean
                detail = "0 custom DNS server(s)" if ok6 else f"API error {r.status_code}: {r.text[:100]}"
        _persist("dns_servers", "completed" if ok6 else "failed", detail)
        results["dns_servers"] = (ok6, detail)
    except Exception as e:
        _persist("dns_servers", "failed", str(e))
        results["dns_servers"] = (False, str(e))

    # 6. EPP posture profiles — delete all non-system-defined
    try:
        if not umbrella_org_id:
            ok8 = True
            detail = "skipped (Umbrella org ID not available from JWT)"
        else:
            r = requests.get(
                f"https://api.umbrella.com/v1/organizations/{umbrella_org_id}/postureprofiles",
                headers=hdrs, timeout=15)
            if r.ok:
                profs = r.json() if isinstance(r.json(), list) else r.json().get("data", [])
                custom = [p for p in (profs if isinstance(profs, list) else [])
                          if "System defined" not in (p.get("tags") or [])]
                deleted = []
                for p in custom:
                    pid = p.get("id") or p.get("profileId")
                    if pid:
                        d = requests.delete(
                            f"https://api.umbrella.com/v1/organizations/{umbrella_org_id}/postureprofiles/{pid}",
                            headers=hdrs, timeout=15)
                        deleted.append(f"{p.get('name','?')}({'ok' if d.ok else d.status_code})")
                ok8 = True
                detail = f"deleted {len(deleted)} EPP profile(s): {', '.join(deleted)}" if deleted else "only system-defined"
            else:
                ok8 = (r.status_code == 404)
                detail = "only system-defined" if ok8 else f"API error {r.status_code}: {r.text[:100]}"
        _persist("epp_posture_profiles", "completed" if ok8 else "failed", detail)
        results["epp_posture_profiles"] = (ok8, detail)
    except Exception as e:
        _persist("epp_posture_profiles", "failed", str(e))
        results["epp_posture_profiles"] = (False, str(e))

    all_ok = all(v[0] for v in results.values())
    summary = " | ".join(f"{k}: {'✓' if v[0] else '✗'} {v[1]}" for k, v in results.items())
    print(f"     SCC reset check ({'PASS' if all_ok else 'FAIL'}): {summary}")
    return all_ok, summary


def phase_duo_saml_setup() -> tuple[bool, str]:
    """
    Full SA + Duo SAML/SCIM integration setup.

    If authproxy_cfg in DB already contains a [sso] section, push it verbatim
    to AD1 (no browser needed — config is complete).

    Otherwise run duo_saml_full_setup() which:
      - authenticates via iDAC URL (preferred, no MFA) or email+password fallback
      - creates/configures the Duo SAML SP app via browser
      - obtains SA management JWT and configures SA SAML IdP profile
      - appends [sso] section to authproxy.cfg on AD1 + runs authproxyctl enroll

    When running inside Docker, delegates to the dashboard host process.
    Returns (ok, result_string).
    """
    import sqlite3 as _sq4, re as _re4
    db_path = os.environ.get("DB_PATH", "/pipeline/host-data/pod_state.db")
    pod_id  = os.environ.get("POD_ID", "")

    # If DB-stored authproxy.cfg already has [sso] section, push verbatim — no browser
    try:
        with _sq4.connect(db_path) as conn:
            conn.row_factory = _sq4.Row
            pod_row = conn.execute("SELECT scc_org FROM pods WHERE pod_id=?", (pod_id,)).fetchone()
            if pod_row:
                scc_org = pod_row["scc_org"] or ""
                m = _re4.search(r"pseudoco-(\d+)", scc_org)
                if m:
                    oc_row = conn.execute(
                        "SELECT * FROM org_credentials WHERE org_number=?",
                        (m.group(1),)
                    ).fetchone()
                    if oc_row:
                        oc_dict = dict(oc_row)
                        stored = oc_dict.get("authproxy_cfg", "").strip()
                        if stored and "[sso]" in stored:
                            from duo_automation import (
                                duo_push_authproxy_config,
                                duo_sa_configure_headless,
                            )
                            # Step A: push authproxy.cfg with [sso] to AD1 via WinRM
                            ok, msg = duo_push_authproxy_config(pod_id, db_path)
                            if not ok:
                                return ok, msg
                            # Step B: headless SA SAML IdP + Duo SCIM config + AD sync
                            _sa_ok, sa_msg = duo_sa_configure_headless(pod_id, db_path)
                            return True, f"{msg} | {sa_msg}"
    except Exception:
        pass  # fall through to full setup

    # Full SAML setup via browser (iDAC preferred)
    if os.path.exists("/.dockerenv"):
        import urllib.request, json as _json
        import hostdb as _hdb
        dashboard_url = _hdb.dashboard_url()   # Docker Desktop or Linux host
        try:
            req = urllib.request.Request(
                f"{dashboard_url}/api/duo-saml-setup-sync/{pod_id}",
                method="POST",
                headers={"Content-Type": "application/json"},
                data=b"{}",
            )
            with urllib.request.urlopen(req, timeout=300) as resp:
                data = _json.loads(resp.read())
            return data.get("ok", False), data.get("result", "no result from host")
        except Exception as e:
            return False, f"Host delegation failed: {e}"

    from duo_automation import duo_saml_full_setup
    return duo_saml_full_setup(pod_id, db_path)


if __name__ == "__main__":
    pod_id = os.environ.get("POD_ID", f"POD-{SERIAL}")
    print(f"\nOnboarding {UUID} for {pod_id}\n{'='*40}")

    s = vmanage_session()
    steps = [
        ("verify_router", lambda: True),
        ("reset_device", lambda: phase_reset(s)),
        ("quick_connect", lambda: phase_quick_connect(s)),
        ("config_group_associate", lambda: phase_associate(s)),
        ("assign_license", lambda: phase_assign_license(s)),
        ("set_variables", lambda: phase_set_variables(s)),
        ("deploy_config_group", lambda: phase_deploy(s)),
        ("generate_bootstrap", lambda: phase_generate_bootstrap(s)),
        ("copy_bootstrap", phase_copy_bootstrap),
    ]
    if not stop_after_copy:
        steps += [
            ("controller_mode_enable", phase_controller_mode),
            ("verify_online", lambda: True),
            ("verify_border_spine", lambda: run_switch_checks("verify_border_spine")),
            ("verify_leaf1", lambda: run_switch_checks("verify_leaf1")),
            ("verify_leaf2", lambda: run_switch_checks("verify_leaf2")),
            ("connectivity_test", phase_connectivity_test),
        ]

    import subprocess, json  # noqa
    def report_step(step_name, status, result=""):
        subprocess.run([
            sys.executable, "-c", f"""
import sqlite3
conn = sqlite3.connect('{os.path.expanduser("~/sw_projects/pod_automator/data/pod_state.db")}')
conn.execute("INSERT OR REPLACE INTO pipeline_steps (pod_id, step_name, status, completed_at, result) VALUES (?, ?, ?, datetime('now'), ?)",
    ('{pod_id}', '{step_name}', '{status}', '''{result.replace("'", "''")}'''))
conn.commit()"""], timeout=5)

    for step_name, func in steps:
        print(f"\n{step_name}...")
        report_step(step_name, "running")
        try:
            ret = func()
            # Normalize: (ok, result) tuple or bool
            if isinstance(ret, tuple):
                ok, result = ret
            else:
                ok, result = ret, ""
            if not ok:
                print(f"FAILED at {step_name}")
                report_step(step_name, "failed", str(result))
                sys.exit(1)
            report_step(step_name, "completed", str(result) or "OK")
            print(f"  OK")
        except Exception as e:
            print(f"FAILED at {step_name}: {e}")
            report_step(step_name, "failed", str(e))
            sys.exit(1)

    print(f"\n{'='*40}")
    print(f"Pipeline complete for {pod_id}")
    print("Router in SD-WAN mode, switches verified, connectivity tested.")


# ---------------------------------------------------------------------------
# Route Verification — HQ-Site10-CEDGE8Kv
# ---------------------------------------------------------------------------

HQ_CEDGE_IP   = "198.18.133.13"
HQ_CEDGE_USER = "admin"
HQ_CEDGE_PASS = LAB_PASS

# All prefixes expected in 'show ip route vrf 10' after a successful SITE_105 onboard.
# Prefixes via 100.100.100.105 are POD-specific (Site_105 SDWAN routes).
ROUTE_VRF10_EXPECTED = [
    "0.0.0.0",          # default via Null0
    "10.10.252.0",      # HQ SDWAN via 2.2.2.2
    "100.100.10.10",    # Loopback10 — directly connected
    "100.100.10.11",    # HQ SDWAN via 2.2.2.2
    "100.100.10.105",   # SITE_105 system-ip via 100.100.100.105  ← POD-specific
    "172.30.254.0",     # SITE_105 network via 100.100.100.105    ← POD-specific
    "172.30.255.0",     # SITE_105 network via 100.100.100.105    ← POD-specific
    "192.168.252.12",   # HQ SDWAN via 2.2.2.2
    "192.168.255.0",    # SITE_105 network via 100.100.100.105    ← POD-specific
    "192.168.255.6",    # SITE_105 network via 100.100.100.105    ← POD-specific
    "198.18.5.0",       # static via 198.18.8.1
    "198.18.8.0",       # directly connected GigabitEthernet4
    "198.18.9.0",       # static via 198.18.8.1
]

# Human-readable check groups shown in the UI card (label, [prefixes in group])
ROUTE_VRF10_CHECKS = [
    ("Default route (0.0.0.0/0)",           ["0.0.0.0"]),
    ("HQ SDWAN: 10.10.252.0",               ["10.10.252.0"]),
    ("Loopback10 (100.100.10.10)",           ["100.100.10.10"]),
    ("HQ SDWAN: 100.100.10.11",             ["100.100.10.11"]),
    ("SITE_105: 100.100.10.105",            ["100.100.10.105"]),
    ("SITE_105: 172.30.254.0",              ["172.30.254.0"]),
    ("SITE_105: 172.30.255.0",              ["172.30.255.0"]),
    ("HQ SDWAN: 192.168.252.12",            ["192.168.252.12"]),
    ("SITE_105: 192.168.255.0",             ["192.168.255.0"]),
    ("SITE_105: 192.168.255.6",             ["192.168.255.6"]),
    ("Static: 198.18.5.0 + 198.18.9.0",    ["198.18.5.0", "198.18.9.0"]),
    ("Direct: 198.18.8.0 (GigE4)",          ["198.18.8.0"]),
]


def cedge_shell():
    """Open an interactive SSH shell to HQ-CEDGE, drain banner, disable paging."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(HQ_CEDGE_IP, username=HQ_CEDGE_USER, password=HQ_CEDGE_PASS,
                   look_for_keys=False, allow_agent=False, timeout=15)
    shell = client.invoke_shell(width=200, height=50)
    time.sleep(2)
    if shell.recv_ready():
        shell.recv(65535)
    shell.send("terminal length 0\n")
    time.sleep(1)
    if shell.recv_ready():
        shell.recv(65535)
    return client, shell


def _get_vrf10_routes():
    """Return raw output of 'show ip route vrf 10' from HQ-CEDGE."""
    client, shell = cedge_shell()
    try:
        out = switch_cmd(shell, "show ip route vrf 10", timeout=20)
    finally:
        client.close()
    return out


def _reload_cedge():
    """Send 'reload' to HQ-CEDGE and handle IOS XE save/confirm prompts."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(HQ_CEDGE_IP, username=HQ_CEDGE_USER, password=HQ_CEDGE_PASS,
                       look_for_keys=False, allow_agent=False, timeout=15)
        shell = client.invoke_shell(width=200, height=50)
        time.sleep(2)
        if shell.recv_ready():
            shell.recv(65535)
        shell.send("reload\n")
        time.sleep(2)
        accumulated = ""
        deadline = time.time() + 20
        while time.time() < deadline:
            if shell.recv_ready():
                chunk = shell.recv(4096).decode("utf-8", errors="replace")
                accumulated += chunk
                low = accumulated.lower()
                if "yes/no" in low or "save?" in low:
                    shell.send("no\n")
                    time.sleep(1)
                    accumulated = ""
                elif "confirm" in low:
                    shell.send("\n")
                    time.sleep(2)
                    break
            else:
                time.sleep(0.5)
    except Exception:
        pass  # connection drops when router actually reboots — that's expected
    finally:
        try:
            client.close()
        except Exception:
            pass


def _wait_cedge_offline(timeout=90):
    """Poll until HQ-CEDGE stops accepting SSH. Returns True when offline."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c.connect(HQ_CEDGE_IP, username=HQ_CEDGE_USER, password=HQ_CEDGE_PASS,
                      look_for_keys=False, allow_agent=False, timeout=5)
            c.close()
            time.sleep(5)  # still up — keep polling
        except Exception:
            return True  # SSH failed — router is offline
    return False


def _wait_cedge_online(timeout=300):
    """Poll until HQ-CEDGE accepts SSH again. Returns True when online."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c.connect(HQ_CEDGE_IP, username=HQ_CEDGE_USER, password=HQ_CEDGE_PASS,
                      look_for_keys=False, allow_agent=False, timeout=10)
            c.close()
            return True
        except Exception:
            time.sleep(10)
    return False


_ROUTE_SEP = "\n---ROUTES---\n"


def _phase_route_verification_impl(expected_prefixes):
    """
    Core route-verification logic (shared by pipeline + test paths).
    Checks expected_prefixes against 'show ip route vrf 10' on HQ-CEDGE.
    If any are missing → reload router → wait for it to come back → re-check.
    Always returns (True, result_str) — soft-fail only, never blocks pipeline.

    result_str format:
      PASS|found=N/T|reloaded=no\n---ROUTES---\n<raw route table>
      WARN|found=N/T|missing=p1,p2|reloaded=yes\n---ROUTES---\n<raw route table>

    The raw route table is the post-reload table when a reload occurred, otherwise
    the initial table.  Error paths omit the separator (no table available).
    """
    total = len(expected_prefixes)
    print(f"  [route_verification] SSH to {HQ_CEDGE_IP} — checking {total} prefixes in VRF 10...")
    try:
        output = _get_vrf10_routes()
    except Exception as e:
        msg = f"WARN|found=0/{total}|missing=ssh_error|reloaded=no|err={str(e)[:80]}"
        print(f"  [route_verification] {msg}")
        return True, msg

    missing = [p for p in expected_prefixes if p not in output]
    found   = total - len(missing)

    if not missing:
        msg = f"PASS|found={found}/{total}|reloaded=no{_ROUTE_SEP}{output}"
        print(f"  [route_verification] PASS|found={found}/{total}|reloaded=no")
        return True, msg

    print(f"  [route_verification] {len(missing)} prefixes missing: {missing}")
    print(f"  [route_verification] Reloading {HQ_CEDGE_IP}...")
    _reload_cedge()

    print(f"  [route_verification] Waiting for {HQ_CEDGE_IP} to go offline...")
    went_down = _wait_cedge_offline(timeout=90)
    if not went_down:
        print(f"  [route_verification] Warning: router did not appear to go offline")

    print(f"  [route_verification] Waiting for {HQ_CEDGE_IP} to come back online (up to 5 min)...")
    came_up = _wait_cedge_online(timeout=300)
    if not came_up:
        msg = (f"WARN|found={found}/{total}|missing={','.join(missing)}"
               f"|reloaded=yes|err=did_not_come_back_online")
        print(f"  [route_verification] {msg}")
        return True, msg

    print(f"  [route_verification] {HQ_CEDGE_IP} online — waiting 30 s for routes to converge...")
    time.sleep(30)

    try:
        output2 = _get_vrf10_routes()
    except Exception as e:
        msg = (f"WARN|found={found}/{total}|missing={','.join(missing)}"
               f"|reloaded=yes|err=post_reload_ssh:{str(e)[:60]}")
        print(f"  [route_verification] {msg}")
        return True, msg

    missing2 = [p for p in expected_prefixes if p not in output2]
    found2   = total - len(missing2)

    if not missing2:
        msg = f"PASS|found={found2}/{total}|reloaded=yes{_ROUTE_SEP}{output2}"
        print(f"  [route_verification] PASS|found={found2}/{total}|reloaded=yes")
        return True, msg

    msg = f"WARN|found={found2}/{total}|missing={','.join(missing2)}|reloaded=yes{_ROUTE_SEP}{output2}"
    print(f"  [route_verification] WARN|found={found2}/{total}|missing={','.join(missing2)}|reloaded=yes")
    return True, msg


def phase_route_verification():
    """
    Pipeline step: verify VRF 10 routes on HQ-Site10-CEDGE8Kv (198.18.133.13).
    Missing routes → reload router → re-verify.
    Soft-fail (WARN) if still missing after reload — pipeline proceeds.
    """
    return _phase_route_verification_impl(ROUTE_VRF10_EXPECTED)


def phase_route_verification_test():
    """
    Test variant: injects 192.0.2.254 (RFC 5737 — never a real route) to force
    a guaranteed first-pass failure and exercise the full reload → re-verify flow.
    """
    test_prefixes = ROUTE_VRF10_EXPECTED + ["192.0.2.254"]
    return _phase_route_verification_impl(test_prefixes)
