"""Reach a dead switch over the dCloud console gateway. Runs in a container that
shares the POD's VPN namespace; started by switch_repair.py on the host.

    python3 switch_console.py check                     three switch checks, JSON result
    python3 switch_console.py routes                    VRF 10 route table, read-only
    python3 switch_console.py record                    store device ID -> serial of healthy switches
    python3 switch_console.py turn <role> <allow_wipe>  one console turn (0|1)

Output lines starting with '@@' are JSON events for the host; the rest is log text.

`turn` does everything slow or fallible first (session.xml, neighbour MACs), then
prints ready and waits for GO on stdin. Only the part after GO holds the console
queue: the gateway has put one POD's session on ANOTHER POD's switch when several
were opened at once, and hostnames are the same in every POD. So nothing is
written until the serial number proves which switch this is, on every connection.
"""
import hashlib
import json
import os
import re
import signal
import socket
import sys
import time

from lab_secrets import LAB_PASS
from switch_rules import ROLES

GATEWAY = ("198.19.255.180", 2222)
JUMP_HOST = "198.18.133.36"
MGMT_MASK, MGMT_GW = "255.255.192.0", "198.18.128.1"
TURN_LIMIT = 170        # seconds after GO, for everything except a wipe (host TURN_WAIT is 200)
PORT_WAIT = 60          # a management port that was just enabled gets this long to pass traffic
WIPE_LIMIT = 75         # extra seconds once a wipe has begun

PROMPT = r"[\w\-().]+[>#]\s*$"
# The console gateway closes the session the SECOND time it is sent a line containing a
# lowercase "x" (found 2027-01-01; any word, any order, once is fine, capital X is fine).
# So nothing typed on the console may contain one: EXEC in capitals, a wildcard for
# iosxe_config.txt, and "end" instead of exit-address-family.
ERASE_FILES = ["flash:nvram_config", "flash:nvram_config_bkup", "flash:vlan.dat", "flash:pnp-info",
               "flash:pnp-tech", "flash:.dbpersist", "flash:.prst_sync", "flash:ios*_config.t*",
               "flash:dc_profile_dir", "flash:nve_cfg.json", "flash:evpn_cfg.json", "flash:.evpn",
               "flash:dnac_evpn.cfg"]


class Stop(Exception):
    """End the turn with this outcome: retry | dropped | late | wrong_device | unproven |
    no_login | failed. The host sees dropped and late as retry; only `dropped` may be
    followed by a reconnect inside the same turn."""
    def __init__(self, outcome, detail):
        super().__init__(detail)
        self.outcome, self.detail = outcome, detail


# 17.12 will not leave the first-boot setup dialog without an enable secret (Ctrl-C does not
# work). It is typed, then thrown away with "[0] ... without saving". Derived, not random, so
# a later session can still get in if this one drops half way. Hex: never an "x".
SETUP_SECRET = "Tmp9" + hashlib.sha256(("setup-dialog:" + LAB_PASS).encode()).hexdigest()[:12]
_secrets = [LAB_PASS, SETUP_SECRET]


def mask(text: str) -> str:
    for v in _secrets:
        if v:
            text = text.replace(v, "<masked>")
    return re.sub(r"(?im)((?:password|secret|community)\s+(?:\d\s+)?)\S+", r"\1<masked>", text)


def emit(event: str, **kw):
    print("@@" + json.dumps({"event": event, **kw}), flush=True)


def say(msg):
    print(mask(str(msg)), flush=True)


# ── session.xml ───────────────────────────────────────────────────────────────

def parse_session(xml_text: str) -> tuple:
    """({role: device_id}, gateway password) from C:\\dcloud\\session.xml."""
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml_text.lstrip("\ufeff").encode())
    by_dev = {info["dev"]: role for role, info in ROLES.items()}
    ids = {}
    for d in root.iter("device"):
        m = re.search(r"C9300-(\d)(?:\D|$)", d.findtext("name") or "")
        did = (d.findtext("id") or "").strip()
        if m and m.group(1) in by_dev and did.isdigit():
            role = by_dev[m.group(1)]
            if role in ids:
                raise ValueError(f"two devices for {role} in session.xml")
            ids[role] = did
    pw = (root.findtext("anycpwd") or "").strip()
    if pw:
        _secrets.append(pw)
    return ids, pw


def read_session(tries=14) -> tuple:
    """WinRM to the jump host stalls at times, so many short tries beat one long one."""
    import winrm
    last = ""
    for i in range(tries):
        try:
            s = winrm.Session(JUMP_HOST, auth=("administrator", LAB_PASS), transport="ntlm",
                              read_timeout_sec=6, operation_timeout_sec=5)
            r = s.run_cmd("type", [r"C:\dcloud\session.xml"])
            ids, pw = parse_session(r.std_out.decode("utf-8", "replace"))
            if ids and pw:
                return ids, pw
            last = "no C9300 devices or no console password in session.xml"
        except Exception as e:  # requests/winrm/XML errors: all mean "try again"
            last = type(e).__name__
        time.sleep(1)
    raise Stop("failed", f"could not read session.xml on the jump host after {tries} tries ({last})")


# ── identity ──────────────────────────────────────────────────────────────────

_MAC = re.compile(r"\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b", re.I)


def macs(text: str) -> set:
    return {m.lower() for m in _MAC.findall(text)} - {"ffff.ffff.ffff", "0000.0000.0000"}


def serial_of(show_version: str) -> str:
    m = re.search(r"System Serial Number\s*:\s*(\S+)", show_version, re.I)
    return m.group(1).upper() if m else ""


def judge_identity(serial: str, device_id: str, known: dict, neighbour_macs: set,
                   console_macs: set) -> tuple:
    """(verdict, why); verdict is ok | wrong_device | unproven. Pure, so it is tested."""
    if not serial:
        return "unproven", "the switch did not report a serial number"
    owner = next((d for d, s in known.items() if s == serial), None)
    want = known.get(device_id)
    if want:
        if want == serial:
            return "ok", f"serial {serial} matches the record for device {device_id}"
        return "wrong_device", f"expected {want}, the gateway connected to {serial}"
    if owner:
        return "wrong_device", f"{serial} is device {owner}, not {device_id}"
    shared = neighbour_macs & console_macs
    if shared:
        return "ok", f"serial {serial}: it sees this POD's own switch {sorted(shared)[0]}"
    return "unproven", (f"no serial on record for device {device_id} and {serial} does not see "
                        f"this POD's other switches")


def ssh_facts(role: str) -> dict:
    """{'serial', 'macs'} of a switch that answers SSH; {} if it does not."""
    import onboard_router as o
    try:
        client, shell = o.ssh_switch(ROLES[role]["ip"])
    except Exception:  # dead or unreachable neighbour: simply no evidence from it
        return {}
    try:
        ver = o.switch_cmd(shell, "show version | include System Serial", timeout=4)
        ifs = o.switch_cmd(shell, "show interfaces | include address is", timeout=8)
        return {"serial": serial_of(ver),
                "macs": {m.lower() for m in re.findall(r"address is ([0-9a-f.]{14})", ifs, re.I)}
                        - {"0000.0000.0000"}}
    finally:
        client.close()


# ── console session ───────────────────────────────────────────────────────────

class Console:
    def __init__(self, device_id, password):
        import paramiko
        self.tr = paramiko.Transport(GATEWAY)
        self.tr.banner_timeout = 8
        try:
            self.tr.start_client(timeout=8)
            self.tr.auth_password(f"device={device_id}", password)
            self.ch = self.tr.open_session(timeout=8)
            self.ch.get_pty("vt100", 200, 50)
            self.ch.invoke_shell()
        except (paramiko.SSHException, OSError, EOFError) as e:
            self.tr.close()
            raise Stop("retry", f"console gateway refused the session ({type(e).__name__})") from e

    def read(self, seconds=3.0, until=None) -> str:
        buf, end = "", time.time() + seconds
        while time.time() < end:
            if self.ch.recv_ready():
                buf += self.ch.recv(65535).decode("utf-8", "replace")
                if until and re.search(until, buf):
                    break
            elif self.ch.closed:
                break
            else:
                time.sleep(0.05)
        return buf

    def send(self, text):
        if self.ch.closed:
            raise Stop("dropped", "the console gateway dropped the session")
        self.ch.send(text)

    def cmd(self, text, seconds=15.0, until=r"[\r\n]" + PROMPT) -> str:
        self.send(text + "\r")
        out = self.read(seconds, until)
        if self.ch.closed:
            raise Stop("dropped", "the console gateway dropped the session")
        return out

    def close(self):
        self.tr.close()


SETUP_PROMPTS = [                                 # first-boot setup: (on screen, what to type)
    (r"initial configuration dialog\?[^\]]*\]:", "no"),
    (r"(Enter|Confirm) enable secret:", SETUP_SECRET),
    (r"Enter your selection \[\d\]:", "0"),     # leave without saving; Enter alone would SAVE
    (r"terminate autoinstall\?[^\]]*\]:", "yes"),
]
_BOOT_NOISE = re.compile(r"[\r\n]+(?:\*?\w{3} +\d+ [\d:.]+: %|%|Autoinstall|Acquired)[^\r\n]*")


def leave_setup(c, seen) -> str:
    """Answer the setup dialog until it is gone. Boot messages can follow a prompt, so
    they are ignored. Returns the last screen; types nothing when no dialog is there."""
    for _ in range(10):
        screen = _BOOT_NOISE.sub("", seen)
        answer = next((a for rx, a in SETUP_PROMPTS if re.search(rx + r"\s*$", screen)), None)
        if answer is None:
            break
        c.send(answer + "\r")
        seen = c.read(20, r"(secret:|\]:|RETURN to get started[^\r\n]*|[\r\n][\w\-.]+[>#])\s*$")
    return seen


def reach_exec(c) -> None:
    """Get to a privileged prompt. Types the lab password ONLY at a password
    prompt, and nothing at all at a prompt it does not recognise."""
    first = c.read(14, r"timeout!|(Username:|" + PROMPT + r"|\]:)\s*$")
    if "timeout!" in first:
        raise Stop("retry", "the console gateway timed out")
    end = time.time() + 15
    while time.time() < end:                      # let replayed log output finish
        more = c.read(1.2)
        if not more:
            break
        first += more
    leave_setup(c, first)                         # before any Enter: see SETUP_PROMPTS
    seen = ""
    for _ in range(8):
        c.send("\r")
        seen = c.read(4, r"(Username:|assword:|rommon[^\r\n]*>|switch:|\]:|[>#])\s*$")
        if re.search(r"rommon|switch:\s*$", seen, re.I):
            raise Stop("failed", "the switch is in ROMMON (no operating system running)")
        seen = leave_setup(c, seen)
        if re.search(r"(Username:|assword:|[>#])\s*$", seen):
            break
    if re.search(r"Username:\s*$", seen):
        c.send("netadmin\r")
        seen = c.read(6, r"assword:\s*$")
    if re.search(r"assword:\s*$", seen):
        c.send(LAB_PASS + "\r")
        seen = c.read(10, r"([>#]|Username:|assword:)\s*$")
        if not re.search(r"[>#]\s*$", seen):
            raise Stop("no_login", "the console does not accept the lab login; it needs password recovery by hand")
    if not re.search(PROMPT, seen):
        raise Stop("retry", "no usable prompt on the console" + (
            "" if not seen.strip() else f" (last text: {mask(seen).strip()[-80:]!r})"))
    if re.search(r">\s*$", seen):
        c.send("enable\r")
        seen = c.read(6, r"(assword:|[>#])\s*$")
        if re.search(r"assword:\s*$", seen):
            c.send(LAB_PASS + "\r")
            seen = c.read(6, r"(assword:|[>#])\s*$")
        if re.search(r"assword:\s*$", seen):      # a setup dialog someone finished half way
            c.send(SETUP_SECRET + "\r")
            seen = c.read(6, r"(assword:|[>#])\s*$")
        if not re.search(r"#\s*$", seen):
            raise Stop("no_login", "the console login works but not the enable password; it needs password recovery by hand")
    if "(config" in seen:
        c.cmd("end", 5)
    c.cmd("terminal length 0", 5)


def console_macs(c, role) -> set:
    """MACs this switch sees: its own POD's switches, by ARP and on its ports."""
    for other, info in ROLES.items():
        if other != role:
            c.cmd(f"ping vrf Mgmt-vrf {info['ip']} repeat 2 timeout 1", 6)
    return (macs(c.cmd("show ip arp vrf Mgmt-vrf", 6)) | macs(c.cmd("show ip arp", 6))
            | macs(c.cmd("show mac address-table dynamic", 8)))


def connect(role, device_id, password, known, neighbour_macs, expect_serial=""):
    """Open the console and prove which switch it is. Returns (console, serial)."""
    c = Console(device_id, password)
    try:
        reach_exec(c)
        serial = serial_of(c.cmd("show version | include System Serial", 8))
        if expect_serial:                         # reconnect inside the same turn
            if serial != expect_serial:
                raise Stop("wrong_device", f"expected {expect_serial}, the gateway reconnected to {serial or '?'}")
            return c, serial
        seen = set() if device_id in known or not serial else console_macs(c, role)
        verdict, why = judge_identity(serial, device_id, known, neighbour_macs, seen)
        say(f"identity: {verdict}: {why}")
        if verdict != "ok":
            raise Stop(verdict, why)
        return c, serial
    except BaseException:
        c.close()
        raise


# ── what gets typed ───────────────────────────────────────────────────────────

def access_blocks(role: str) -> list:
    """Just enough config for SSH as netadmin. Never saved: the SSH reset that
    follows erases it. Blocks can be repeated after a dropped session."""
    info = ROLES[role]
    return [
        ["no logging console", "no ip domain lookup", f"hostname {info['hostname']}",
         "ip domain name corp.pseudoco.com"],
        [f"username netadmin privilege 15 password {LAB_PASS}", "aaa new-model",
         "aaa authentication login default local", "aaa authorization EXEC default local"],
        ["vrf definition Mgmt-vrf", "address-family ipv4"],
        ["interface GigabitEthernet0/0", "vrf forwarding Mgmt-vrf",
         f"ip address {info['ip']} {MGMT_MASK}", "no shutdown"],
        [f"ip route vrf Mgmt-vrf 0.0.0.0 0.0.0.0 {MGMT_GW}", "ip ssh version 2",
         "line vty 0 4", "transport input ssh"],
    ]


def _config_block(c, lines):
    c.cmd("configure terminal", 5)
    for line in lines:
        out = c.cmd(line, 8)
        m = re.search(r"%\s?(Invalid|Incomplete|Ambiguous|Error)[^\r\n]*", out)
        if m:
            c.cmd("end", 5)
            raise Stop("failed", f"the switch rejected '{mask(line)}': {m.group(0)}")
    c.cmd("end", 5)


def ssh_works(role, tries=4) -> bool:
    import paramiko
    for i in range(tries):
        cl = paramiko.SSHClient()
        cl.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            cl.connect(ROLES[role]["ip"], username="netadmin", password=LAB_PASS, look_for_keys=False,
                       allow_agent=False, timeout=5, banner_timeout=8, auth_timeout=8)
            return True
        except (paramiko.SSHException, OSError, EOFError):
            time.sleep(2)
        finally:
            cl.close()
    return False


def give_access(role, c, reopen):
    """Type the access blocks, reconnecting (with a new serial check) on a drop."""
    todo, drops = access_blocks(role), 0
    while todo:
        try:
            _config_block(c, todo[0])
            todo.pop(0)
        except Stop as e:
            drops += 1
            if e.outcome != "dropped" or drops > 2:
                raise
            say(f"session dropped, reconnecting ({drops})")
            c.close()
            c = reopen()
    c.cmd("configure terminal", 5)
    c.send("crypto key generate rsa modulus 2048\r")
    out = c.read(40, r"(\[yes/no\]:|\(config\)#)\s*$")
    if re.search(r"\[yes/no\]:\s*$", out):
        c.cmd("no", 5)                            # keys exist already: keep them
    c.cmd("end", 5)
    return c


def ssh_blocked(role, c) -> bool:
    """False once SSH works; True only when erasing the old config is the right answer.

    A port that was just enabled takes up to a minute to pass traffic, and that must
    never look like a blocked login. So: three gateway replies with SSH still refused,
    or no reply for PORT_WAIT although the port has link. No link, or the POD's own
    VPN being down, is not something an erase can fix, so those stop the turn."""
    end, answered = time.time() + PORT_WAIT, 0
    while True:
        out = c.cmd(f"ping vrf Mgmt-vrf {MGMT_GW} repeat 3 timeout 1", 8)
        answered += bool(re.search(r"Success rate is [1-9]", out))
        if ssh_works(role, 1):
            return False
        if answered >= 3 or time.time() >= end:
            break
    try:
        socket.create_connection((JUMP_HOST, 5985), 6).close()
    except OSError as e:
        raise Stop("retry", "the POD's own network stopped answering; nothing was erased") from e
    if answered >= 3:
        say("the switch reaches its gateway but refuses SSH")
        return True
    out = c.cmd("show ip interface brief | include GigabitEthernet0/0", 8)
    if not re.search(r"GigabitEthernet0/0\s.*\bup\s+up\b", out):
        raise Stop("failed", "the management port has no link, so this is cabling or the "
                             "upstream port, not the config; nothing was erased")
    say(f"the management port is up but has reached nothing for {PORT_WAIT}s")
    return True


def _wipe_stop(c, detail) -> Stop:
    """A dropped session proves nothing about the erase, so that is a retry."""
    if c.ch.closed:
        return Stop("dropped", "the console gateway dropped the session during the erase")
    return Stop("failed", detail)


def wipe(c):
    """write erase + leftover files + reload. Past this point the turn is not interrupted."""
    emit("critical")
    signal.alarm(WIPE_LIMIT)
    c.send("write erase\r")
    if not re.search(r"confirm\]\s*$", c.read(10, r"confirm\]\s*$")):
        raise _wipe_stop(c, "write erase did not ask for confirmation; nothing was erased")
    out = c.cmd("", 20)
    if "complete" not in out.lower() and "[OK]" not in out:
        raise _wipe_stop(c, "write erase was not confirmed by the switch")
    for f in ERASE_FILES:
        c.cmd(f"delete /force /recursive {f}", 6)
    c.send("reload\r")
    out = c.read(10, r"(yes/no\]:|confirm\])\s*$")
    if re.search(r"yes/no\]:\s*$", out):
        c.send("no\r")                            # do not save the running config
        out = c.read(10, r"confirm\]\s*$")
    if not re.search(r"confirm\]\s*$", out):
        raise _wipe_stop(c, "the config is erased but the reload did not start")
    c.send("\r")
    c.read(3)


# ── commands ──────────────────────────────────────────────────────────────────

def run_turn(role: str, allow_wipe: bool):
    import hostdb
    from concurrent.futures import ThreadPoolExecutor
    others = [r for r in ROLES if r != role]
    with ThreadPoolExecutor(3) as ex:
        facts = ex.map(ssh_facts, others)
        ids, pw = read_session()
        neighbour = set().union(*[f.get("macs", set()) for f in facts])
    if role not in ids:
        raise Stop("failed", f"session.xml lists no device for {ROLES[role]['name']}")
    device = ids[role]
    known = hostdb.call("switch_serial_map")

    emit("ready", device=device)
    if sys.stdin.readline().strip() != "GO":      # EOF: the dashboard has gone away
        raise Stop("retry", "the turn was not granted")

    def _late(*_):
        raise Stop("late", "the console turn ran out of time")
    signal.signal(signal.SIGALRM, _late)
    signal.alarm(TURN_LIMIT)
    c, serial = connect(role, device, pw, known, neighbour)
    emit("serial", serial=serial)
    try:
        if device not in known:
            hostdb.call("switch_serial_set", device_id=device, serial=serial, role=role,
                        pod_id=os.environ.get("POD_ID", ""), source="console")
        c = give_access(role, c, lambda: connect(role, device, pw, known, neighbour, serial)[0])
        if not ssh_blocked(role, c):
            return "access", f"SSH access restored on {serial}"
        if not allow_wipe:
            raise Stop("failed", "SSH still does not work after the config was erased")
        wipe(c)
        return "wiped", f"old config erased from the console on {serial}; the switch is reloading"
    finally:
        signal.alarm(0)
        c.close()


def run_check():
    """All three checks at once. One crashing check is a result, not a crash."""
    from concurrent.futures import ThreadPoolExecutor
    import onboard_router as o

    def one(role):
        try:
            ok, text = o.run_switch_checks(f"verify_{role}")
            return role, [bool(ok), text]
        except Exception as e:  # a socket error mid-check counts as unreachable
            return role, [False, f"CHECK ERROR: {type(e).__name__}: {e}"]
    with ThreadPoolExecutor(3) as ex:
        emit("result", checks=dict(ex.map(one, ROLES)))


def run_routes():
    """Read-only: never reloads the HQ router, unlike phase_route_verification."""
    import onboard_router as o
    total = len(o.ROUTE_VRF10_EXPECTED)
    try:
        out = o._get_vrf10_routes()
    except Exception as e:
        emit("result", complete=False, text=f"WARN|found=0/{total}|missing=ssh_error|reloaded=no|err={type(e).__name__}")
        return
    missing = [p for p in o.ROUTE_VRF10_EXPECTED if p not in out]
    head = (f"WARN|found={total - len(missing)}/{total}|missing={','.join(missing)}|reloaded=no" if missing
            else f"PASS|found={total}/{total}|reloaded=no")
    emit("result", complete=not missing, text=head + o._ROUTE_SEP + out)


def record():
    """Remember which serial belongs to which device ID, while SSH proves it."""
    import hostdb
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(3) as ex:
        facts = dict(zip(ROLES, ex.map(ssh_facts, ROLES)))
    ids, _ = read_session()
    saved = []
    for role, f in facts.items():
        if f.get("serial") and role in ids:
            hostdb.call("switch_serial_set", device_id=ids[role], serial=f["serial"], role=role,
                        pod_id=os.environ.get("POD_ID", ""), source="ssh")
            saved.append(f"{ROLES[role]['name']}={f['serial']} (device {ids[role]})")
    return saved


def main(argv):
    mode = argv[0]
    try:
        if mode == "check":
            run_check()
        elif mode == "routes":
            run_routes()
        elif mode == "record":
            emit("result", saved=record())
        elif mode == "turn":
            outcome, detail = run_turn(argv[1], argv[2] == "1")
            emit("result", outcome=outcome, detail=mask(detail))
        else:
            sys.exit(f"unknown mode {mode!r}")
    except Stop as e:
        emit("result", outcome="retry" if e.outcome in ("dropped", "late") else e.outcome, detail=mask(e.detail))


if __name__ == "__main__":
    main(sys.argv[1:])
