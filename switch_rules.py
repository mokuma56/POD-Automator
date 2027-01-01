"""Rules for deciding whether a lab switch needs a repair. No I/O, no lab access.

Shared by the pipeline container (onboard.py / onboard_router.py), the console
container (switch_console.py) and the host coordinator (switch_repair.py).

"Leftover config" = anything in the running config that is not base config. It is
found by comparing a normalised `show running-config` with a saved clean copy in
switch_clean_configs/<role>.txt. Secrets are masked in both, and never stored.
"""
import os
import re

ROLES = {
    # dev = the digit in the dCloud device name (EN-SDA-C9300-<dev>-P02)
    "leaf1":        {"name": "Leaf 1",       "ip": "198.18.128.22", "hostname": "Site_105-Leaf1",        "dev": "1"},
    "leaf2":        {"name": "Leaf 2",       "ip": "198.18.128.23", "hostname": "Site_105-Leaf2",        "dev": "2"},
    "border_spine": {"name": "Border Spine", "ip": "198.18.128.24", "hostname": "Site_105-Border-Spine", "dev": "3"},
}
LEAVES = ("leaf1", "leaf2")
STEP_TO_ROLE = {f"verify_{r}": r for r in ROLES}

# Never repaired, by any path: always-on lab with its own dedicated setup.
PROTECTED_PODS = frozenset({"POD-45"})

# The full compare only reports until it has been seen on a multi-POD event.
# True = a leftover line fails the switch check and so triggers a reset.
ENFORCE_FULL_COMPARE = False

CLEAN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "switch_clean_configs")

# Lines that legitimately differ between clean switches (measured on PODs 1-3).
_IGNORE = re.compile(
    r"^(version |crypto pki |ip domain[ -]name |boot system |boot-(start|end)-marker"
    r"|interface Vlan1 >> (no )?shutdown|switch \d+ provision |license udi |ntp clock-period"
    r"|diagnostic bootup|memory free )", re.I)
_SECRET = re.compile(r"((?:password|secret|community|key|md5)\s+).*", re.I)


def normalise(running_config: str) -> list:
    """Config lines as 'section >> line', secrets masked, noise removed."""
    section, out = "", []
    for raw in running_config.replace("\r", "").splitlines():
        line = raw.rstrip()
        if (not line or line.strip() in ("!", "end") or line.startswith("!")
                or line.startswith(("Building configuration", "Current configuration"))
                or "show running-config" in line or re.match(r"^[\w\-().]+[>#]\s*$", line)):
            continue
        if re.match(r"\s+[0-9A-F]{8} ", line) or re.match(r"\s+quit$", line):
            continue                                   # certificate body
        if line[0] != " ":
            section, full = line, line
        else:
            full = f"{section} >> {line.strip()}"
        full = _SECRET.sub(r"\1<masked>", full)
        if not _IGNORE.match(full):
            out.append(full)
    return out


def load_clean(role: str) -> list:
    try:
        with open(os.path.join(CLEAN_DIR, f"{role}.txt")) as fh:
            return [l.rstrip("\n") for l in fh if l.strip() and not l.startswith("#")]
    except OSError:
        return []


def leftovers(role: str, running_config: str, clean: list | None = None) -> tuple:
    """(extra, missing) lines against the clean copy; ([], []) if there is none."""
    clean = load_clean(role) if clean is None else clean
    if not clean:
        return [], []
    have = normalise(running_config)
    cs, hs = set(clean), set(have)
    return ([l for l in have if l not in cs], [l for l in clean if l not in hs])


def _summarise(lines: list, limit: int = 4) -> str:
    """Short text for a result string. '|' separates checks there and the word
    FAIL decides the verdict, so neither may come from a config line."""
    tops = []
    for l in lines:
        top = l.split(" >> ")[0]
        if top not in tops:
            tops.append(top)
    text = ", ".join(t[:60] for t in tops[:limit])
    if len(tops) > limit:
        text += f" and {len(tops) - limit} more"
    return re.sub(r"fail", "f-ail", text.replace("|", "/"), flags=re.I)


def base_config_verdict(role: str, running_config: str, enforce: bool | None = None) -> str:
    """One 'PASS: …' / 'FAIL: …' part for run_switch_checks."""
    enforce = ENFORCE_FULL_COMPARE if enforce is None else enforce
    rc = running_config.replace("\r", "")
    if not re.search(r"(?m)^end\s*$", rc):
        return "PASS: config compare not run (running config was not read completely)"
    bad = []
    m = re.search(r"(?m)^hostname (\S+)", rc)
    if not m or m.group(1) != ROLES[role]["hostname"]:
        bad.append(f"hostname {m.group(1) if m else 'missing'}")
    if not re.search(r"(?m)^interface Loopback0\s*$", rc):
        bad.append("Loopback0 missing")
    if re.search(r"(?mi)^interface nve", rc):
        bad.append("interface nve")
    if re.search(r"(?m)^dot1x system-auth-control", rc):
        bad.append("dot1x system-auth-control")
    extra, missing = leftovers(role, rc)
    if bad or (enforce and (extra or missing)):
        what = bad + ([_summarise(extra)] if extra else [])
        if missing and not extra:
            what.append("missing: " + _summarise(missing))
        return "FAIL: leftover config: " + _summarise(what, 8)
    if extra or missing:
        text = []
        if extra:
            text.append("extra: " + _summarise(extra))
        if missing:
            text.append("missing: " + _summarise(missing))
        return "PASS: base config OK, differs from the clean copy (report only) " + "; ".join(text)
    return "PASS: base config clean"


# ── classification of a switch check result ───────────────────────────────────

def strip_warn(result: str) -> str:
    r = (result or "").strip()
    return r[len("WARN:"):].strip() if r.startswith("WARN:") else r


def classify(result: str) -> dict:
    """{'kind', 'reason'} for a run_switch_checks result.

    kind: ok | unreachable | version | neighbors | config
      version   = only the software version is wrong; a reset cannot fix that
      neighbors = only the OSPF neighbour count is wrong; often a dead leaf
    """
    text = strip_warn(result)
    fails = [p.strip()[len("FAIL:"):].strip() for p in text.split("|")
             if p.strip().startswith("FAIL:")]
    if fails:
        real = [f for f in fails if not f.startswith("Version")]
        if not real:
            return {"kind": "version", "reason": fails[0]}
        if all("OSPF neighbors" in f for f in real):
            return {"kind": "neighbors", "reason": "; ".join(real)}
        return {"kind": "config", "reason": "; ".join(real)[:400]}
    if "PASS:" in text:
        return {"kind": "ok", "reason": ""}
    # No verdict at all: SSH FAILED, a socket error raised mid-check, a timeout.
    return {"kind": "unreachable", "reason": (text or "no answer")[:300]}


REPAIRABLE = frozenset({"unreachable", "neighbors", "config"})
