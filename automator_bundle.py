"""Copy this Mac's automator keys to another proctor's Mac (option B, PLAN_AUTOMATOR_ALL_CARDS.md).

Export (owner's Mac, in a terminal; the passphrase is typed there and never stored):
  uv run python3 automator_bundle.py export ~/Desktop/automator.olab
Import (proctor's Mac): dashboard home page → Automator Keys, under Org Credentials (upload + passphrase), or
  uv run python3 automator_bundle.py import ~/Downloads/automator.olab

Send the file and the passphrase by different channels. The bundle holds the automator IdP key and cert,
envs.json, automator.json and every duo/<org>.json: whoever opens it can sign in as the automator to every org
our IdP manages. Revocation = new key + cert in every org's Cloud Control IdP, then re-export.
"""
from __future__ import annotations

import base64
import getpass
import json
import os
import re
import sys
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import automator_sso

FORMAT = "one-lab-automator-bundle"
NAME_RE = re.compile(r"(idp\.key|idp\.crt|envs\.json|automator\.json|duo/\d{3,4}\.json)")
REQUIRED = ("idp.key", "idp.crt", "envs.json", "automator.json")
MIN_PASSPHRASE = 12
MAX_BUNDLE = 2 * 1024 * 1024
_N, _R, _P = 2 ** 15, 8, 1


class BundleError(ValueError):
    pass


def _fernet(passphrase: str, salt: bytes, n: int = _N, r: int = _R, p: int = _P) -> Fernet:
    key = Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def collect(home: Path | None = None) -> dict:
    home = home or automator_sso.HOME
    files = {}
    for name in REQUIRED:
        if not (home / name).exists():
            raise BundleError(f"{home / name} missing: nothing to export")
        files[name] = (home / name).read_bytes()
    for p in sorted((home / "duo").glob("*.json")) if (home / "duo").exists() else []:
        rel = f"duo/{p.name}"
        if NAME_RE.fullmatch(rel):
            files[rel] = p.read_bytes()
    return files


def seal(files: dict, passphrase: str) -> bytes:
    if len(passphrase) < MIN_PASSPHRASE:
        raise BundleError(f"passphrase must be at least {MIN_PASSPHRASE} characters")
    salt = os.urandom(16)
    payload = json.dumps({"created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                          "files": {k: base64.b64encode(v).decode() for k, v in files.items()}}).encode()
    token = _fernet(passphrase, salt).encrypt(payload)
    return json.dumps({"format": FORMAT, "v": 1, "kdf": "scrypt", "n": _N, "r": _R, "p": _P,
                       "salt": base64.b64encode(salt).decode(), "data": token.decode()}).encode()


def unseal(blob: bytes, passphrase: str) -> tuple[dict, str]:
    if len(blob) > MAX_BUNDLE:
        raise BundleError("file too large to be an automator bundle")
    try:
        outer = json.loads(blob)
    except (ValueError, UnicodeDecodeError):
        raise BundleError("not an automator bundle") from None
    if not isinstance(outer, dict) or outer.get("format") != FORMAT or outer.get("v") != 1:
        raise BundleError("not an automator bundle")
    n, r, p = int(outer.get("n", 0)), int(outer.get("r", 0)), int(outer.get("p", 0))
    if not (2 ** 14 <= n <= 2 ** 20 and 1 <= r <= 16 and 1 <= p <= 4):
        raise BundleError("bundle has unexpected key-derivation settings")
    try:
        inner = json.loads(_fernet(passphrase, base64.b64decode(outer["salt"]), n, r, p).decrypt(
            outer["data"].encode()))
    except InvalidToken:
        raise BundleError("wrong passphrase, or the file is damaged") from None
    files = {}
    for name, b64 in (inner.get("files") or {}).items():
        if not NAME_RE.fullmatch(name):
            raise BundleError(f"bundle contains an unexpected file name: {name!r}")
        files[name] = base64.b64decode(b64)
    missing = [k for k in REQUIRED if k not in files]
    if missing:
        raise BundleError(f"bundle lacks {', '.join(missing)}")
    if b"PRIVATE KEY-----" not in files["idp.key"] or b"BEGIN CERTIFICATE" not in files["idp.crt"]:
        raise BundleError("bundle key/cert are not PEM")
    for name, data in files.items():
        if name.endswith(".json"):
            try:
                json.loads(data)
            except ValueError:
                raise BundleError(f"{name} in the bundle is not valid JSON") from None
    return files, str(inner.get("created", "?"))


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def install(files: dict, home: Path | None = None) -> dict:
    """Write the files (600, folders 700). A file that differs from the bundle's is kept as
    <name>.pre-import-<time>. Org files missing from the bundle are left alone."""
    home = home or automator_sso.HOME
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for d in (home, home / "duo"):
        d.mkdir(mode=0o700, exist_ok=True)
        d.chmod(0o700)
    changed, same, kept = [], [], []
    for name, data in files.items():
        dst = home / name
        if dst.exists():
            if dst.read_bytes() == data:
                same.append(name)
                dst.chmod(0o600)
                continue
            bak = dst.with_name(f"{dst.name}.pre-import-{stamp}")
            _write_private(bak, dst.read_bytes())
            kept.append(name)
        _write_private(dst, data)
        changed.append(name)
    return {"written": changed, "unchanged": same, "backed_up": kept}


def import_bundle(blob: bytes, passphrase: str, home: Path | None = None) -> dict:
    files, created = unseal(blob, passphrase)
    res = install(files, home)
    envs = json.loads(files["envs.json"])
    res.update(created=created, orgs=sorted(envs), org_files=sorted(Path(n).stem for n in files if n.startswith("duo/")))
    return res


def _cli() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in ("export", "import"):
        sys.exit(__doc__)
    path = Path(sys.argv[2]).expanduser()
    if sys.argv[1] == "export":
        files = collect()
        pw = getpass.getpass("Bundle passphrase (12+ characters): ")
        if pw != getpass.getpass("Again: "):
            sys.exit("passphrases differ")
        if path.exists():
            sys.exit(f"{path} exists; choose a new name")
        _write_private(path, seal(files, pw))
        orgs = sorted(json.loads(files["envs.json"]))
        print(f"wrote {path} (600): {len(orgs)} orgs, org files: "
              f"{', '.join(Path(n).stem for n in files if n.startswith('duo/')) or 'none'}")
    else:
        res = import_bundle(path.read_bytes(), getpass.getpass("Bundle passphrase: "))
        print(f"imported bundle from {res['created']}: {len(res['orgs'])} orgs, org files: "
              f"{', '.join(res['org_files']) or 'none'}; written {len(res['written'])}, unchanged "
              f"{len(res['unchanged'])}, previous copies kept for {', '.join(res['backed_up']) or 'none'}")


if __name__ == "__main__":
    try:
        _cli()
    except BundleError as e:
        sys.exit(f"error: {e}")
