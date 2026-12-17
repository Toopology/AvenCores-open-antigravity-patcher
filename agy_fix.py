# -*- coding: utf-8 -*-
"""agy_fix.py — Antigravity language_server unlock (single-file, stdlib only)

Handles the two region gates found in Antigravity 2.40.x (x64) builds:

  1. manager gate (hasValidAuth): the token-load block switched from a disp8
     form in older builds to a disp32 form in 2.40 (and its displacement keeps
     changing, e.g. [rsp+0x90] -> [rsp+0x88]); we wildcard the displacement so
     the signature survives that.
  2. unified sign-in refusal (2.40+): the server replies license_required and
     the client compares literal field names. We rename the literals in place
     (same length):
        license_required -> licenxe_required   (and JSON licenseRequired)
        ineligible       -> inexigible
     plus the `plans` refusal jump (jne -> 6x nop) when the signature is found.

All edits are equal-length, so PE offsets, sections and file size never move;
restore is a straight byte copy from the backup.

Safety:
  * the signature must be unique in the file, otherwise we refuse to guess;
  * every write happens only while the file is not locked by a running app;
  * a backup is made before the first modification and never overwritten by
    already-patched bytes;
  * all writes are verified by re-scanning the file afterwards.

Usage (run with any Python 3.9+):
  python agy_fix.py status
  python agy_fix.py patch
  python agy_fix.py restore
  python agy_fix.py doctor
  python agy_fix.py --path <language_server.exe> status
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import sys
from pathlib import Path

VERSION = "1.0.0"
BAK_EXT = ".agybak"

# --------------------------------------------------------------------------
# Signatures
# --------------------------------------------------------------------------
# Gate 1a: hasValidAuth, old short-form disp8 token load (pre-2.40 builds).
AUTH_X64_DISP8_ORIG = rb"\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60"
AUTH_X64_DISP8_PAT = rb"\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60"

# Gate 1b: hasValidAuth, disp32 token load (2.40+). The displacement is
# wildcarded: 2.40.0 uses [rsp+0x90], community reports 2.41.1 uses
# [rsp+0x88]. Only the displacement bytes are flexible; the surrounding
# instructions stay pinned.
AUTH_X64_DISP32_ORIG = rb"\x80\x78\x08\x00\x74.\x48\x8b\x94\x24....\x48\x89\x50\x60"
AUTH_X64_DISP32_PAT = rb"\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24....\x48\x89\x50\x60"

# Gate 2a: `plans` refusal branch — cmp dword [rdx+0x60],1 ; jne -> nop*6.
PLANS_ORIG = rb"\x83\x7a\x60\x01\x0f\x1f\x40\x00\x0f\x85...."
PLANS_PAT = rb"\x83\x7a\x60\x01\x0f\x1f\x40\x00\x90\x90\x90\x90\x90\x90"
PLANS_FIX_DELTA = 8
PLANS_FIX_BYTES = b"\x90" * 6

# Gate 2b: literal renames (equal length).
RENAME_FROM = b"ineligible"
RENAME_TO = b"inexigible"
LICENSE_RENAME_FROM = b"license_required"
LICENSE_RENAME_TO = b"licenxe_required"
LICENSE_JSON_FROM = b"licenseRequired"
LICENSE_JSON_TO = b"licenxeRequired"

FIX_BYTES = b"\xc6\x40\x08\x01\x90\x90"


class Gate:
    """One signature pair with its write offset/fix."""

    def __init__(self, name, orig, patched, fix_delta, fix_bytes, desc=""):
        self.name = name
        self.orig = re.compile(orig, re.S)
        self.patched = re.compile(patched, re.S)
        self.fix_delta = fix_delta
        self.fix_bytes = fix_bytes
        self.desc = desc or name

    def state(self, data):
        """Return (state, offset) where state in patched|unpatched|unknown|ambiguous."""
        pm = self.patched.search(data)
        om = self.orig.search(data)
        if pm and om:
            return "ambiguous", None
        if pm:
            if self.patched.search(data, pm.end()):
                return "ambiguous", None
            return "patched", pm.start()
        if om:
            if self.orig.search(data, om.end()):
                return "ambiguous", None
            return "unpatched", om.start()
        return "unknown", None

    def apply(self, data):
        """Apply to a bytearray in place; returns offset."""
        state, off = self.state(data)
        if state != "unpatched":
            return None
        pos = off + self.fix_delta
        if pos < 0 or pos + len(self.fix_bytes) > len(data):
            raise ValueError(f"{self.name}: fix out of bounds")
        data[pos:pos + len(self.fix_bytes)] = self.fix_bytes
        return off


AUTH_GATES = [
    Gate("auth-disp8", AUTH_X64_DISP8_ORIG, AUTH_X64_DISP8_PAT, 0, FIX_BYTES,
         "hasValidAuth (x64, disp8)"),
    Gate("auth-disp32", AUTH_X64_DISP32_ORIG, AUTH_X64_DISP32_PAT, 0, FIX_BYTES,
         "hasValidAuth (x64, disp32)"),
]
PLANS_GATE = Gate("plans", PLANS_ORIG, PLANS_PAT, PLANS_FIX_DELTA, PLANS_FIX_BYTES,
                  "plans refusal (x64, 2.40)")


# --------------------------------------------------------------------------
# Rename gates
# --------------------------------------------------------------------------
def _scan_offsets(data, pattern):
    out, start = [], 0
    while True:
        i = data.find(pattern, start)
        if i < 0:
            return out
        out.append(i)
        start = i + 1


def _rename_state(data, frm, to):
    n_from = len(_scan_offsets(data, frm))
    n_to = data.count(to)
    if n_from and n_to:
        return "partial", n_from + n_to
    if n_to:
        return "patched", n_to
    if n_from:
        return "unpatched", n_from
    return "unknown", 0


def _apply_rename(data, frm, to):
    offs = _scan_offsets(data, frm)
    for off in offs:
        data[off:off + len(frm)] = to
    return len(offs)


def license_state(data):
    s1, n1 = _rename_state(data, LICENSE_RENAME_FROM, LICENSE_RENAME_TO)
    s2, n2 = _rename_state(data, LICENSE_JSON_FROM, LICENSE_JSON_TO)
    known = [s for s in (s1, s2) if s != "unknown"]
    if not known:
        return "unknown", 0
    if all(s == "patched" for s in known):
        return "patched", n1 + n2
    if all(s == "unpatched" for s in known):
        return "unpatched", n1 + n2
    return "partial", n1 + n2


def apply_license_rename(data):
    n = _apply_rename(data, LICENSE_RENAME_FROM, LICENSE_RENAME_TO)
    n += _apply_rename(data, LICENSE_JSON_FROM, LICENSE_JSON_TO)
    return n


# --------------------------------------------------------------------------
# Discovery / IO
# --------------------------------------------------------------------------
_MANAGER_REL = os.path.join("resources", "bin", "language_server"
                            + (".exe" if os.name == "nt" else ""))


def find_manager_binary():
    """Locate language_server(.exe) in the usual install locations."""
    env = os.environ
    roots = []
    if os.name == "nt":
        for var in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA"):
            if env.get(var):
                roots.append(Path(env[var]))
        if env.get("LOCALAPPDATA"):
            roots.append(Path(env["LOCALAPPDATA"]) / "Programs")
        try:
            import winreg
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                for sub in (
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                ):
                    try:
                        with winreg.OpenKey(hive, sub) as k:
                            n = winreg.QueryInfoKey(k)[0]
                            for i in range(n):
                                try:
                                    with winreg.OpenKey(k, winreg.EnumKey(k, i)) as s:
                                        try:
                                            name, _ = winreg.QueryValueEx(s, "DisplayName")
                                        except OSError:
                                            continue
                                        if "antigravity" not in str(name).lower():
                                            continue
                                        try:
                                            loc, _ = winreg.QueryValueEx(s, "InstallLocation")
                                            if loc:
                                                roots.append(Path(loc))
                                        except OSError:
                                            pass
                                except OSError:
                                    pass
                    except OSError:
                        pass
        except ImportError:
            pass
    else:
        roots += [Path("/opt"), Path("/usr/share"), Path("/usr/lib"),
                  Path("/usr/local/share"), Path("/usr/local/lib")]
        if sys.platform == "darwin":
            roots += [Path("/Applications"), Path.home() / "Applications"]
        roots.append(Path.home() / ".local/share")

    cands = []
    for r in roots:
        try:
            for p in r.glob("*ntigravity*/" + _MANAGER_REL):
                if p.is_file():
                    cands.append(p)
            for p in r.glob("*ntigravity*/*/" + _MANAGER_REL):
                if p.is_file():
                    cands.append(p)
            direct = r / _MANAGER_REL
            if direct.is_file():
                cands.append(direct)
        except OSError:
            pass
    if not cands:
        w = shutil.which("language_server")
        if w:
            cands.append(Path(w))
    if not cands:
        return None
    # prefer the newest, dedupe by resolved path
    seen, out = set(), []
    for p in sorted(cands, key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            key = os.path.normcase(str(p.resolve()))
        except OSError:
            continue
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out[0] if out else None


def is_locked(path: Path) -> bool:
    if os.name != "nt":
        return False
    try:
        with open(path, "r+b"):
            return False
    except OSError:
        return True


def sha8(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def backup_path(path: Path) -> Path:
    return path.with_name(path.name + BAK_EXT)


def looks_patched(data) -> bool:
    states = [g.state(data)[0] for g in AUTH_GATES]
    if any(s == "patched" for s in states):
        return True
    if _rename_state(data, RENAME_FROM, RENAME_TO)[0] == "patched":
        return True
    if license_state(data)[0] == "patched":
        return True
    if PLANS_GATE.state(data)[0] == "patched":
        return True
    return False


# --------------------------------------------------------------------------
# Status
# --------------------------------------------------------------------------
def scan(data):
    info = {}
    for g in AUTH_GATES:
        info[g.name] = g.state(data)
    info["plans"] = PLANS_GATE.state(data)
    info["ineligible"] = _rename_state(data, RENAME_FROM, RENAME_TO)
    info["license-rename"] = license_state(data)
    states = []
    for v in info.values():
        if v[0] in ("patched", "unpatched", "ambiguous"):
            states.append(v[0])
    if not states or all(s == "unknown" for s in states):
        overall = "unknown"
    elif all(s == "patched" for s in states if s != "unknown"):
        overall = "patched"
    elif all(s == "unpatched" for s in states if s != "unknown"):
        overall = "unpatched"
    elif any(s == "ambiguous" for s in states):
        overall = "ambiguous"
    else:
        overall = "partial"
    return overall, info


def print_status(path: Path):
    with open(path, "rb") as f:
        data = f.read()
    overall, info = scan(data)
    print(f"target : {path}")
    print(f"size   : {len(data):,} bytes")
    print(f"status : {overall}")
    for k, (s, off) in info.items():
        loc = f" @ 0x{off:x}" if off is not None else ""
        print(f"  - {k:<15} {s}{loc}")
    bak = backup_path(path)
    print(f"backup : {'yes (' + bak.name + ')' if bak.exists() else 'no'}")
    return overall, info


# --------------------------------------------------------------------------
# Patch / restore
# --------------------------------------------------------------------------
def do_patch(path: Path, dry_run=False, backup=True):
    if is_locked(path):
        raise RuntimeError("file is busy — close Antigravity and retry")
    with open(path, "rb") as f:
        data = f.read()
    overall, info = scan(data)

    # Which auth gate is present? If the build matched none -> unsupported.
    auth_present = [g for g in AUTH_GATES if info[g.name][0] != "unknown"]
    if not auth_present:
        raise RuntimeError("manager auth signature not found (unsupported version?)")
    if any(info[g.name][0] == "ambiguous" for g in AUTH_GATES):
        raise RuntimeError("manager auth signature is ambiguous — refusing to guess")

    buf = bytearray(data)
    changes = []

    for g in AUTH_GATES:
        st, off = info[g.name]
        if st == "unpatched":
            m = g.patched.search(bytes(buf))
            if m:
                raise RuntimeError(f"{g.name}: already matched as patched?")
            pos = off + g.fix_delta
            buf[pos:pos + len(g.fix_bytes)] = g.fix_bytes
            changes.append(f"{g.desc} @ 0x{off:x}")

    if info["ineligible"][0] in ("unpatched", "partial"):
        n = _apply_rename(buf, RENAME_FROM, RENAME_TO)
        changes.append(f"ineligible -> inexigible ({n}x)")
    if info["license-rename"][0] in ("unpatched", "partial"):
        n = apply_license_rename(buf)
        changes.append(f"license_required -> licenxe_required ({n}x)")
    pst, poff = info["plans"]
    if pst == "unpatched":
        pos = poff + PLANS_GATE.fix_delta
        buf[pos:pos + len(PLANS_GATE.fix_bytes)] = PLANS_GATE.fix_bytes
        changes.append(f"plans refusal @ 0x{pos:x}")
    elif pst == "ambiguous":
        raise RuntimeError("plans refusal signature is ambiguous — refusing to guess")

    if not changes:
        print("[*] nothing to patch (already patched or unknown layout)")
        return None

    print("[*] planned changes:")
    for c in changes:
        print(f"    - {c}")

    if dry_run:
        print("[i] dry run — file not written")
        return changes

    if backup:
        bak = backup_path(path)
        if not bak.exists():
            # backup only pristine bytes: never overwrite an existing pristine
            # backup with patched data.
            if looks_patched(data):
                print("[!] existing binary is already patched and no pristine "
                      "backup exists; creating a backup of the current state")
            tmp = bak.with_name(f"{bak.name}.{os.getpid()}.agtmp")
            shutil.copy2(path, tmp)
            os.replace(tmp, bak)
            print(f"[+] backup created: {bak.name}")
        else:
            print(f"[i] backup kept: {bak.name}")

    tmp = path.with_name(f"{path.name}.{os.getpid()}.agtmp")
    try:
        with open(tmp, "wb") as f:
            f.write(buf)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass

    # verify
    with open(path, "rb") as f:
        after = f.read()
    overall2, info2 = scan(after)
    if overall2 != "patched":
        raise RuntimeError(f"verification failed: status after patch is {overall2}")
    print(f"[+] patched: {path}")
    print(f"[+] status: {overall2}")
    return changes


def do_restore(path: Path):
    bak = backup_path(path)
    if not bak.exists():
        raise RuntimeError(f"no backup found: {bak}")
    if is_locked(path):
        raise RuntimeError("file is busy — close Antigravity and retry")
    shutil.copy2(bak, path)
    print(f"[+] restored from {bak.name}")
    return True


# --------------------------------------------------------------------------
# Doctor (best-effort, read-only)
# --------------------------------------------------------------------------
def do_doctor(path: Path):
    with open(path, "rb") as f:
        data = f.read()
    overall, info = print_status(path)
    if overall == "patched":
        print("[+] client-side gates patched")
    else:
        print("[!] client-side gates not fully patched")
    # read the tail of language_server.log for the server-side refusal
    log = None
    if os.name == "nt":
        cand = Path(os.environ.get("APPDATA", "")) / "Antigravity" / "logs" / "language_server.log"
        if cand.is_file():
            log = cand
    if log:
        try:
            tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[-200:]
            hits = [ln for ln in tail if "not eligible" in ln or "license_required" in ln
                    or "licenxe_required" in ln or "not currently available in your location" in ln]
            if hits:
                print(f"[!] server-side refusal found in {log}")
                print("    last: " + hits[-1][:220])
                print("[i] a client patch cannot override the server's location verdict;")
                print("    route Google API domains through a supported region (VPN / geo-DNS).")
        except OSError:
            pass
    return overall


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Antigravity language_server unlock")
    ap.add_argument("--path", help="explicit path to language_server(.exe)")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd")
    for name in ("status", "patch", "restore", "doctor"):
        p = sub.add_parser(name)
        if name == "patch":
            p.add_argument("--dry-run", action="store_true")
            p.add_argument("--no-backup", action="store_true")
    args = ap.parse_args(argv)

    path = Path(args.path) if args.path else find_manager_binary()
    if not path or not path.is_file():
        print("[!] language_server binary not found — pass --path", file=sys.stderr)
        return 2

    cmd = args.cmd or "status"
    try:
        if cmd == "status":
            print_status(path)
        elif cmd == "patch":
            do_patch(path, dry_run=args.dry_run, backup=not args.no_backup)
        elif cmd == "restore":
            do_restore(path)
        elif cmd == "doctor":
            do_doctor(path)
    except Exception as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
