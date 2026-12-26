# -*- coding: utf-8 -*-
"""Tests for agy_fix.py — run against temp copies of the real binary only.

Covers:
  1. pristine binary -> status 'unpatched'
  2. patch -> 'patched'; only the expected byte ranges change; size unchanged
  3. patch again -> no-op
  4. restore -> byte-identical to pristine
  5. already-patched (current) binary -> 'patched' and patch is a no-op
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "agy_fix.py"
PY = sys.executable
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import agy_fix as af

# Real install files on this machine (read-only sources for the tests).
BIN_DIR = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "antigravity" / "resources" / "bin"
LIVE = BIN_DIR / "language_server.exe"
PRISTINE = BIN_DIR / "language_server.exe.agybak"


def expected_diff_count(before):
    """Number of value-level byte diffs an unpatched binary should see.

    Counted from the binary itself so the test survives version changes:
    auth fix bytes, optional plans fix, and every rename occurrence.
    """
    total = 0
    for g in af.AUTH_GATES:
        st, off = g.state(before)
        if st == "unpatched":
            pos = off + g.fix_delta
            total += sum(1 for i, v in enumerate(g.fix_bytes) if before[pos + i] != v)
    pst, poff = af.PLANS_GATE.state(before)
    if pst == "unpatched":
        pos = poff + af.PLANS_GATE.fix_delta
        total += sum(1 for i, v in enumerate(af.PLANS_GATE.fix_bytes) if before[pos + i] != v)
    total += before.count(af.RENAME_FROM)
    total += before.count(af.LICENSE_RENAME_FROM) + before.count(af.LICENSE_JSON_FROM)
    return total


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def run(*args, check=True):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([PY, str(TOOL), *args], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env)
    if check and r.returncode != 0:
        print("STDOUT:", r.stdout)
        print("STDERR:", r.stderr)
        raise SystemExit(f"command failed: {args}")
    return r


def status(path):
    out = run("--path", str(path), "status").stdout
    for line in out.splitlines():
        if line.startswith("status :"):
            return line.split(":", 1)[1].strip()
    return "?"


def main():
    tmp = Path(tempfile.mkdtemp(prefix="agy_fix_test_"))
    try:
        # ---- 1. pristine ----
        p = tmp / "pristine" / "language_server.exe"
        p.parent.mkdir()
        shutil.copy2(PRISTINE, p)
        assert status(p) == "unpatched", status(p)
        print("[PASS] 1. pristine detected as unpatched")

        # ---- 2. patch ----
        before = p.read_bytes()
        r = run("--path", str(p), "patch")
        assert status(p) == "patched", status(p)
        after = p.read_bytes()
        assert len(before) == len(after), "size changed"
        diffs = [i for i in range(len(before)) if before[i] != after[i]]
        expected = expected_diff_count(before)
        assert len(diffs) == expected, f"expected {expected} diff bytes, got {len(diffs)}"
        assert (p.with_name(p.name + ".agybak")).exists(), "backup missing"
        print(f"[PASS] 2. patched, size unchanged, {len(diffs)} byte diffs, backup created")

        # ---- 3. patch again -> no-op ----
        h = sha(p)
        run("--path", str(p), "patch")
        assert sha(p) == h, "second patch changed the file"
        print("[PASS] 3. re-patch is a no-op")

        # ---- 4. restore ----
        run("--path", str(p), "restore")
        assert status(p) == "unpatched", status(p)
        assert p.read_bytes() == before, "restore not byte-identical"
        print("[PASS] 4. restore is byte-identical to pristine")

        # ---- 5. fully-patched (live) binary ----
        q = tmp / "live" / "language_server.exe"
        q.parent.mkdir()
        shutil.copy2(LIVE, q)
        assert status(q) == "patched", status(q)
        h2 = sha(q)
        out = run("--path", str(q), "patch").stdout
        assert sha(q) == h2, "patch modified an already-patched binary"
        assert "nothing to patch" in out
        print("[PASS] 5. already-patched binary detected, patch is a no-op")

        # ---- 5b. partial (auth patched, layer-2 missing) -> patch completes it ----
        auth_gate = next((g for g in af.AUTH_GATES if g.state(before)[0] == "unpatched"), None)
        if auth_gate is not None:
            r2 = tmp / "partial" / "language_server.exe"
            r2.parent.mkdir()
            st, off = auth_gate.state(before)
            buf = bytearray(before)
            pos = off + auth_gate.fix_delta
            buf[pos:pos + len(auth_gate.fix_bytes)] = auth_gate.fix_bytes
            r2.write_bytes(buf)
            assert status(r2) == "partial", status(r2)
            h4 = sha(r2)
            run("--path", str(r2), "patch")
            assert status(r2) == "patched", status(r2)
            assert sha(r2) != h4
            print("[PASS] 5b. partial binary completed to patched")
        else:
            print("[SKIP] 5b. no unpatched auth gate on pristine sample")

        # ---- 6. dry-run does not write ----
        p2 = tmp / "dry" / "language_server.exe"
        p2.parent.mkdir()
        shutil.copy2(PRISTINE, p2)
        h3 = sha(p2)
        run("--path", str(p2), "patch", "--dry-run")
        assert sha(p2) == h3, "dry-run modified the file"
        print("[PASS] 6. dry-run does not write")

        print("\nALL TESTS PASSED")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
