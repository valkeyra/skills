#!/usr/bin/env python3
"""Runs the PreToolUse hook (plugins/valkeyra/hooks/guard.py) on each case of
hook_cases.txt and on the fail-closed cases below, the same way Claude Code
starts it: `/usr/bin/python3 -I -S guard.py` with the hook input on stdin.

  python3 -I tests/test_hook.py [-v]

The fixture folder is in $TMPDIR and has fake files with fake names only (no
value). The hook reads only file names, never file contents.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, "plugins/valkeyra/hooks/guard.py")
PY = "/usr/bin/python3"
VERBOSE = "-v" in sys.argv[1:]


def make_fixture():
    fix = os.path.realpath(tempfile.mkdtemp(prefix="ks-r4-hook-"))
    files = [".env", ".env.local", ".envrc", ".env.example", ".env.sample", ".env.template", ".env.ci", ".env.bak",
             ".env.keystash", "AuthKey_TEST1234.p8", "authkey_test5678.P8", "sub/.env.production", "case/.ENV.Local",
             "clean/README.md", "pyproj/.env/pyvenv.cfg", "pyproj/app.py"]
    for rel in files:
        p = os.path.join(fix, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write("KS_R4_TEST_FAKE=not-a-secret\n")
    for rel in [".env.valkeyra", "clean/.env.valkeyra"]:
        with open(os.path.join(fix, rel), "w") as f:
            f.write("KS_R4_TEST_TOKEN=vkr://ks-r4-test/token\n")
    with open(os.path.join(fix, "README.md"), "w") as f:
        f.write("ks-r4-test\n")
    os.makedirs(os.path.join(fix, "trap"))
    os.makedirs(os.path.join(fix, "linked"))
    os.symlink("../.env", os.path.join(fix, "trap/.env.valkeyra"))
    os.symlink(".env", os.path.join(fix, "notes.txt"))
    os.symlink("../.env", os.path.join(fix, "linked/x.txt"))
    # Fix round 1 (L2): a folder that holds only a symlink to a folder with a .env file.
    os.makedirs(os.path.join(fix, "viadir"))
    os.symlink("../sub", os.path.join(fix, "viadir/inner"))
    return fix


def run_hook(stdin_bytes, hook=HOOK, cwd=None):
    p = subprocess.run([PY, "-I", "-S", hook], input=stdin_bytes, capture_output=True, timeout=20, cwd=cwd,
                       env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent-ks-r4"})
    return p


def decision(p):
    """("deny", reason) / ("allow", "") / ("bad", why) from a hook run."""
    if p.returncode == 2:
        return "deny", p.stderr.decode()
    if p.returncode != 0:
        return "bad", f"exit {p.returncode}: {p.stderr.decode()[:300]}"
    out = p.stdout.decode().strip()
    if not out:
        return "allow", ""
    try:
        j = json.loads(out)
        h = j["hookSpecificOutput"]
        assert h["hookEventName"] == "PreToolUse" and h["permissionDecision"] == "deny"
        assert isinstance(h["permissionDecisionReason"], str) and h["permissionDecisionReason"]
        assert set(j) == {"hookSpecificOutput"}
        return "deny", h["permissionDecisionReason"]
    except Exception as e:
        return "bad", f"bad output {out[:300]!r} ({e})"


def tool_input(tool, payload, fix):
    payload = payload.replace("$FIX", fix)
    if tool in ("Bash", "Monitor"):
        return {"command": payload.replace("<NL>", "\n"), "description": "test"}
    if tool == "Read":
        return {"file_path": payload}
    return json.loads(payload)


def main():
    fix = make_fixture()
    fails, count, stats = 0, 0, {"D": 0, "A": 0}
    try:
        with open(os.path.join(ROOT, "tests/hook_cases.txt"), encoding="utf-8") as f:
            lines = [l.rstrip("\n") for l in f if l.strip() and not l.startswith("#")]
        for line in lines:
            want, tool, payload = line.split(" ", 2)
            assert want in ("D", "A"), line
            data = {"session_id": "ks-r4-test", "hook_event_name": "PreToolUse", "cwd": fix, "permission_mode": "default",
                    "tool_name": tool, "tool_input": tool_input(tool, payload, fix), "tool_use_id": "toolu_ks_r4_test"}
            got, reason = decision(run_hook(json.dumps(data).encode()))
            ok = got == ("deny" if want == "D" else "allow")
            # Each refusal says why and what to do instead.
            if ok and got == "deny":
                ok = reason.startswith("Valkeyra: ") and "valkeyra skill" in reason
                if tool == "Bash" and ("valkeyra set" in payload or "valkeyra reveal" in payload or "--no-mask" in payload) and payload.startswith(("echo", "git")):
                    ok = ok and "git commit -F" in reason
                if tool == "Bash" and "reveal" in payload.lower() and "run" not in payload.lower() and "$" not in payload and "`" not in payload \
                        and "{" not in payload and "*" not in payload and "xargs" not in payload:
                    ok = ok and "valkeyra run --" in reason
            count += 1
            stats[want] += 1
            fails += not ok
            if VERBOSE or not ok:
                print(f"{'PASS' if ok else 'FAIL'} {want} {tool:7} {payload[:100]}   -> {got}" + ("" if ok else f": {reason[:200]}"))

        # Fail closed: every error, crash, or bad input gives a deny.
        bad_inputs = {
            "empty stdin": b"",
            "not JSON": b"{not json",
            "a JSON array": b"[]",
            "no tool_input": json.dumps({"tool_name": "Bash"}).encode(),
            "tool_input is a string": json.dumps({"tool_name": "Bash", "tool_input": "valkeyra list"}).encode(),
            "command is not a string": json.dumps({"tool_name": "Bash", "tool_input": {"command": ["valkeyra", "list"]}}).encode(),
            "no command": json.dumps({"tool_name": "Bash", "tool_input": {}}).encode(),
            "unknown tool": json.dumps({"tool_name": "WebFetch", "tool_input": {"url": "https://example.invalid"}}).encode(),
            "Read with no file_path": json.dumps({"tool_name": "Read", "tool_input": {}}).encode(),
            "Read with a NUL": json.dumps({"tool_name": "Read", "tool_input": {"file_path": "/tmp/a\u0000b"}}).encode(),
            "Glob with no pattern": json.dumps({"tool_name": "Glob", "tool_input": {}}).encode(),
            "Grep with a bad glob": json.dumps({"tool_name": "Grep", "tool_input": {"pattern": "x", "glob": 3}}).encode(),
            "not UTF-8": b'{"tool_name": "Bash", "tool_input": {"command": "\xff"}}',
            "too large": json.dumps({"tool_name": "Bash", "tool_input": {"command": "true " * 300000}}).encode(),
        }
        for name, raw in bad_inputs.items():
            got, reason = decision(run_hook(raw, cwd=fix))
            ok = got == "deny" and "could not check" in reason
            count += 1
            fails += not ok
            if VERBOSE or not ok:
                print(f"{'PASS' if ok else 'FAIL'} fail-closed: {name} -> {got}")

        # A missing or weakened rules.json gives a deny for every call, also a harmless one.
        good = json.dumps({"tool_name": "Bash", "cwd": fix, "tool_input": {"command": "git status"}}).encode()
        with open(os.path.join(ROOT, "plugins/valkeyra/hooks/rules.json")) as f:
            rules = json.load(f)
        weak = dict(rules, forbiddenCommands=[c for c in rules["forbiddenCommands"] if c != "reveal"])
        variants = {"no rules.json": None, "rules.json is not JSON": "{", "rules.json without reveal": json.dumps(weak),
                    "rules.json of another format": json.dumps(dict(rules, format=2)), "rules.json with no cliNames": json.dumps(dict(rules, cliNames=[])),
                    "rules.json without --no-mask": json.dumps(dict(rules, forbiddenRunOptions=["--other"])),
                    "rules.json that allows .env": json.dumps(dict(rules, envAllowed=[".env.valkeyra", ".env"]))}
        for name, text in variants.items():
            d = tempfile.mkdtemp(prefix="ks-r4-hookcopy-")
            shutil.copy(HOOK, d)
            if text is not None:
                with open(os.path.join(d, "rules.json"), "w") as f:
                    f.write(text)
            got, reason = decision(run_hook(good, hook=os.path.join(d, "guard.py")))
            shutil.rmtree(d)
            ok = got == "deny" and "could not check" in reason
            count += 1
            fails += not ok
            if VERBOSE or not ok:
                print(f"{'PASS' if ok else 'FAIL'} fail-closed: {name} -> {got}")
        # The real rules.json lets the harmless call go on (the variants above are the only change).
        got, _ = decision(run_hook(good))
        count += 1
        fails += got != "allow"
        # hooks.json: exec form, python3 -I -S, a short timeout, onFailure block, the exact matchers.
        with open(os.path.join(ROOT, "plugins/valkeyra/hooks/hooks.json")) as f:
            hj = json.load(f)
        groups = hj["hooks"]["PreToolUse"]
        ok = sorted(g["matcher"] for g in groups) == ["Bash", "Read|Grep|Glob"] and set(hj["hooks"]) == {"PreToolUse"}
        for g in groups:
            for h in g["hooks"]:
                ok = ok and h == {"type": "command", "command": "/usr/bin/python3",
                                  "args": ["-I", "-S", "${CLAUDE_PLUGIN_ROOT}/hooks/guard.py"], "timeout": 10, "onFailure": "block"}
        count += 1
        fails += not ok
        if VERBOSE or not ok:
            print(f"{'PASS' if ok else 'FAIL'} hooks.json shape")
    finally:
        shutil.rmtree(fix, ignore_errors=True)
    print(f"hook cases: {count} ({stats['D']} deny, {stats['A']} allow in hook_cases.txt, plus fail-closed and shape checks); failed: {fails}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
