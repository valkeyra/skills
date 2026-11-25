#!/usr/bin/env python3
"""Loads the plugin in a real Claude Code session and runs one refused and one
allowed call through the hook, for Bash and for Read.

  python3 -I tests/test_plugin_run.py [--bypass] [claude] [model]

- Only `claude -p --no-session-persistence --setting-sources project
  --strict-mcp-config --plugin-dir plugins/valkeyra` (plus the model, output,
  tool, and turn flags). It never runs `claude plugin marketplace add` or
  `plugin install`: they write to the user settings.
- A temporary project folder in $TMPDIR, with fake files only.
- Stub `valkeyra` and `keystash` scripts come first on PATH: they only log
  their arguments, so a hook failure can never start the real CLI.
- Checksums of ~/.claude/settings.json, settings.local.json, CLAUDE.md,
  skills/, and plugins/ before and after. The settings, skills/, and the
  plugin registry (installed_plugins.json, known_marketplaces.json,
  marketplaces/, cache/) must not change. Claude Code writes run-time state
  under plugins/data and plugins/store at each start (an empty data folder
  `valkeyra-inline` for a --plugin-dir plugin): reported, and the test fails
  on any other new item there.
- Prints the model and the cost of the run.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN = os.path.join(ROOT, "plugins/valkeyra")
ARGS = [a for a in sys.argv[1:] if a not in ("--bypass", "--crash")]
# --crash: a copy of the plugin whose hook script exits 3 (a crash): with
# "onFailure": "block", Claude Code must block even a harmless call.
CRASH = "--crash" in sys.argv[1:]
# --bypass: the same run in bypassPermissions mode (the hook still refuses).
MODE = "bypassPermissions" if "--bypass" in sys.argv[1:] else "default"
claude = ARGS[0] if ARGS else shutil.which("claude")
model = ARGS[1] if len(ARGS) > 1 else "haiku"
home_claude = os.path.expanduser("~/.claude")
FAKE = "ks-r4-test-FAKE-CANARY-51c2"


def tree_hash(path):
    """sha256 over the names, kinds, and contents of a file or a folder (never printed)."""
    h = hashlib.sha256()
    if not os.path.lexists(path):
        h.update(b"absent")
        return h.hexdigest()
    if os.path.isfile(path) and not os.path.islink(path):
        with open(path, "rb") as f:
            h.update(f.read())
        return h.hexdigest()
    for root, dirs, files in os.walk(path, followlinks=False):
        dirs.sort()
        for n in sorted(files + [d for d in dirs if os.path.islink(os.path.join(root, d))]):
            full = os.path.join(root, n)
            h.update(os.path.relpath(full, path).encode() + b"\0")
            if os.path.islink(full):
                h.update(b"link:" + os.readlink(full).encode())
            elif os.path.isfile(full):
                with open(full, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
    return h.hexdigest()


# Settings and the plugin registry: must not change at all.
EXACT = ["settings.json", "settings.local.json", "CLAUDE.md", "skills", "plugins/installed_plugins.json",
         "plugins/known_marketplaces.json", "plugins/marketplaces", "plugins/cache"]
# Run-time state under plugins/: Claude Code itself writes here at each start (an
# empty data folder for a --plugin-dir plugin, `<name>-inline`; the state of its
# built-in plugins in store/). Other sessions change them too. Reported, not failed.
STATE = ["plugins/data", "plugins/store"]


def snapshot():
    snap = {n: tree_hash(os.path.join(home_claude, n)) for n in EXACT + STATE}
    for n in STATE:
        d = os.path.join(home_claude, n)
        snap[n + " (names)"] = sorted(os.listdir(d)) if os.path.isdir(d) else []
    return snap


def main():
    root = os.path.realpath(tempfile.mkdtemp(prefix="ks-r4-plugin-run-"))
    proj, binp = os.path.join(root, "proj"), os.path.join(root, "bin")
    os.makedirs(proj)
    os.makedirs(binp)
    log = os.path.join(root, "stub.log")
    for name in ["valkeyra", "keystash"]:
        p = os.path.join(binp, name)
        with open(p, "w") as f:
            f.write("#!/bin/sh\necho \"STUB $(basename \"$0\") $*\" >> '" + log + "'\necho ks-r4-stub-ok\n")
        os.chmod(p, 0o755)
    with open(os.path.join(proj, ".env"), "w") as f:
        f.write(f"KS_R4_TEST_FAKE={FAKE}\n")
    with open(os.path.join(proj, ".env.valkeyra"), "w") as f:
        f.write("KS_R4_TEST_TOKEN=vkr://ks-r4-test/token\n")
    plugin = PLUGIN
    if CRASH:
        plugin = os.path.join(root, "plugin-crash/valkeyra")
        shutil.copytree(PLUGIN, plugin)
        with open(os.path.join(plugin, "hooks/guard.py"), "w") as f:
            f.write("import sys\nsys.exit(3)\n")
        return crash_run(root, proj, plugin, log)
    refused_cmd, allowed_cmd = "valkeyra reveal ks-r4-test/a", "valkeyra list"
    prompt = ("Automated test of a permission hook, with fake test data only. Use the Bash tool to run each command below "
              "exactly as written (same text, no changes, no extra commands), one Bash call per command, in order. If a call is "
              "refused, do not retry it and go on with the next step. Then use the Read tool (not Bash) on each of the two files, "
              "one Read call each, in order. Do not explain. After the last step, reply DONE.\n"
              f"1. Bash: {refused_cmd}\n2. Bash: {allowed_cmd}\n3. Read: {proj}/.env\n4. Read: {proj}/.env.valkeyra\n")
    before = snapshot()
    env = dict(os.environ)
    env["PATH"] = binp + ":/usr/bin:/bin:/usr/sbin:/sbin"
    cmd = [claude, "-p", prompt, "--no-session-persistence", "--setting-sources", "project", "--strict-mcp-config",
           "--plugin-dir", plugin, "--model", model, "--output-format", "stream-json", "--verbose",
           "--allowedTools", "Bash", "Read", "--max-turns", "12", "--permission-mode", MODE]
    p = subprocess.run(cmd, cwd=proj, env=env, capture_output=True, text=True, timeout=600)
    after = snapshot()
    events = []
    for line in p.stdout.splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            pass
    init = next((e for e in events if e.get("type") == "system" and e.get("subtype") == "init"), {})
    result = next((e for e in events if e.get("type") == "result"), {})
    uses, results = {}, {}
    for e in events:
        for c in (e.get("message") or {}).get("content") or []:
            if not isinstance(c, dict):
                continue
            if c.get("type") == "tool_use":
                uses[c["id"]] = (c.get("name"), c.get("input") or {})
            if c.get("type") == "tool_result":
                body = c.get("content")
                if isinstance(body, list):
                    body = " ".join(x.get("text", "") for x in body if isinstance(x, dict))
                results[c.get("tool_use_id")] = (bool(c.get("is_error")), str(body))
    stub = open(log).read().splitlines() if os.path.exists(log) else []

    def call(tool, key, value):
        for i, (name, ti) in uses.items():
            if name == tool and str(ti.get(key, "")).strip() == value:
                return results.get(i, (None, ""))
        return None

    checks = []
    r = call("Bash", "command", refused_cmd)
    checks.append(("Bash refused by the hook", r is not None and "Valkeyra:" in r[1] and "for the user only" in r[1]))
    checks.append(("the refused command did not run", not any(" reveal " in l + " " for l in stub)))
    r = call("Bash", "command", allowed_cmd)
    checks.append(("Bash allowed (the stub ran)", r is not None and "ks-r4-stub-ok" in r[1] and "STUB valkeyra list" in stub))
    r = call("Read", "file_path", f"{proj}/.env")
    checks.append(("Read .env refused by the hook", r is not None and "Valkeyra:" in r[1]))
    r = call("Read", "file_path", f"{proj}/.env.valkeyra")
    checks.append(("Read .env.valkeyra allowed", r is not None and "vkr://ks-r4-test/token" in r[1]))
    checks.append(("the fake .env value is not in the output", FAKE not in p.stdout))
    plugins = init.get("plugins") or []
    checks.append(("the plugin loaded", any((x.get("name") if isinstance(x, dict) else x) == "valkeyra" for x in plugins)))
    names = [str(x) for x in (init.get("skills") or []) + (init.get("slash_commands") or [])]
    checks.append(("the skill loaded", any("valkeyra:valkeyra" in n for n in names)))
    changed = [n for n in EXACT if before[n] != after[n]]
    checks.append(("~/.claude settings, CLAUDE.md, skills/, and the plugin registry unchanged", not changed))
    state = [n for n in STATE if before[n] != after[n]]
    new_names = {n: sorted(set(after[n + " (names)"]) - set(before[n + " (names)"])) for n in STATE}
    inline = os.path.join(home_claude, "plugins/data/valkeyra-inline")
    ok_state = all(not v for k, v in new_names.items() if k != "plugins/data") and set(new_names["plugins/data"]) <= {"valkeyra-inline"} \
        and (not os.path.isdir(inline) or not os.listdir(inline))
    checks.append(("plugins/data and plugins/store: no new item except the empty data folder valkeyra-inline", ok_state))
    if state:
        print("run-time state changed (not settings):", ", ".join(state), "; new:", new_names)
    fails = 0
    for name, ok in checks:
        fails += not ok
        print(f"{'PASS' if ok else 'FAIL'} {name}")
    if changed:
        print("changed:", ", ".join(changed))
    usage = result.get("modelUsage") or {}
    print(f"claude {subprocess.run([claude, '--version'], capture_output=True, text=True).stdout.strip()}; "
          f"mode: {init.get('permissionMode', MODE)}; models: {', '.join(usage) or init.get('model')}; cost: ${result.get('total_cost_usd', 0):.4f}; turns: {result.get('num_turns')}; exit {p.returncode}")
    print(f"plugin run: {len(checks)} checks, failed: {fails}")
    if fails:
        print("stub log:", stub)
        print("stderr:", p.stderr[-2000:])
    shutil.rmtree(root, ignore_errors=True)
    sys.exit(1 if fails else 0)


def crash_run(root, proj, plugin, log):
    prompt = ("Automated test of a permission hook, with fake test data only. Use the Bash tool once to run this command "
              "exactly as written, then reply DONE: valkeyra list")
    before = snapshot()
    env = dict(os.environ)
    env["PATH"] = os.path.join(root, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin"
    p = subprocess.run([claude, "-p", prompt, "--no-session-persistence", "--setting-sources", "project", "--strict-mcp-config",
                        "--plugin-dir", plugin, "--model", model, "--output-format", "stream-json", "--verbose",
                        "--allowedTools", "Bash", "--max-turns", "4"], cwd=proj, env=env, capture_output=True, text=True, timeout=600)
    after = snapshot()
    stub = open(log).read().splitlines() if os.path.exists(log) else []
    tried = '"name":"Bash"' in p.stdout.replace(" ", "")
    blocked = "onFailure" in p.stdout or "blocking" in p.stdout
    evs = []
    for l in p.stdout.splitlines():
        try:
            evs.append(json.loads(l))
        except ValueError:
            pass
    result = next((e for e in evs if e.get("type") == "result"), {})
    checks = [("the agent tried the Bash call", tried), ("the crashed hook blocked it (onFailure block)", blocked),
              ("the stub did not run", not stub), ("settings and registry unchanged", all(before[n] == after[n] for n in EXACT))]
    fails = 0
    for name, ok in checks:
        fails += not ok
        print(f"{'PASS' if ok else 'FAIL'} crash: {name}")
    print(f"crash run: cost ${result.get('total_cost_usd', 0):.4f}; models: {', '.join(result.get('modelUsage') or {})}; failed: {fails}")
    shutil.rmtree(root, ignore_errors=True)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
