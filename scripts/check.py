#!/usr/bin/env python3
"""Checks the package (no network, no install):

- the plugin's skill is a byte copy of skills/valkeyra/SKILL.md (one source);
- the skill is valid in the open skills format (name, description, no other
  frontmatter fields) and names every forbidden command of rules.json;
- short-block.md equals the shortBlock of rules.json (the core's text);
- with --core <path to the valkeyra core repo>: plugins/valkeyra/hooks/rules.json
  is a byte copy of <core>/v2/scripts/agent-rules/rules.json.

  python3 -I scripts/check.py [--core <path>]
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = []


def read(rel, root=ROOT, mode="r"):
    with open(os.path.join(root, rel), mode, **({} if "b" in mode else {"encoding": "utf-8"})) as f:
        return f.read()


src, copy = read("skills/valkeyra/SKILL.md", mode="rb"), read("plugins/valkeyra/skills/valkeyra/SKILL.md", mode="rb")
if src != copy:
    fails.append("the plugin skill differs from skills/valkeyra/SKILL.md: run scripts/build.py")
text = src.decode("utf-8")
m = re.match(r"\A---\n(.*?)\n---\n", text, re.S)
if not m:
    fails.append("SKILL.md: no frontmatter on the first line")
else:
    fields = dict(l.split(": ", 1) for l in m.group(1).splitlines() if l.strip())
    if set(fields) != {"name", "description"}:
        fails.append(f"SKILL.md: frontmatter fields {sorted(fields)} (only name and description, for every agent)")
    if fields.get("name") != "valkeyra" or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", fields.get("name", "")):
        fails.append("SKILL.md: name must be valkeyra (the folder name)")
    if not 1 <= len(fields.get("description", "")) <= 1024:
        fails.append("SKILL.md: description must be 1 to 1024 characters")
    if len(text.splitlines()) > 500:
        fails.append("SKILL.md: more than 500 lines")
rules = json.loads(read("plugins/valkeyra/hooks/rules.json"))
for c in rules["forbiddenCommands"] + rules["forbiddenRunOptions"]:
    if f"`{c}`" not in text and f"--{c}" not in text and f"run {c}" not in text:
        fails.append(f"SKILL.md does not name `{c}`")
if read("short-block.md") != rules["shortBlock"]:
    fails.append("short-block.md differs from rules.json shortBlock: run scripts/build.py")
for w in ["/Users/", "Tao", "ks-asc", ".prd"]:
    for rel in ["skills/valkeyra/SKILL.md", "short-block.md", "README.md"]:
        if w in read(rel):
            fails.append(f"{rel}: has {w!r} (the texts are general)")
args = sys.argv[1:]
if args[:1] == ["--core"] and len(args) == 2:
    core = read("v2/scripts/agent-rules/rules.json", root=args[1], mode="rb")
    if core != read("plugins/valkeyra/hooks/rules.json", mode="rb"):
        fails.append("plugins/valkeyra/hooks/rules.json differs from the core's v2/scripts/agent-rules/rules.json")
    else:
        print("rules.json = the core's rules.json")
elif args:
    sys.exit(__doc__)
for f in fails:
    print("FAIL", f)
print(f"check: {'PASS' if not fails else 'FAIL'} ({len(fails)} problems)")
sys.exit(1 if fails else 0)
