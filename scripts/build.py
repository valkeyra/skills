#!/usr/bin/env python3
"""Copies the one skill source (skills/valkeyra/SKILL.md, the open skills
format) into the plugin (plugins/valkeyra/skills/valkeyra/SKILL.md), and
short-block.md from rules.json. Run it after each change of the skill or of
rules.json; scripts/check.py fails when a copy differs.

  python3 -I scripts/build.py
"""
import json
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
shutil.copyfile(os.path.join(ROOT, "skills/valkeyra/SKILL.md"), os.path.join(ROOT, "plugins/valkeyra/skills/valkeyra/SKILL.md"))
with open(os.path.join(ROOT, "plugins/valkeyra/hooks/rules.json"), encoding="utf-8") as f:
    block = json.load(f)["shortBlock"]
with open(os.path.join(ROOT, "short-block.md"), "w", encoding="utf-8") as f:
    f.write(block)
print("built: plugin skill copy, short-block.md")
