#!/usr/bin/env python3
"""Run one gf pattern file over every file in a folder, the way gf does.

gf looks its patterns up in the user's home directory from the password
database, which a tool running as nobody doesn't have. This does the
same thing gf does with a pattern: join "patterns" as (a|b), then run
grep (or "engine") with the file's flags as one argument. Each file is
grepped on its own, and its name is printed when grep prints anything.

usage: gfgrep.py PATTERN.json FOLDER
"""
import json
import os
import subprocess
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        pat = json.load(f)
    pattern = pat.get("pattern", "")
    if pat.get("patterns"):
        pattern = "(" + "|".join(pat["patterns"]) + ")"
    argv = [pat.get("engine") or "grep"]
    if pat.get("flags"):
        argv.append(pat["flags"])
    argv.append(pattern)
    for name in sorted(os.listdir(sys.argv[2])):
        path = os.path.join(sys.argv[2], name)
        out = subprocess.run(argv + [path], capture_output=True, timeout=30).stdout
        if out.strip():
            print(path)


if __name__ == "__main__":
    main()
