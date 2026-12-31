"""Turn tools' JSON reports into "URL parameter" lines, for adapters.

    answers.py urlparams FILE      {"URL": {"params": [...]}}  (Arjun, paramvoid)
    answers.py lfimachine FILE...  LFI-Machine --json reports
"""

import json
import sys

kind, paths = sys.argv[1], sys.argv[2:]
for path in paths:
    try:
        data = json.load(open(path, errors="replace"))
    except (OSError, ValueError):
        continue
    if kind == "urlparams":
        for url, found in data.items():
            for p in found.get("params") or []:
                print(url, p)
    elif kind == "lfimachine":
        for f in data.get("findings") or []:
            if f.get("parameter") and f["parameter"] != "<path>":
                print(data.get("target"), f["parameter"])
