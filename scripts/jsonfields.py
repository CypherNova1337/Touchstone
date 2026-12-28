"""Print fields of each JSON line, space-separated, for adapters.

    jsonfields.py FILE field... [field?...] [field=value...]

Lines missing a field, or not matching a field=value filter, are skipped;
a field ending in ? is printed when present and left out when not.
"""

import json
import sys

path, args = sys.argv[1], sys.argv[2:]
fields = [a for a in args if "=" not in a]
filters = dict(a.split("=", 1) for a in args if "=" in a)
for line in open(path, errors="replace"):
    try:
        d = json.loads(line)
    except ValueError:
        continue
    if not isinstance(d, dict) or any(str(d.get(k)) != v for k, v in filters.items()):
        continue
    vals = [str(d.get(f.rstrip("?")) or "") for f in fields]
    if all(v or f.endswith("?") for v, f in zip(vals, fields)):
        print(" ".join(v for v in vals if v))
