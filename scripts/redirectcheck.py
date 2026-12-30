"""A plain open redirect check: set each parameter to an outside URL and
see whether the Location header sends you there. No bypasses, no
client-side redirects; the baseline the redir track measures tools
against.

    redirectcheck.py TARGETS
"""

import http.client
import sys
from urllib.parse import parse_qsl, urlencode, urlsplit

EVIL = "https://evil.test/"
for line in open(sys.argv[1]):
    url = line.strip()
    if not url:
        continue
    u = urlsplit(url)
    pairs = parse_qsl(u.query, keep_blank_values=True)
    for i, (name, _) in enumerate(pairs):
        q = urlencode([(k, EVIL if j == i else v) for j, (k, v) in enumerate(pairs)])
        try:
            c = http.client.HTTPConnection(u.netloc, timeout=10)
            c.request("GET", u.path + "?" + q)
            loc = c.getresponse().getheader("Location") or ""
            c.close()
        except OSError:
            continue
        if loc.startswith(EVIL):
            print(url, name)
