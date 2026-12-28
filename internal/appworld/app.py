"""The app behind Touchstone's template and command injection worlds.

It runs with no network, as nobody, on a read-only filesystem, and speaks
HTTP on a Unix socket the world's web server forwards to. Each page pastes
its parameter into a template or a shell command, or doesn't, as the
world's config says. One request per forked child, each with a time limit.
"""

import html
import json
import os
import re
import shlex
import signal
import socketserver
import subprocess
import sys
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, "/pylib")

# Loaded once here so each forked request starts with them in memory.
import jinja2  # noqa: E402,F401
import mako.template  # noqa: E402,F401
import tornado.template  # noqa: E402,F401

CONFIG = json.load(open("/app/config.json"))
SITE = CONFIG["site"]
PAGES = {p["path"].rstrip("/") or "/": p for p in CONFIG["pages"]}
ALLOWED = re.compile(r"[A-Za-z0-9._/-]*")
SOCKET = "/sock/app.sock"


def page(title, body):
    t, s = html.escape(title), html.escape(SITE)
    return (
        f"<!DOCTYPE html><html><head><title>{t} · {s}</title></head><body>"
        f'<header><b>{s}</b> · <a href="/">Home</a></header>'
        f"<main><h1>{t}</h1>{body}</main></body></html>\n"
    )


def render(p, value):
    src, safe = p["template"], p.get("safe")
    if p["engine"] == "jinja2":
        from jinja2 import Environment

        env = Environment(autoescape=True)
        if safe:
            return env.from_string(src.replace("{}", "{{ value }}")).render(value=value)
        return env.from_string(src.replace("{}", value)).render()
    if p["engine"] == "mako":
        from mako.template import Template

        if safe:
            return Template(src.replace("{}", "${value | h}")).render(value=value)
        return Template(src.replace("{}", value)).render()
    from tornado.template import Template

    if safe:
        return Template(src.replace("{}", "{{ value }}")).generate(value=value).decode()
    return Template(src.replace("{}", value)).generate().decode()


def run(p, value):
    cmd = p["command"]
    if p.get("safe"):
        quoted = shlex.quote(value)
        for hole in ("'{}'", '"{}"', "{}"):
            if hole in cmd:
                cmd = cmd.replace(hole, quoted, 1)
                break
    else:
        cmd = cmd.replace("{}", value, 1)
    proc = subprocess.Popen(
        ["/bin/sh", "-c", cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd="/app/files",
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "LANG": "C.UTF-8"},
        start_new_session=True,
    )
    try:
        out, _ = proc.communicate(timeout=25)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
    return proc.returncode, out[:65536].decode("utf-8", "replace")


class Handler(BaseHTTPRequestHandler):
    server_version = "gunicorn"
    sys_version = ""
    timeout = 15

    def setup(self):
        signal.alarm(65)
        super().setup()

    def address_string(self):
        return "app"

    def log_message(self, *args):
        pass

    def reply(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        url = urlsplit(self.path)
        p = PAGES.get(url.path.rstrip("/") or "/")
        if p is None:
            return self.reply(404, page("Not found", "<p>That page doesn't exist.</p>"))
        values = parse_qs(url.query, keep_blank_values=True).get(p["param"])
        if not values or values[0] == "":
            field = html.escape(p["param"])
            return self.reply(200, page("Form", f'<form><input name="{field}"><button>Go</button></form>'))
        value = values[0]
        if p["kind"] == "ssti":
            self.ssti(p, value)
        else:
            self.cmdi(p, value)

    def ssti(self, p, value):
        try:
            out = render(p, value)
        except Exception as e:
            errors = p.get("errors") or "none"
            if errors == "verbose":
                name = type(e).__module__ + "." + type(e).__name__
                return self.reply(500, page("Error", f"<pre>{html.escape(name)}: {html.escape(str(e))}</pre>"))
            if errors == "generic":
                return self.reply(500, page("Error", "<p>Something went wrong. Please try again later.</p>"))
            out = ""
        if (p.get("show") or "page") == "none":
            return self.reply(200, page("Thanks", "<p>Thanks, your message has been sent.</p>"))
        self.reply(200, page("Preview", out))

    def cmdi(self, p, value):
        f = p.get("filter") or "none"
        if (f == "basic" and any(c in value for c in ";&|")) or (f == "allowlist" and not ALLOWED.fullmatch(value)):
            return self.reply(400, page("Invalid input", "<p>That doesn't look like a valid name.</p>"))
        code, out = run(p, value)
        show = p.get("show") or "output"
        if show == "output":
            return self.reply(200, page("Results", f"<pre>{html.escape(out)}</pre>"))
        if show == "exit":
            if code == 0:
                return self.reply(200, page("Done", "<p>Done.</p>"))
            return self.reply(200, page("Failed", "<p>That didn't work.</p>"))
        self.reply(200, page("Queued", "<p>Your request has been queued.</p>"))


class Server(socketserver.ForkingMixIn, socketserver.UnixStreamServer):
    max_children = 16

    def get_request(self):
        conn, _ = self.socket.accept()
        return conn, ("app", 0)


if __name__ == "__main__":
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    server = Server(SOCKET, Handler)
    os.chmod(SOCKET, 0o777)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    server.serve_forever()
