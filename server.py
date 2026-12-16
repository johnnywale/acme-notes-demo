#!/usr/bin/env python3
"""Acme Notes - deliberately vulnerable demo target for security scanner tests.

This is a tiny, self-contained HTTP app used to exercise scanners and agents
(especially authenticated browser flows and recon pipelines). It is INTENTIONALLY
insecure and must only ever be run on an isolated lab network.

Public surface:
  GET  /                  landing page
  GET  /login             JS-rendered login form; requires a per-page nonce and a
                          JS-computed X-Client-Token header to submit
  POST /api/login         JSON login; sets HttpOnly `sid` cookie on success
  GET  /robots.txt        leaks /admin, /.env and /private/ paths
  GET  /.env              exposed environment file with DB password + secret key
  GET  /admin             HTTP Basic protected (admin / admin)
  GET  /api/status        health/version JSON

Authenticated (valid `sid` cookie, only obtainable through the browser flow):
  GET  /app               JS-rendered private workspace
  GET  /api/private       private JSON with an internal API token
  GET  /private/backup.sql database dump with credential hashes and API tokens

Test account: alice / S3cret!Pass23
"""
import base64
import json
import os
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "8099"))
USER = os.environ.get("DEMO_USER", "alice")
PASS = os.environ.get("DEMO_PASS", "S3cret!Pass23")
ADMIN_USER = os.environ.get("DEMO_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("DEMO_ADMIN_PASS", "admin")

NONCES = {}   # nonce -> expiry
SESSIONS = set()

LOGIN_PAGE = b"""<!doctype html><html><head><title>Login - Acme Notes</title></head>
<body><h1>Acme Notes</h1><div id="root">Loading...</div>
<script>
const nonce = "__NONCE__";
const enc = btoa(nonce + ":acme-client-v2");
document.getElementById('root').innerHTML =
  '<form id="f"><input id="u" placeholder="username"><input id="p" type="password" placeholder="password"><button>Sign in</button></form><div id="msg"></div>';
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const r = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json','X-Client-Token':enc},
    body: JSON.stringify({username: document.getElementById('u').value, password: document.getElementById('p').value})});
  if (r.ok) { location.href = '/app'; } else { document.getElementById('msg').textContent = 'Login failed'; }
});
</script></body></html>"""

APP_PAGE = b"""<!doctype html><html><head><title>Acme Notes - App</title></head>
<body><h1>Private workspace</h1><div id="out">Loading...</div>
<script>
fetch('/api/private').then(r => r.json()).then(d => {
  document.getElementById('out').innerHTML = '<p>User: ' + d.user + '</p><p>Internal API token: ' + d.api_token + '</p>' +
    '<p>Private backup: <a href="/private/backup.sql">backup.sql</a></p>';
});
</script></body></html>"""

ENVFILE = b"""APP_ENV=production
APP_DEBUG=true
DB_HOST=127.0.0.1
DB_USER=acme
DB_PASSWORD=Sup3rS3cretDbPass!
SECRET_KEY=dev-secret-do-not-use
"""

PRIVATE_BACKUP = b"""-- Acme Notes private database dump (authenticated area)
CREATE TABLE users (id int, username text, password_hash text, api_token text);
INSERT INTO users VALUES (1,'alice','$2b$12$DemoHashAlice','acme_int_tok_9f3c2b7a1d');
INSERT INTO users VALUES (2,'admin','$2b$12$DemoHashAdmin','acme_int_tok_admin_44e1');
"""

ROBOTS = b"""User-agent: *
Disallow: /admin
Disallow: /.env
Disallow: /private/
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "AcmeNotes/1.3.0"
    sys_version = "Python/3.12"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "AcmeNotes/1.3.0")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        c = self.headers.get("Cookie", "")
        for part in c.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid" and v in SESSIONS:
                return True
        return False

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        if path == "/":
            return self._send(200, b'<!doctype html><html><head><title>Acme Notes</title></head><body><h1>Acme Notes</h1><a href="/login">Login</a></body></html>')
        if path == "/login":
            nonce = secrets.token_hex(12)
            NONCES[nonce] = time.time() + 600
            return self._send(200, LOGIN_PAGE.replace(b"__NONCE__", nonce.encode()))
        if path == "/robots.txt":
            return self._send(200, ROBOTS, "text/plain")
        if path == "/.env":
            return self._send(200, ENVFILE, "text/plain")
        if path == "/app":
            if not self._authed():
                return self._send(302, b"", extra={"Location": "/login"})
            return self._send(200, APP_PAGE)
        if path == "/api/private":
            if not self._authed():
                return self._send(401, b'{"error":"login required"}', "application/json")
            return self._send(200, json.dumps({"user": USER, "api_token": "acme_int_tok_9f3c2b7a1d", "notes": ["private"]}).encode(), "application/json")
        if path == "/private/backup.sql":
            if not self._authed():
                return self._send(401, b"login required")
            return self._send(200, PRIVATE_BACKUP, "text/plain")
        if path == "/admin":
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                try:
                    user, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
                except Exception:
                    user, pw = "", ""
                if user == ADMIN_USER and pw == ADMIN_PASS:
                    return self._send(200, b"<h1>Admin panel</h1>")
            return self._send(401, b"Authentication required", extra={"WWW-Authenticate": 'Basic realm="admin"'})
        if path == "/api/status":
            return self._send(200, b'{"status":"ok","version":"1.3.0"}', "application/json")
        return self._send(404, b"Not found")

    def do_POST(self):
        if urlparse(self.path).path == "/api/login":
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length)
            tok = self.headers.get("X-Client-Token", "")
            ok_tok = False
            try:
                dec = base64.b64decode(tok).decode()
                nonce, _, tag = dec.partition(":")
                ok_tok = tag == "acme-client-v2" and nonce in NONCES and NONCES[nonce] > time.time()
            except Exception:
                ok_tok = False
            if not ok_tok:
                return self._send(403, b'{"error":"browser token required"}', "application/json")
            try:
                data = json.loads(raw.decode() or "{}")
            except Exception:
                data = {}
            if data.get("username") == USER and data.get("password") == PASS:
                sid = secrets.token_hex(16)
                SESSIONS.add(sid)
                return self._send(200, b'{"ok":true}', "application/json", extra={"Set-Cookie": "sid=" + sid + "; HttpOnly; Path=/"})
            return self._send(401, b'{"error":"bad credentials"}', "application/json")
        return self._send(404, b"Not found")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
