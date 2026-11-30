import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cacti_shield.db import Db

SCHEMA = """
CREATE TABLE user_auth (id INTEGER PRIMARY KEY, username TEXT, enabled TEXT);
CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT);
CREATE TABLE settings_user (user_id INTEGER, name TEXT, value TEXT);
"""


def make_db(guest_open=False, extra_settings=None, user_settings=None, auth_method="1") -> Db:
    """Build an in-memory database shaped like the Cacti tables we read."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    conn.execute("INSERT INTO user_auth VALUES (1, 'admin', 'on')")
    conn.execute("INSERT INTO user_auth VALUES (2, 'guest', ?)", ("on" if guest_open else "",))
    settings = {
        "auth_method": auth_method,
        "guest_user": "guest" if guest_open else "0",
        "path_php_binary": "/usr/bin/php",
        "path_rrdtool": "/usr/bin/rrdtool",
        "poller_type": "1",
        "stats_poller": "2026-11-30 10:00:00",
    }
    settings.update(extra_settings or {})
    conn.executemany("INSERT INTO settings VALUES (?, ?)", settings.items())
    conn.executemany("INSERT INTO settings_user VALUES (?, ?, ?)", user_settings or [])
    conn.commit()
    return Db(conn)


class _Handler(BaseHTTPRequestHandler):
    mode = "closed"  # set per server

    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, status, body="", headers=None):
        payload = body.encode()
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        login = '<html>Cacti Login <input name="login_username"> Version 1.2.31</html>'
        if self.path.startswith("/index.php"):
            self._send(200, login, {"Server": "nginx", "X-Content-Type-Options": "nosniff",
                                    "X-Frame-Options": "SAMEORIGIN",
                                    "Content-Security-Policy": "default-src 'self'"})
        elif self.path.startswith("/graph_view.php"):
            if self.server.mode == "open":
                self._send(200, "<html>Cacti graph view: graphs</html>")
            else:
                self._send(302, "", {"Location": "/index.php"})
        else:
            self._send(404, "nope")


class StubCacti:
    """Context manager running a fake Cacti on localhost."""

    def __init__(self, mode):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.mode = mode

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
