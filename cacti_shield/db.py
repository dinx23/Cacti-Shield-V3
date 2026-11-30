"""Read-only database access. Cacti Shield only ever runs single SELECT statements."""

from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import unquote, urlsplit

_SELECT_RE = re.compile(r"^\s*select\s", re.I)


def _text(value):
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    return value


class Db:
    def __init__(self, conn):
        self.conn = conn

    def query(self, sql: str) -> list[dict]:
        statement = sql.strip().rstrip(";")
        if not _SELECT_RE.match(statement) or ";" in statement:
            raise ValueError("Cacti Shield only runs single read-only SELECT statements")
        cursor = self.conn.cursor()
        try:
            cursor.execute(statement)
            columns = [col[0] for col in cursor.description]
            return [
                {name: _text(value) for name, value in zip(columns, row)}
                for row in cursor.fetchall()
            ]
        finally:
            cursor.close()

    def close(self) -> None:
        self.conn.close()

    def __del__(self) -> None:  # best effort; callers should still call close()
        try:
            self.conn.close()
        except Exception:
            pass


def connect(url: str) -> Db:
    """Open a read-only connection.

    sqlite:///absolute/path.db           (for tests and offline analysis of a copy)
    mysql://user:pass@host:3306/cacti    (needs `pip install pymysql`; use a SELECT-only account)
    """
    parts = urlsplit(url)
    if parts.scheme == "sqlite":
        raw_path = unquote(parts.path)
        # URI parsers represent a Windows drive path as /C:/... . Strip only
        # that compatibility slash; POSIX absolute paths must retain theirs.
        if os.name == "nt" and re.match(r"^/[A-Za-z]:/", raw_path):
            raw_path = raw_path[1:]
        path = Path(raw_path)
        return Db(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True))
    if parts.scheme in ("mysql", "mariadb"):
        try:
            import pymysql  # type: ignore
        except ImportError as exc:
            raise RuntimeError("MySQL/MariaDB support needs: pip install pymysql") from exc
        conn = pymysql.connect(
            host=parts.hostname or "127.0.0.1",
            port=parts.port or 3306,
            user=unquote(parts.username or ""),
            password=unquote(parts.password or ""),
            database=parts.path.lstrip("/"),
            charset="utf8mb4",
            connect_timeout=5,
            read_timeout=15,
        )
        with conn.cursor() as cursor:
            cursor.execute("SET SESSION TRANSACTION READ ONLY")
        return Db(conn)
    raise ValueError("--db-url must start with sqlite:/// or mysql://")
