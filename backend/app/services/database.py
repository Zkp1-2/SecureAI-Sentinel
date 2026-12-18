"""One transaction per context. The same DDL is additive on existing SQLite files."""

import os
import sqlite3
from contextlib import contextmanager


class Session:
    def __init__(self, connection, postgres):
        self.db = connection
        self.pg = postgres

    def execute(self, sql, params=()):
        return self.db.execute(sql.replace("?", "%s") if self.pg else sql, params)

    def executescript(self, schema):
        for statement in schema.split(";"):
            if statement.strip():
                if self.pg:
                    statement = statement.replace(
                        "INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY"
                    )
                self.execute(statement)


@contextmanager
def connect(path, *, local=False):
    url = None if local else os.getenv("DATABASE_URL")
    if url:
        import psycopg
        from psycopg.rows import dict_row

        db = psycopg.connect(url, row_factory=dict_row, connect_timeout=5)
    else:
        db = sqlite3.connect(path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
    try:
        with db:
            yield Session(db, bool(url))
    finally:
        db.close()
