"""Import a stopped v3 SQLite workspace into an empty PostgreSQL workspace."""

import os
from pathlib import Path
import sqlite3
import argparse
from app.services.storage import StorageService

TABLES = {
    "projects": "id,name,description,created_at",
    "analyses": "id,project_id,title,severity,score,payload_json,created_at",
    "finding_status": "id,analysis_id,finding_index,status,owner,updated_at",
}


def migrate(source):
    if not os.getenv("DATABASE_URL"):
        raise RuntimeError("Set DATABASE_URL to an empty PostgreSQL target")
    original = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        with StorageService()._connect() as target:
            target.execute(
                "LOCK TABLE projects,analyses,finding_status IN ACCESS EXCLUSIVE MODE"
            )
            for table, columns in TABLES.items():
                if target.execute(f"SELECT id FROM {table} LIMIT 1").fetchone():
                    raise ValueError("Target workspace already contains data")
            for table, columns in TABLES.items():
                slots = ",".join("?" for _ in columns.split(","))
                for row in original.execute(f"SELECT {columns} FROM {table}"):
                    target.execute(
                        f"INSERT INTO {table}({columns}) VALUES ({slots})", row
                    )
                next_id = target.execute(
                    f"SELECT COALESCE(MAX(id),0)+1 AS next FROM {table}"
                ).fetchone()["next"]
                target.execute(
                    f"ALTER SEQUENCE {table}_id_seq RESTART WITH {int(next_id)}"
                )
    finally:
        original.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    migrate(parser.parse_args().source)
