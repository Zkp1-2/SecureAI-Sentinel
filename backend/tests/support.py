import os
import secrets
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

tmp = tempfile.TemporaryDirectory()
os.environ["SENTINEL_DB"] = str(Path(tmp.name) / "tests.db")
os.environ["USE_LLM"] = "false"
os.environ["SENTINEL_TEAMS"] = "qa-blue"
os.environ.pop("DATABASE_URL", None)
if os.getenv("TEST_DATABASE_URL"):
    os.environ["DATABASE_URL"] = os.environ["TEST_DATABASE_URL"]
from app.main import app, storage
from app.services.access import hasher


def session(role):
    name = secrets.token_hex(8)
    password = secrets.token_hex(16)
    with storage._connect() as db:
        db.execute(
            "INSERT INTO users(name,digest,role) VALUES(?,?,?)",
            (name, hasher.hash(password), role),
        )
    client = TestClient(app)
    token = client.post("/api/login", json=dict(name=name, password=password)).json()[
        "token"
    ]
    client.headers["Authorization"] = "Bearer " + token
    return client
