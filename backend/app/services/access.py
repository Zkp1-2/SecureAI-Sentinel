"""Server-side policy. Tokens identify a user, never grant tool privileges."""

import secrets
import time
from collections import deque
from threading import Lock

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr
from starlette.concurrency import run_in_threadpool

hasher = PasswordHasher()
dummy = hasher.hash(secrets.token_urlsafe())
key = secrets.token_bytes(32)
public = {"/", "/health"}
reads = {"projects", "analyses", "assets", "tasks", "reports"}
writes = {
    "analyze",
    "analyze-file",
    "projects",
    "analyses",
    "findings",
    "tickets",
    "tasks",
    "assets",
    "copilot",
    "decisions",
    "enrich",
}


class Login(BaseModel):
    name: str = Field(pattern=r"^[a-zA-Z0-9_.-]{2,50}$")
    password: SecretStr = Field(min_length=12, max_length=128)


def allow(role, method, resource):
    if role == "admin":
        return True
    if method == "GET":
        return resource in reads or (role == "analyst" and resource == "benchmark")
    return role == "analyst" and method in {"POST", "PATCH"} and resource in writes


def install(app, storage):
    recent, lock = {}, Lock()

    def record(actor, action, code):
        with storage._connect() as db:
            db.execute(
                "INSERT INTO events(actor,action,outcome,created) VALUES(?,?,?,?)",
                (
                    actor,
                    action,
                    code,
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                ),
            )

    def lookup(name):
        with storage._connect() as db:
            return db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()

    @app.post("/api/login")
    def login(data: Login):
        user = lookup(data.name)
        try:
            hasher.verify(
                user["digest"] if user else dummy, data.password.get_secret_value()
            )
        except VerificationError:
            raise HTTPException(401, "Invalid credentials")
        if not user:
            raise HTTPException(401, "Invalid credentials")
        return {
            "token": jwt.encode(
                {"sub": data.name, "exp": int(time.time()) + 3600},
                key,
                algorithm="HS256",
            ),
            "name": data.name,
            "role": user["role"],
        }

    @app.middleware("http")
    async def gate(request, call_next):
        path = request.url.path
        if (
            request.method == "OPTIONS"
            or path in public
            or not path.startswith("/api/")
        ):
            return await call_next(request)
        resource = path.split("/")[2]
        login_attempt = path == "/api/login"
        bucket = (request.client.host if request.client else "local", login_attempt)
        now = time.monotonic()
        with lock:
            q = recent.setdefault(bucket, deque())
            while q and q[0] < now - 60:
                q.popleft()
            if len(q) >= (10 if login_attempt else 180):
                return JSONResponse({"detail": "Please retry in a minute"}, 429)
            q.append(now)
        actor = "anonymous"
        if not login_attempt:
            try:
                token = request.headers.get("authorization", "").removeprefix("Bearer ")
                actor = jwt.decode(
                    token,
                    key,
                    algorithms=["HS256"],
                    options={"require": ["exp", "sub"]},
                )["sub"]
            except jwt.InvalidTokenError:
                return JSONResponse({"detail": "Sign in required"}, 401)
            user = await run_in_threadpool(lookup, actor)
            if not user or not allow(user["role"], request.method, resource):
                await run_in_threadpool(record, actor, resource, 403)
                return JSONResponse({"detail": "Permission denied"}, 403)
        response = await call_next(request)
        if request.method != "GET" or resource in {"reports", "benchmark", "decisions"}:
            await run_in_threadpool(
                record, actor, request.method + " " + resource, response.status_code
            )
        response.headers["Cache-Control"] = "no-store"
        return response
