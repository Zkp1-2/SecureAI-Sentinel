"""Server-side policy. Tokens identify a user, never grant tool privileges."""

import secrets
import os
import base64
from cryptography.fernet import Fernet, InvalidToken
import time
from collections import deque
from threading import Lock

import jwt
import pyotp
from fastapi import Request
from app.services.storage import workspace
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr
from starlette.concurrency import run_in_threadpool

hasher = PasswordHasher()
dummy = hasher.hash(secrets.token_urlsafe())
key = secrets.token_bytes(32)
instance = secrets.token_hex(12)


def factor_cipher():
    master = bytes.fromhex(os.getenv("SENTINEL_MFA_KEY", ""))
    if len(master) != 32:
        raise ValueError("Set SENTINEL_MFA_KEY to a 32-byte random hexadecimal key")
    return Fernet(base64.urlsafe_b64encode(master))

public = {"/", "/health"}
reads = {"projects", "analyses", "assets", "tasks", "reports", "watch"}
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
    otp: str = Field(default="", pattern=r"^(?:[0-9]{6})?$")
    name: str = Field(pattern=r"^[a-zA-Z0-9_.-]{2,50}$")
    password: SecretStr = Field(min_length=12, max_length=128)


def allow(role, method, resource):
    if resource == "session":
        return role in {"viewer", "analyst", "admin"}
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

    @app.get("/api/session")
    def sessions(request: Request):
        with storage._connect() as db:
            rows = db.execute("SELECT sid,started,expires FROM sessions WHERE account=? AND instance=? "
                              "AND expires>? ORDER BY started DESC",
                              (request.state.actor, instance, int(time.time()))).fetchall()
            enabled = db.execute("SELECT name FROM factors WHERE name=?", (request.state.actor,)).fetchone()
        return {"mfa": bool(enabled), "workspace": workspace.get(), "sessions": [
            {**dict(row), "current": row["sid"] == request.state.sid} for row in rows
        ]}

    @app.delete("/api/session/{sid}")
    def revoke(sid: str, request: Request):
        with storage._connect() as db:
            db.execute("DELETE FROM sessions WHERE account=? AND sid=?",
                       (request.state.actor, request.state.sid if sid == "current" else sid))
        return {"revoked": True}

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
        now = int(time.time())
        sid = secrets.token_hex(16)
        with storage._connect() as db:
            db.execute("DELETE FROM sessions WHERE expires<=? OR instance<>?", (now, instance))
            if db.pg:
                db.execute("SELECT name FROM users WHERE name=? FOR UPDATE", (data.name,))
            factor = db.execute("SELECT seed FROM factors WHERE name=?", (data.name,)).fetchone()
            if factor:
                step = now // 30
                try:
                    seed = factor_cipher().decrypt(factor["seed"].encode()).decode()
                except (InvalidToken, ValueError):
                    raise HTTPException(503, "Authenticator configuration unavailable")
                if not pyotp.TOTP(seed).verify(data.otp, for_time=now) or not db.execute(
                    "UPDATE factors SET last_step=? WHERE name=? AND last_step<? RETURNING name",
                    (step, data.name, step),
                ).fetchone():
                    raise HTTPException(401, "Invalid credentials")
            db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (sid, data.name, now, now + 3600, instance))
        return {
            "token": jwt.encode(
                {"sub": data.name, "exp": now + 3600, "jti": sid, "team": workspace.get()},
                key,
                algorithm="HS256",
            ),
            "name": data.name,
            "role": user["role"],
        }

    @app.middleware("http")
    async def gate(request, call_next):
        path = request.scope["path"]
        if (
            request.method == "OPTIONS"
            or path in public
            or not path.startswith("/api/")
        ):
            return await call_next(request)
        team = request.headers.get("x-workspace", "default")
        if team not in storage.paths:
            return JSONResponse({"detail": "Sign in required"}, 401)
        context = workspace.set(team)
        try:
            return await authorize(request, call_next, path)
        finally:
            workspace.reset(context)

    def session_active(actor, sid):
        with storage._connect() as db:
            return db.execute("SELECT sid FROM sessions WHERE account=? AND sid=? AND expires>? AND instance=?",
                              (actor, sid, int(time.time()), instance)).fetchone()

    async def authorize(request, call_next, path):
        resource = path.split("/")[2]
        login_attempt = path == "/api/login"
        bucket = (workspace.get(), request.client.host if request.client else "local", login_attempt)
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
                claims = jwt.decode(
                    token,
                    key,
                    algorithms=["HS256"],
                    options={"require": ["exp", "sub", "team", "jti"]},
                )
                actor = claims["sub"]
                if claims["team"] != workspace.get() or not await run_in_threadpool(session_active, actor, claims["jti"]):
                    raise jwt.InvalidTokenError()
                request.state.actor = actor
                request.state.sid = claims["jti"]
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
