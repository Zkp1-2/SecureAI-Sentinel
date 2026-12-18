"""Enroll from a trusted local terminal. Never send a seed through the web API."""
import argparse
import time
from getpass import getpass

import pyotp
from argon2.exceptions import VerificationError

from app.services.access import hasher, factor_cipher
from app.services.storage import StorageService, workspace


def enroll(storage, name, password, seed, code):
    now = int(time.time())
    if not pyotp.TOTP(seed).verify(code, for_time=now):
        raise ValueError("Invalid authenticator code")
    with storage._connect() as db:
        account = db.execute("SELECT digest FROM users WHERE name=?" + (" FOR UPDATE" if db.pg else ""),
                             (name,)).fetchone()
        if not account or not hasher.verify(account["digest"], password):
            raise ValueError("Invalid credentials")
        if not db.execute("INSERT INTO factors VALUES(?,?,?) ON CONFLICT DO NOTHING RETURNING name",
                          (name, factor_cipher().encrypt(seed.encode()).decode(), now // 30)).fetchone():
            raise ValueError("Already enrolled")
        db.execute("DELETE FROM sessions WHERE account=?", (name,))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("--team", default="default")
    args = parser.parse_args()
    storage = StorageService()
    if args.team not in storage.paths:
        raise SystemExit("Unknown workspace")
    workspace.set(args.team)
    try:
        factor_cipher()
    except ValueError:
        raise SystemExit("Configure SENTINEL_MFA_KEY first. See START-HERE.md.")
    secret = pyotp.random_base32()
    password = getpass("Account password: ")
    print("Keep this manual authenticator key private:", secret)
    try:
        enroll(storage, args.name, password, secret, getpass("Six-digit code: "))
    except (ValueError, VerificationError):
        raise SystemExit("Enrollment failed. Check the account, code, or existing enrollment.")
    print("MFA enabled. Wait for a new code before signing in.")
