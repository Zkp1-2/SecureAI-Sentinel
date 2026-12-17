"""Create a local user interactively without putting a password on the command line."""

import argparse
from getpass import getpass

from app.services.access import Login, hasher
from app.services.storage import StorageService

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("role", choices=["admin", "analyst", "viewer"])
    args = parser.parse_args()
    secret = getpass("Password (12-128 characters): ")
    if secret != getpass("Confirm: "):
        raise SystemExit("Passwords differ")
    try:
        Login(name=args.name, password=secret)
    except ValueError:
        raise SystemExit("Invalid account name or password length")
    with StorageService()._connect() as db:
        db.execute(
            "INSERT INTO users(name,digest,role) VALUES(?,?,?)",
            (args.name, hasher.hash(secret), args.role),
        )
    print("Account created")
