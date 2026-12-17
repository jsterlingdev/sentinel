"""``sentinel-server`` command line.

sentinel-server run [--host 127.0.0.1 --port 8000]
sentinel-server migrate                     # alembic upgrade head
sentinel-server create-user admin --role admin
sentinel-server enrollment-token --hours 24
sentinel-server demo-seed [--with-users]
sentinel-server run-workflow daily_summary [--dry-run]
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import string
import sys

from sqlalchemy import select

from sentinel.server.config import get_settings
from sentinel.server.db import Database
from sentinel.server.models import Role, User
from sentinel.server.security import PasswordPolicyError, hash_password, validate_password_strength


def _generate_password() -> str:
    alphabet = string.ascii_letters + string.digits + "-_.!@#"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(20))
        try:
            validate_password_strength(pw)
            return pw
        except PasswordPolicyError:
            continue


def _db() -> Database:
    return Database(get_settings().database_url)


def cmd_migrate(_: argparse.Namespace) -> int:
    from sentinel.server.migrations import upgrade

    upgrade(get_settings().database_url)
    print("database schema is up to date")
    return 0


def _ensure_user(db: Database, username: str, role: Role, password: str | None) -> str | None:
    with db.session() as s:
        if s.scalars(select(User).where(User.username == username)).first():
            return None
        password = password or _generate_password()
        validate_password_strength(password, username)
        s.add(User(username=username, role=role, password_hash=hash_password(password)))
        return password


def cmd_create_user(args: argparse.Namespace) -> int:
    db = _db()
    db.create_all()
    password = os.environ.get("SENTINEL_NEW_USER_PASSWORD") or (
        getpass.getpass("Password (blank = generate): ") if sys.stdin.isatty() else ""
    )
    try:
        created = _ensure_user(db, args.username, Role(args.role), password or None)
    except PasswordPolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if created is None:
        print(f"user '{args.username}' already exists", file=sys.stderr)
        return 1
    print(f"created {args.role} '{args.username}'" + ("" if password else f" with password: {created}"))
    return 0


def cmd_enrollment_token(args: argparse.Namespace) -> int:
    from sentinel.server.services.ingest import create_enrollment_token

    db = _db()
    db.create_all()
    with db.session() as s:
        token, raw = create_enrollment_token(s, description=args.description, hours=args.hours, created_by_id=None)
        print(json.dumps({"token": raw, "expires_at": token.expires_at.isoformat()}))
    return 0


def cmd_demo_seed(args: argparse.Namespace) -> int:
    from sentinel.server.demo.lab import seed_demo

    db = _db()
    db.create_all()
    if args.with_users:
        for name, role in (("admin", Role.ADMIN), ("analyst", Role.ANALYST), ("viewer", Role.VIEWER)):
            pw = _ensure_user(db, name, role, None)
            if pw:
                print(f"created demo user {name:8} ({role.value:7}) password: {pw}")
    with db.session() as s:
        result = seed_demo(s, get_settings(), seed=args.seed)
    print(json.dumps(result, indent=2))
    return 0


def cmd_run_workflow(args: argparse.Namespace) -> int:
    from sentinel.server.automation.engine import AutomationError, execute_run, request_run
    from sentinel.server.models import RunStatus

    db = _db()
    with db.session() as s:
        try:
            run = request_run(
                s, args.key, params=json.loads(args.params), trigger="manual", dry_run=args.dry_run, requested_by=None
            )
        except AutomationError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        run.requested_by_name = "cli"
        if run.status is RunStatus.QUEUED:
            execute_run(s, run, get_settings())
        print(
            json.dumps(
                {"id": run.id, "status": run.status.value, "result": run.result, "error": run.error},
                indent=2,
                default=str,
            )
        )
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run(
        "sentinel.server.asgi:app",
        host=args.host,
        port=args.port,
        proxy_headers=True,
        forwarded_allow_ips=args.forwarded_allow_ips,
        log_config=None,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-server")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--host", default="127.0.0.1")
    r.add_argument("--port", type=int, default=8000)
    r.add_argument("--forwarded-allow-ips", default="127.0.0.1")
    r.set_defaults(fn=cmd_run)
    sub.add_parser("migrate").set_defaults(fn=cmd_migrate)
    u = sub.add_parser("create-user")
    u.add_argument("username")
    u.add_argument("--role", choices=[r.value for r in Role], default="viewer")
    u.set_defaults(fn=cmd_create_user)
    t = sub.add_parser("enrollment-token")
    t.add_argument("--hours", type=int, default=24)
    t.add_argument("--description", default="cli")
    t.set_defaults(fn=cmd_enrollment_token)
    d = sub.add_parser("demo-seed")
    d.add_argument("--seed", type=int, default=1337)
    d.add_argument("--with-users", action="store_true", help="create admin/analyst/viewer with random passwords")
    d.set_defaults(fn=cmd_demo_seed)
    w = sub.add_parser("run-workflow")
    w.add_argument("key")
    w.add_argument("--params", default="{}")
    w.add_argument("--dry-run", action="store_true")
    w.set_defaults(fn=cmd_run_workflow)
    args = p.parse_args(argv)
    result: int = args.fn(args)
    return result


if __name__ == "__main__":
    sys.exit(main())
