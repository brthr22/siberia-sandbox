"""SIBERIA SANDBOX admin CLI:  siberia-admin <command> ...

  create-user USERNAME --role admin|analyst|viewer [--name "ФИО"]   (password from stdin or prompt)
  reset-password USERNAME                                          (password from stdin or prompt)
  set-role USERNAME ROLE
  disable USERNAME | enable USERNAME
  list-users
  cleanup                                                          (apply retention now)
"""
from __future__ import annotations

import argparse
import getpass
import sys

from . import db, users


def _password(args: argparse.Namespace) -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Пароль: ")
    if first != getpass.getpass("Повтор: "):
        raise users.UserError("пароли не совпадают")
    return first


def _user_id(name: str) -> int:
    user = users.get_with_hash(name)
    if user is None:
        raise users.UserError(f"нет пользователя {name}")
    return int(user["id"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="siberia-admin")
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-user")
    c.add_argument("username")
    c.add_argument("--role", default="analyst", choices=users.ROLES)
    c.add_argument("--name", default="")
    c.add_argument("--if-missing", action="store_true", help="do nothing if the user exists")
    sub.add_parser("reset-password").add_argument("username")
    r = sub.add_parser("set-role")
    r.add_argument("username")
    r.add_argument("role", choices=users.ROLES)
    sub.add_parser("disable").add_argument("username")
    sub.add_parser("enable").add_argument("username")
    sub.add_parser("list-users")
    sub.add_parser("cleanup")
    args = parser.parse_args(argv)

    db.init()
    users.init()
    try:
        if args.cmd == "create-user":
            if args.if_missing and users.get_with_hash(args.username):
                print(f"{args.username}: уже существует")
                return 0
            users.create(args.username, _password(args), args.role, args.name)
            users.audit("cli", "user_create", f"{args.username} role={args.role}")
        elif args.cmd == "reset-password":
            users.set_password(_user_id(args.username), _password(args))
            users.audit("cli", "user_update", f"{args.username} password")
        elif args.cmd == "set-role":
            users.set_role(_user_id(args.username), args.role)
            users.audit("cli", "user_update", f"{args.username} role={args.role}")
        elif args.cmd in ("disable", "enable"):
            users.set_active(_user_id(args.username), args.cmd == "enable")
            users.audit("cli", "user_update", f"{args.username} {args.cmd}")
        elif args.cmd == "list-users":
            for u in users.list_users():
                print(f"{u['username']:<20} {u['role']:<8} {'active' if u['active'] else 'disabled'}")
        elif args.cmd == "cleanup":
            from .worker import cleanup
            cleanup()
    except users.UserError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
