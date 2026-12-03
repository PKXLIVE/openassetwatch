"""Create the first OpenAssetWatch administrator account.

Run once on the backend host, after the database is reachable:

    python -m app.operator_bootstrap --username admin --display-name "Site administrator"

The password is read from standard input: prompted twice without echo on a
terminal, or read as the first line of piped input. It never appears in the
command line, the environment, logs or output. The command applies pending
schema migrations, then refuses if any active administrator already exists;
later accounts are created by an administrator through the access
administration routes.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from typing import TextIO

from .operator_access import (
    OperatorAccessError,
    PasswordPolicyError,
    check_password_policy,
    clean_text,
    hash_password,
    normalize_username,
)
from .operator_access_store import SqlOperatorAccessStore


def _read_password(stdin: TextIO) -> str:
    if stdin.isatty():
        first = getpass.getpass("Administrator password: ")
        if getpass.getpass("Repeat the password: ") != first:
            raise SystemExit("The passwords did not match; nothing was created.")
        return first
    return stdin.readline().rstrip("\r\n")


def main(argv: list[str] | None = None, *, stdin: TextIO | None = None,
         store: SqlOperatorAccessStore | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create the first OpenAssetWatch administrator.")
    parser.add_argument("--username", required=True)
    parser.add_argument("--display-name", required=True)
    args = parser.parse_args(argv)
    username = normalize_username(args.username)
    if username is None:
        print("Username must be 3 to 64 of a-z, 0-9, '.', '_' or '-', starting with a letter or digit.",
              file=sys.stderr)
        return 2
    try:
        display_name = clean_text(args.display_name, field="display name", maximum=120)
        password = check_password_policy(_read_password(stdin or sys.stdin))
    except PasswordPolicyError as exc:
        print(f"Password refused: {exc.detail}.", file=sys.stderr)
        return 2
    except OperatorAccessError as exc:
        print(f"Refused: {exc.detail}.", file=sys.stderr)
        return 2
    if store is None:
        from .database import ensure_database_schema

        ensure_database_schema()
        store = SqlOperatorAccessStore()
    try:
        operator_id = store.bootstrap_administrator(username=username, display_name=display_name,
                                                    password_hash=hash_password(password))
    except OperatorAccessError as exc:
        print(f"Refused: {exc.detail}.", file=sys.stderr)
        return 1
    print(f"Created administrator {username} ({operator_id}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
