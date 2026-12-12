"""Server console for admin bootstrap / recovery. Passwords are read without echo.

    python -m hamoon.admin create-owner --username owner --display-name "Owner"
    python -m hamoon.admin set-password --username owner
    python -m hamoon.admin link-telegram --username owner --telegram-id <id>
    python -m hamoon.admin enroll-totp --username owner [--reset]

``create-owner`` works only while no admin exists. ``link-telegram`` binds the
owner to a Telegram account; the admin console inside the bot is then shown to
that account only (other admins are added from the console by the owner).
``enroll-totp`` shows the TOTP secret on the server terminal only (refuses without a
TTY) and confirms it with a code; final review decisions in the bot need that TOTP.
``--reset`` replaces an enrolled secret (audited, all sessions revoked).
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from pydantic import ValidationError

from hamoon.core.config import (
    describe_validation_error,
    load_admin_crypto_settings,
    load_crypto_settings,
    load_settings,
)
from hamoon.core.crypto import KeyConfigError, build_admin_ring, build_crypto
from hamoon.database.engine import build_engine
from hamoon.services.admin import AdminError, AdminService
from hamoon.services.auth import AuthService, TotpEnrolmentError

MAX_CONFIRM_TRIES = 3


def _require_tty() -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("refused: enroll-totp needs an interactive terminal (TTY); the secret is never written to "
              "pipes, files or logs", file=sys.stderr)
        sys.exit(2)


async def _enroll_totp(engine, username: str, reset: bool) -> None:
    try:
        keys = build_crypto(load_crypto_settings())
        ring = build_admin_ring(load_admin_crypto_settings(), keys.keyno_enc, keys.mobile_enc, keys.privacy_hmac)
    except KeyConfigError as exc:
        print(f"refused: encryption keys invalid: {exc}", file=sys.stderr)
        sys.exit(2)
    service = AuthService(engine, ring)
    secret_b32, uri = await service.cli_totp_begin(username, reset=reset)
    # terminal only (checked above); never logged
    sys.stdout.write("\nAdd this account to the authenticator app (enter the key manually):\n")
    sys.stdout.write(f"  key: {secret_b32}\n  uri: {uri}\n\n")
    sys.stdout.flush()
    del secret_b32, uri
    for _ in range(MAX_CONFIRM_TRIES):
        code = getpass.getpass("Current 6-digit code from the app: ")
        if await service.cli_totp_confirm(username, code):
            print("TOTP enrolled. Clear the terminal scrollback now (e.g. `clear && printf '\\e[3J'`).")
            return
        print("code not accepted; wait for the next code and try again", file=sys.stderr)
    print("not confirmed: the pending secret stays unconfirmed (run enroll-totp again)", file=sys.stderr)
    sys.exit(1)


def _read_password() -> str:
    first = getpass.getpass("New password (min 12 chars): ")
    if first != getpass.getpass("Repeat password: "):
        print("passwords do not match", file=sys.stderr)
        sys.exit(2)
    return first


async def _run(args: argparse.Namespace, password: str) -> None:
    engine = build_engine(load_settings(), application_name="hamoon-admin-cli")
    try:
        service = AdminService(engine)
        if args.command == "enroll-totp":
            await _enroll_totp(engine, args.username, args.reset)
        elif args.command == "link-telegram":
            admin = await service.link_owner_telegram_cli(args.username, args.telegram_id)
            print(f"owner {admin.username} is linked to its Telegram account (admin panel in the bot)")
        elif args.command == "create-owner":
            admin = await service.bootstrap_owner(args.username, args.display_name, password)
            print(f"owner created: {admin.username} (next: link-telegram)")
        else:
            await service.set_password_cli(args.username, password)
            print("password updated; all sessions of this admin were revoked")
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m hamoon.admin")
    sub = parser.add_subparsers(dest="command", required=True)
    owner = sub.add_parser("create-owner")
    owner.add_argument("--username", required=True)
    owner.add_argument("--display-name", required=True)
    reset = sub.add_parser("set-password")
    reset.add_argument("--username", required=True)
    link = sub.add_parser("link-telegram")
    link.add_argument("--username", required=True)
    link.add_argument("--telegram-id", required=True, type=int)
    totp = sub.add_parser("enroll-totp")
    totp.add_argument("--username", required=True)
    totp.add_argument("--reset", action="store_true", help="replace an already enrolled TOTP (audited)")
    args = parser.parse_args()
    if args.command == "enroll-totp":
        _require_tty()
    password = "" if args.command in ("link-telegram", "enroll-totp") else _read_password()
    try:
        asyncio.run(_run(args, password))
    except ValidationError as exc:
        print(describe_validation_error(exc), file=sys.stderr)
        sys.exit(2)
    except (AdminError, TotpEnrolmentError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
