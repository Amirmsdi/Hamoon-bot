"""``python -m hamoon.karvar.smoke login`` — stage-1 real test (login only).

Prints only sanitized metadata (outcome class, HTTP status, latency, JSON key
names). Never prints the token, password or response body. Requires the
user's explicit approval before it is run against the real Karvar API.
"""

from __future__ import annotations

import asyncio
import sys

from pydantic import ValidationError

from hamoon.core.config import describe_validation_error, load_karvar_settings
from hamoon.karvar.client import KarvarClient


async def _login() -> int:
    client = KarvarClient(load_karvar_settings())
    try:
        rec = await client.login()
    finally:
        await client.aclose()
    print(
        f"login: outcome={rec.outcome_class} category={rec.category} phase={rec.transport_phase} "
        f"http={rec.http_status} latency_ms={rec.latency_ms} content={rec.content_type_class} "
        f"json_shape={rec.json_shape} keys={rec.json_top_level_keys} unlisted={rec.json_unlisted_key_count} "
        f"exception={rec.exception_class}"
    )
    return 0 if rec.outcome_class == "success" else 1


def main() -> None:
    if sys.argv[1:] != ["login"]:
        print("usage: python -m hamoon.karvar.smoke login", file=sys.stderr)
        sys.exit(2)
    try:
        code = asyncio.run(_login())
    except ValidationError as exc:
        print(describe_validation_error(exc), file=sys.stderr)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
