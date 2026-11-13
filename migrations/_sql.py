"""Helper for hand-written SQL migrations.

asyncpg prepares every statement, so multi-statement strings are not allowed:
each migration passes a list of single statements. ``exec_driver_sql`` is used
so SQLAlchemy does not interpret ``:name`` inside function bodies as binds.
"""

from collections.abc import Iterable

from alembic import op


def run(statements: Iterable[str]) -> None:
    bind = op.get_bind()
    for stmt in statements:
        stmt = stmt.strip()
        if stmt:
            bind.exec_driver_sql(stmt)
