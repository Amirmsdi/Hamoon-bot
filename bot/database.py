"""لایه‌ی ساده‌ی دیتابیس (SQLite) برای نگهداری کاربران و اشتراک‌ها."""
import sqlite3
from contextlib import closing
from pathlib import Path

from .config import DB_PATH


def _connect() -> sqlite3.Connection:
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(_connect()) as conn, conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                telegram_id INTEGER PRIMARY KEY,
                first_name  TEXT,
                username    TEXT,
                created_at  TEXT DEFAULT CURRENT_TIMESTAMP
            );

            -- برای مراحل بعد (ثبت اشتراک + احراز هویت با OTP)
            CREATE TABLE IF NOT EXISTS subscriptions (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id         INTEGER NOT NULL REFERENCES users(telegram_id),
                subscription_number TEXT NOT NULL,
                verified            INTEGER DEFAULT 0,
                created_at          TEXT DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (telegram_id, subscription_number)
            );
            """
        )


def register_user(telegram_id: int, first_name: str | None, username: str | None) -> bool:
    """کاربر را ثبت می‌کند. اگر کاربر جدید بود True و اگر قبلاً وجود داشت False برمی‌گرداند."""
    with closing(_connect()) as conn, conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO users (telegram_id, first_name, username) VALUES (?, ?, ?)",
            (telegram_id, first_name, username),
        )
        return cur.rowcount == 1


def get_subscriptions(telegram_id: int) -> list[sqlite3.Row]:
    with closing(_connect()) as conn:
        return conn.execute(
            "SELECT * FROM subscriptions WHERE telegram_id = ? AND verified = 1 ORDER BY id",
            (telegram_id,),
        ).fetchall()
