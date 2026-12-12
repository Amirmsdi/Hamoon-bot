"""Inline keyboards. Callback data never contains personal data (only public ids)."""

from __future__ import annotations

import uuid

from telegram import InlineKeyboardButton as B
from telegram import InlineKeyboardMarkup as M

from hamoon.bot import texts as t

REGISTER = "reg"
MY_SUBS = "subs"
HELP = "help"
MENU = "menu"
KEYNO_HELP = "keyno_help"
LEGACY_CONSENT = "consent:"  # buttons of the removed consent step in old chats
CANCEL = "cancel"
ACCESS_YES = "acc:yes:"
ACCESS_NO = "acc:no:"
ADMIN_HOME = "adm:home"


def main_menu(admin: bool = False) -> M:
    rows = [[B(t.BTN_REGISTER, callback_data=REGISTER)], [B(t.BTN_MY_SUBS, callback_data=MY_SUBS)],
            [B(t.BTN_HELP, callback_data=HELP)]]
    if admin:  # cosmetic only: every adm: callback re-checks the admin + permission server-side
        rows.append([B(t.BTN_ADMIN, callback_data=ADMIN_HOME)])
    return M(rows)


def keyno_prompt() -> M:
    """While the bot waits for the subscription number: where to find it + cancel."""
    return M([[B(t.BTN_KEYNO_HELP, callback_data=KEYNO_HELP)], [B(t.BTN_CANCEL, callback_data=CANCEL)]])


def cancel_only() -> M:
    return M([[B(t.BTN_CANCEL, callback_data=CANCEL)]])


def access_question(public_id: uuid.UUID) -> M:
    return M(
        [
            [B(t.BTN_ACCESS_YES, callback_data=ACCESS_YES + str(public_id))],
            [B(t.BTN_ACCESS_NO, callback_data=ACCESS_NO + str(public_id))],
        ]
    )


def cancel_or_menu() -> M:
    return M([[B(t.BTN_CANCEL, callback_data=CANCEL)], [B(t.BTN_MENU, callback_data=MENU)]])


def back_to_menu() -> M:
    return M([[B(t.BTN_MENU, callback_data=MENU)]])
