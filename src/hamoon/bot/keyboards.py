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
CONSENT_YES = "consent:yes"
CONSENT_NO = "consent:no"
CANCEL = "cancel"
ACCESS_YES = "acc:yes:"
ACCESS_NO = "acc:no:"


def main_menu() -> M:
    return M([[B(t.BTN_REGISTER, callback_data=REGISTER)], [B(t.BTN_MY_SUBS, callback_data=MY_SUBS)],
              [B(t.BTN_HELP, callback_data=HELP)]])


def consent() -> M:
    return M([[B(t.BTN_ACCEPT, callback_data=CONSENT_YES), B(t.BTN_DECLINE, callback_data=CONSENT_NO)]])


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
