from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from . import texts

# شناسه‌ی callback دکمه‌ها
CB_ADD_SUB = "add_sub"
CB_HELP = "help"
CB_MY_SUBS = "my_subs"
CB_BACK = "back"


def new_user_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [InlineKeyboardButton(texts.BTN_ADD_SUBSCRIPTION, callback_data=CB_ADD_SUB)],
            [InlineKeyboardButton(texts.BTN_HELP, callback_data=CB_HELP)],
        ]
    )


def returning_user_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [InlineKeyboardButton(texts.BTN_MY_SUBSCRIPTIONS, callback_data=CB_MY_SUBS)],
            [InlineKeyboardButton(texts.BTN_ADD_NEW_SUBSCRIPTION, callback_data=CB_ADD_SUB)],
        ]
    )


def back_button() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[InlineKeyboardButton(texts.BTN_BACK, callback_data=CB_BACK)]]
    )
