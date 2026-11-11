from telegram import Update
from telegram.ext import ContextTypes

from . import database as db
from . import keyboards as kb
from . import texts


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    is_new = db.register_user(user.id, user.first_name, user.username)

    if is_new:
        await update.message.reply_text(texts.WELCOME_NEW, reply_markup=kb.new_user_menu())
    else:
        await update.message.reply_text(
            texts.WELCOME_BACK.format(name=user.first_name or ""),
            reply_markup=kb.returning_user_menu(),
        )


async def on_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    await query.edit_message_text(texts.HELP, reply_markup=kb.back_button())


async def on_add_subscription(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    # TODO: مرحله‌ی بعد — دریافت شماره اشتراک، ارسال به API سامانه کارور و تأیید OTP
    await query.edit_message_text(texts.ADD_SUBSCRIPTION, reply_markup=kb.back_button())


async def on_my_subscriptions(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()

    subs = db.get_subscriptions(update.effective_user.id)
    if not subs:
        text = texts.NO_SUBSCRIPTIONS
    else:
        lines = [f"{i}. {s['subscription_number']}" for i, s in enumerate(subs, 1)]
        text = texts.MY_SUBSCRIPTIONS_HEADER + "\n\n" + "\n".join(lines)

    await query.edit_message_text(text, reply_markup=kb.back_button())


async def on_back(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """بازگشت به منوی اصلی (کاربری که دکمه می‌زند حتماً قبلاً استارت کرده)."""
    query = update.callback_query
    await query.answer()
    await query.edit_message_text(
        texts.WELCOME_BACK.format(name=update.effective_user.first_name or ""),
        reply_markup=kb.returning_user_menu(),
    )
