import logging

from telegram import Update
from telegram.ext import Application, CallbackQueryHandler, CommandHandler

from bot import handlers
from bot import keyboards as kb
from bot.config import BOT_TOKEN
from bot.database import init_db

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logging.getLogger("httpx").setLevel(logging.WARNING)


def main() -> None:
    init_db()

    app = Application.builder().token(BOT_TOKEN).build()

    app.add_handler(CommandHandler("start", handlers.start))
    app.add_handler(CallbackQueryHandler(handlers.on_add_subscription, pattern=f"^{kb.CB_ADD_SUB}$"))
    app.add_handler(CallbackQueryHandler(handlers.on_help, pattern=f"^{kb.CB_HELP}$"))
    app.add_handler(CallbackQueryHandler(handlers.on_my_subscriptions, pattern=f"^{kb.CB_MY_SUBS}$"))
    app.add_handler(CallbackQueryHandler(handlers.on_back, pattern=f"^{kb.CB_BACK}$"))

    logging.info("Bot is running...")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
