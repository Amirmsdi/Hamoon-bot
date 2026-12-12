import importlib
from pathlib import Path

import pytest

PACKAGES = [
    "hamoon",
    "hamoon.core",
    "hamoon.core.config",
    "hamoon.core.logging",
    "hamoon.database",
    "hamoon.database.base",
    "hamoon.database.engine",
    "hamoon.database.healthcheck",
    "hamoon.repositories",
    "hamoon.services",
    "hamoon.karvar",
    "hamoon.audit",
    "hamoon.bot",
    "hamoon.worker",
    "hamoon.core.crypto",
    "hamoon.core.normalize",
    "hamoon.core.keygen",
    "hamoon.karvar.client",
    "hamoon.karvar.outcomes",
    "hamoon.karvar.smoke",
    "hamoon.audit.writer",
    "hamoon.audit.sanitizer",
    "hamoon.repositories.store",
    "hamoon.services.states",
    "hamoon.services.decisions",
    "hamoon.services.registration",
    "hamoon.services.recovery",
    "hamoon.bot.texts",
    "hamoon.bot.keyboards",
    "hamoon.bot.handlers",
    "hamoon.bot.app",
    "hamoon.bot.admin_panel",
    "hamoon.services.admin",
    "hamoon.services.console",
    "hamoon.services.review",
    "hamoon.services.auth",
    "hamoon.repositories.console",
    "hamoon.repositories.admins",
    "hamoon.repositories.reviews",
]


@pytest.mark.parametrize("name", ["hamoon.web", "hamoon.admin_bot"])
def test_web_panel_and_separate_admin_bot_are_removed(name):
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(name)


@pytest.mark.parametrize("name", PACKAGES)
def test_package_imports(name):
    importlib.import_module(name)


def test_no_orm_models_yet():
    from hamoon.database.base import Base

    assert Base.metadata.tables == {}


def test_metadata_uses_naming_convention():
    from hamoon.database.base import NAMING_CONVENTION, Base

    assert Base.metadata.naming_convention == NAMING_CONVENTION


def test_alembic_scripts_are_discoverable():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    root = Path(__file__).resolve().parents[2]
    script = ScriptDirectory.from_config(Config(str(root / "alembic.ini")))
    assert script.get_current_head() == "0013"
