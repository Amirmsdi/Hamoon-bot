"""The SQL literals in migration 0005 must match the Python state machine."""

import importlib.util
from pathlib import Path

from hamoon.services import states as s

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    path = next((ROOT / "migrations" / "versions").glob(f"{name}_*.py"))
    spec = importlib.util.spec_from_file_location(f"mig_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M5 = _load("0005")
M2 = _load("0002")
M10 = _load("0010")


def test_status_sets():
    assert set(M5.ALL_STATUSES) == {x.value for x in s.Status}
    assert set(M5.INTERACTIVE) == {x.value for x in s.INTERACTIVE}
    assert set(M5.REVIEW) == {x.value for x in s.REVIEW}
    assert set(M5.TERMINAL) == {x.value for x in s.TERMINAL}
    assert set(M5.OPEN) == {x.value for x in s.OPEN}
    assert set(M5.MOBILE_PRESENT) == {x.value for x in s.MOBILE_PRESENT}


def test_reasons_and_transitions():
    assert set(M5.HOLD_SUBMISSION_UNKNOWN) == {x.value for x in s.HOLD_REASONS_BY_STATUS[s.Status.SUBMISSION_UNKNOWN]}
    assert set(M5.HOLD_NEEDS_REVIEW) == {x.value for x in s.HOLD_REASONS_BY_STATUS[s.Status.NEEDS_REVIEW]}
    assert set(M5.HOLD_VERIFICATION_UNKNOWN) == {
        x.value for x in s.HOLD_REASONS_BY_STATUS[s.Status.VERIFICATION_UNKNOWN]
    }
    assert set(M5.CLOSE_CANCELLED) == {x.value for x in s.CLOSE_REASONS_BY_STATUS[s.Status.CANCELLED]}
    assert {(a, b) for a, b in M5.TRANSITIONS} | set(M10.REVIEW_EXITS) == {(a.value, b.value) for a, b in s.TRANSITIONS}
    assert set(M10.REVIEW_EXITS) == {(a.value, b.value) for a, b in s.REVIEW_EXITS}


def test_audit_catalog_enums_cover_states():
    assert set(M2.STATUSES.split(",")) == {x.value for x in s.Status}
    assert set(M2.HOLD_REASONS.split(",")) == {x.value for x in s.HoldReason}
    assert set(M2.CLOSE_REASONS.split(",")) | set(M10.NEW_CLOSE_REASONS) == {x.value for x in s.CloseReason}


def test_review_resolution_model():
    assert {o: (t, c) for o, (t, c) in M10.OUTCOMES.items()} == {
        o.value: (t.value, c.value) for o, (t, c) in s.RESOLUTION_TARGETS.items()
    }
    assert set(M10.REVIEW) == {x.value for x in s.REVIEW}
    assert tuple(M10.EVIDENCE_TYPES) == s.EVIDENCE_TYPES
    assert M10.PROPOSAL_TTL == f"{s.PROPOSAL_TTL_DAYS} days"
    for status, outcomes in s.OUTCOMES_BY_REVIEW_STATUS.items():
        for o in outcomes:
            assert (status, s.RESOLUTION_TARGETS[o][0]) in s.TRANSITIONS


def test_migration_chain():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(Config(str(ROOT / "alembic.ini")))
    revs = [r.revision for r in script.walk_revisions()]
    assert revs == ["0013", "0012", "0011", "0010", "0009", "0008", "0007", "0006", "0005", "0004", "0003", "0002", "0001"]
