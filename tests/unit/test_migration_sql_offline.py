"""Offline checks of the hand-written migration SQL (no database needed)."""

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERSIONS = sorted((ROOT / "migrations" / "versions").glob("00*.py"))


def _collect(path: Path, fn: str) -> list[str]:
    spec = importlib.util.spec_from_file_location(f"offline_{path.stem}_{fn}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out: list[str] = []
    module.run = lambda stmts: out.extend(s.strip() for s in stmts if s.strip())
    getattr(module, fn)()
    return out


@pytest.mark.parametrize("path", VERSIONS, ids=lambda p: p.stem[:4])
def test_statements_build_and_are_single(path):
    for fn in ("upgrade", "downgrade"):
        try:
            stmts = _collect(path, fn)
        except RuntimeError:  # 0009 downgrade refuses by design
            assert fn == "downgrade"
            continue
        assert stmts, (path.name, fn)
        for s in stmts:
            assert not re.search(r"\{[A-Za-z_][A-Za-z0-9_.()]*\}", s), "unrendered f-string placeholder"


@pytest.mark.parametrize("path", VERSIONS, ids=lambda p: p.stem[:4])
def test_no_bare_case_in_plpgsql_if(path):
    # PL/pgSQL reads an IF condition up to the first THEN: CASE ... THEN must be parenthesised
    # (this broke 0005 once).
    for s in _collect(path, "upgrade"):
        for cond in re.findall(r"\b(?:ELS)?IF\b(.*?)\bTHEN\b", s, flags=re.S):
            assert not re.search(r"(?<!\()\bCASE\b", cond), (path.name, cond.strip()[:80])


def _m10():
    path = next(p for p in VERSIONS if p.stem.startswith("0010"))
    spec = importlib.util.spec_from_file_location("offline_m10", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_0010_patches_earlier_functions_exactly_once():
    m10 = _m10()
    new, original = m10._patched_functions()
    guard, pair = new
    assert guard.startswith("CREATE OR REPLACE FUNCTION hamoon.registration_requests_guard()")
    for a, b in m10.REVIEW_EXITS:
        assert f"('{a}','{b}')" in guard and f"('{a}','{b}')" not in original[0]
    assert "review_resolutions" in pair and "review_resolutions" not in original[1]
    # the rest of each body is unchanged
    assert guard.count("RAISE EXCEPTION") == original[0].count("RAISE EXCEPTION")


def test_0010_two_admin_rules_present():
    sql = "\n".join(_collect(next(p for p in VERSIONS if p.stem.startswith("0010")), "upgrade"))
    for needle in (
        "decided_by_admin_id <> proposed_by_admin_id",
        "the proposer cannot decide their own proposal",
        "decisions require an active MFA web session of the decider",
        "approval requires official evidence",
        "leaving review requires a two-admin approved resolution in this transaction",
        "admins cannot change their own role or status",
        "only an owner can reactivate an admin",
        "at least one active owner is required",
        "admins cannot act on their own requests",
    ):
        assert needle in sql, needle
