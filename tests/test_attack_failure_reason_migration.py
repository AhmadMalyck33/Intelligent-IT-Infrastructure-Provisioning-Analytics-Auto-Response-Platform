import importlib.util
from pathlib import Path
from types import SimpleNamespace


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "backend"
    / "migrations"
    / "versions"
    / "c8d11a4e7b20_add_attack_failure_reason.py"
)
SPEC = importlib.util.spec_from_file_location(
    "infrasecure_failure_reason_migration",
    MIGRATION_PATH,
)
MIGRATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MIGRATION)


def test_failure_reason_migration_adds_and_removes_nullable_text(monkeypatch):
    calls = []

    def add_column(table, column):
        calls.append(("add", table, column.name, column.type, column.nullable))

    def drop_column(table, name):
        calls.append(("drop", table, name))

    monkeypatch.setattr(
        MIGRATION,
        "op",
        SimpleNamespace(
            add_column=add_column,
            drop_column=drop_column,
        ),
    )

    MIGRATION.upgrade()
    MIGRATION.downgrade()

    assert calls[0][:3] == ("add", "attack_runs", "failure_reason")
    assert calls[0][4] is True
    assert calls[1] == ("drop", "attack_runs", "failure_reason")
    assert MIGRATION.down_revision == "f4a12d9b7c63"
