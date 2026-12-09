import importlib.util
from pathlib import Path
from types import SimpleNamespace


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "backend"
    / "migrations"
    / "versions"
    / "d6e8f91a2c43_add_simulation_evidence_status.py"
)
SPEC = importlib.util.spec_from_file_location(
    "infrasecure_simulation_evidence_migration",
    MIGRATION_PATH,
)
MIGRATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MIGRATION)


def test_simulation_evidence_migration_adds_nullable_ids_and_json(monkeypatch):
    calls = []

    def add_column(table, column):
        calls.append(("add", table, column.name, column.nullable))

    def create_unique_constraint(name, table, columns):
        calls.append(("unique", name, table, columns))

    def drop_column(table, name):
        calls.append(("drop", table, name))

    def drop_constraint(name, table, type_):
        calls.append(("drop_constraint", name, table, type_))

    monkeypatch.setattr(
        MIGRATION,
        "op",
        SimpleNamespace(
            add_column=add_column,
            create_unique_constraint=create_unique_constraint,
            drop_column=drop_column,
            drop_constraint=drop_constraint,
        ),
    )

    MIGRATION.upgrade()
    MIGRATION.downgrade()

    assert calls[:4] == [
        ("add", "attack_runs", "execution_id", True),
        (
            "unique",
            "uq_attack_runs_execution_id",
            "attack_runs",
            ["execution_id"],
        ),
        ("add", "attack_runs", "evidence_status", False),
        ("add", "attack_runs", "evidence_details", True),
    ]
    assert calls[-4:] == [
        ("drop", "attack_runs", "evidence_details"),
        ("drop", "attack_runs", "evidence_status"),
        (
            "drop_constraint",
            "uq_attack_runs_execution_id",
            "attack_runs",
            "unique",
        ),
        ("drop", "attack_runs", "execution_id"),
    ]
    assert MIGRATION.down_revision == "ab41d63e20f7"
