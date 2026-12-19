import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import postgres_backup


REVISION = "e9f4b77c0a21"


def _result(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _successful_backup_runner(commands):
    def run(command, **kwargs):
        commands.append((command, kwargs))
        executable = Path(command[0]).name
        if executable == "pg_dump":
            archive = next(
                argument.split("=", 1)[1]
                for argument in command
                if argument.startswith("--file=")
            )
            Path(archive).write_bytes(b"mock PostgreSQL custom archive")
        if executable == "psql":
            query = next(
                argument.split("=", 1)[1]
                for argument in command
                if argument.startswith("--command=")
            )
            if "to_regclass" in query:
                return _result(stdout="t")
            return _result(stdout=REVISION)
        return _result(stdout="Archive listing")

    return run


def _make_bundle(path):
    path.mkdir()
    archive = path / postgres_backup.BACKUP_FILENAME
    archive.write_bytes(b"mock PostgreSQL custom archive")
    (path / postgres_backup.MANIFEST_FILENAME).write_text(
        json.dumps({
            "format": "custom",
            "source_database": "infra_live",
            "alembic_state": {
                "table_present": True,
                "revisions": [REVISION],
            },
            "sha256": postgres_backup._sha256(archive),
        }),
        encoding="utf-8",
    )


def test_backup_creates_hashed_native_archive_without_password_arguments(
    tmp_path,
    monkeypatch,
    capsys,
):
    password_file = tmp_path / "pgpass.conf"
    password_file.write_text("localhost:5432:infra_live:infra_user:secret\n")
    monkeypatch.setenv("PGPASSWORD", "never-forward-this")
    commands = []
    monkeypatch.setattr(
        postgres_backup.subprocess,
        "run",
        _successful_backup_runner(commands),
    )

    result = postgres_backup.main([
        "backup",
        "--database",
        "infra_live",
        "--output-dir",
        str(tmp_path / "backups"),
        "--pgpassfile",
        str(password_file),
    ])

    assert result == 0
    assert "Backup created and validated" in capsys.readouterr().out
    pg_dump_command, pg_dump_options = next(
        item for item in commands if Path(item[0][0]).name == "pg_dump"
    )
    assert "--format=custom" in pg_dump_command
    assert "--no-owner" in pg_dump_command
    assert "--no-acl" in pg_dump_command
    assert "never-forward-this" not in " ".join(pg_dump_command)
    assert "PGPASSWORD" not in pg_dump_options["env"]
    assert pg_dump_options["env"]["PGPASSFILE"] == str(password_file.resolve())

    bundle = next((tmp_path / "backups").iterdir())
    manifest = json.loads(
        (bundle / postgres_backup.MANIFEST_FILENAME).read_text(
            encoding="utf-8"
        )
    )
    assert manifest["alembic_state"]["revisions"] == [REVISION]
    assert manifest["sha256"] == postgres_backup._sha256(
        bundle / postgres_backup.BACKUP_FILENAME
    )


def test_backup_failure_removes_staging_bundle_and_reports_error(
    tmp_path,
    monkeypatch,
    capsys,
):
    def fail_dump(command, **kwargs):
        if Path(command[0]).name == "pg_dump":
            return _result(1, stderr="connection refused")
        if Path(command[0]).name == "psql":
            query = next(
                argument.split("=", 1)[1]
                for argument in command
                if argument.startswith("--command=")
            )
            return _result(stdout="t" if "to_regclass" in query else REVISION)
        return _result()

    monkeypatch.setattr(postgres_backup.subprocess, "run", fail_dump)

    result = postgres_backup.main([
        "backup",
        "--database",
        "infra_live",
        "--output-dir",
        str(tmp_path / "backups"),
    ])

    assert result == 1
    assert "pg_dump' failed" in capsys.readouterr().err
    assert list((tmp_path / "backups").iterdir()) == []


def test_backup_rejects_bad_database_names_before_running_tools():
    with pytest.raises(SystemExit) as error:
        postgres_backup.main([
            "backup",
            "--database",
            "live;drop database",
            "--output-dir",
            "backups",
        ])
    assert error.value.code == 2


def test_restore_refuses_source_database_and_nonempty_targets(
    tmp_path,
    monkeypatch,
    capsys,
):
    monkeypatch.setenv("DB_NAME", "infra_live")
    bundle = tmp_path / "bundle"
    _make_bundle(bundle)
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        if Path(command[0]).name == "pg_restore":
            return _result(stdout="Archive listing")
        if Path(command[0]).name == "psql":
            return _result(stdout="1")
        return _result()

    monkeypatch.setattr(postgres_backup.subprocess, "run", run)

    result = postgres_backup.main([
        "restore",
        str(bundle),
        "--source-database",
        "infra_live",
        "--target-database",
        "infra_test",
    ])

    assert result == 1
    assert "not empty" in capsys.readouterr().err
    assert not any(
        Path(command[0]).name == "pg_restore"
        and "--single-transaction" in command
        for command in commands
    )

    commands.clear()
    result = postgres_backup.main([
        "restore",
        str(bundle),
        "--source-database",
        "infra_live",
        "--target-database",
        "infra_live",
    ])
    assert result == 1
    assert "Refusing to restore into the source database" in capsys.readouterr().err
    assert commands == []


def test_restore_refuses_configured_application_database(
    tmp_path,
    monkeypatch,
    capsys,
):
    bundle = tmp_path / "bundle"
    _make_bundle(bundle)
    monkeypatch.setenv("DB_NAME", "infra_test")
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        return _result(stdout="Archive listing")

    monkeypatch.setattr(postgres_backup.subprocess, "run", run)

    result = postgres_backup.main([
        "restore",
        str(bundle),
        "--source-database",
        "infra_live",
        "--target-database",
        "infra_test",
    ])

    assert result == 1
    assert "configured application database" in capsys.readouterr().err
    assert not any(
        Path(command[0]).name == "pg_restore"
        and "--single-transaction" in command
        for command in commands
    )


def test_restore_requires_live_database_identity(
    tmp_path,
    monkeypatch,
    capsys,
):
    monkeypatch.delenv("DB_NAME", raising=False)
    bundle = tmp_path / "bundle"
    _make_bundle(bundle)
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        return _result(stdout="Archive listing")

    monkeypatch.setattr(postgres_backup.subprocess, "run", run)

    result = postgres_backup.main([
        "restore",
        str(bundle),
        "--source-database",
        "infra_live",
        "--target-database",
        "infra_test",
    ])

    assert result == 1
    assert "Set DB_NAME" in capsys.readouterr().err
    assert not any(
        Path(command[0]).name == "pg_restore"
        and "--single-transaction" in command
        for command in commands
    )


def test_restore_verifies_archive_migration_state_and_uses_atomic_restore(
    tmp_path,
    monkeypatch,
    capsys,
):
    monkeypatch.setenv("DB_NAME", "infra_live")
    bundle = tmp_path / "bundle"
    _make_bundle(bundle)
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        executable = Path(command[0]).name
        if executable == "pg_restore":
            if "--list" in command:
                return _result(stdout="Archive listing")
            return _result()
        if executable == "psql":
            query = next(
                argument.split("=", 1)[1]
                for argument in command
                if argument.startswith("--command=")
            )
            if "count(*)" in query:
                return _result(stdout="0")
            if "to_regclass" in query:
                return _result(stdout="t")
            return _result(stdout=REVISION)
        return _result()

    monkeypatch.setattr(postgres_backup.subprocess, "run", run)

    result = postgres_backup.main([
        "restore",
        str(bundle),
        "--source-database",
        "infra_live",
        "--target-database",
        "infra_test",
    ])

    assert result == 0
    assert "migration state verified" in capsys.readouterr().out
    restore_command = next(
        command for command in commands
        if Path(command[0]).name == "pg_restore"
        and "--single-transaction" in command
    )
    assert "--exit-on-error" in restore_command
    assert "--no-owner" in restore_command
    assert "--no-acl" in restore_command
    assert "--clean" not in restore_command
    assert "--dbname=infra_test" in restore_command


def test_restore_failure_is_reported_without_claiming_success(
    tmp_path,
    monkeypatch,
    capsys,
):
    monkeypatch.setenv("DB_NAME", "infra_live")
    bundle = tmp_path / "bundle"
    _make_bundle(bundle)
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        if Path(command[0]).name == "pg_restore":
            if "--list" in command:
                return _result(stdout="Archive listing")
            return _result(1, stderr="restore transaction aborted")
        return _result(stdout="0")

    monkeypatch.setattr(postgres_backup.subprocess, "run", run)

    result = postgres_backup.main([
        "restore",
        str(bundle),
        "--source-database",
        "infra_live",
        "--target-database",
        "infra_test",
    ])

    assert result == 1
    assert "restore transaction aborted" in capsys.readouterr().err
    assert sum(
        Path(command[0]).name == "pg_restore"
        and "--single-transaction" in command
        for command in commands
    ) == 1
    assert not any(
        Path(command[0]).name == "psql"
        and "alembic_version" in " ".join(command)
        for command in commands
    )


def test_restore_reports_migration_revision_mismatch(
    tmp_path,
    monkeypatch,
    capsys,
):
    monkeypatch.setenv("DB_NAME", "infra_live")
    bundle = tmp_path / "bundle"
    _make_bundle(bundle)

    def run(command, **kwargs):
        if Path(command[0]).name == "pg_restore":
            return _result(stdout="Archive listing")
        query = next(
            argument.split("=", 1)[1]
            for argument in command
            if argument.startswith("--command=")
        )
        if "count(*)" in query:
            return _result(stdout="0")
        if "to_regclass" in query:
            return _result(stdout="t")
        return _result(stdout="older_revision")

    monkeypatch.setattr(postgres_backup.subprocess, "run", run)

    result = postgres_backup.main([
        "restore",
        str(bundle),
        "--source-database",
        "infra_live",
        "--target-database",
        "infra_test",
    ])

    assert result == 1
    assert "does not match the backup manifest" in capsys.readouterr().err


def test_verify_rejects_tampered_archive_before_using_postgres_tools(
    tmp_path,
    monkeypatch,
    capsys,
):
    bundle = tmp_path / "bundle"
    _make_bundle(bundle)
    (bundle / postgres_backup.BACKUP_FILENAME).write_bytes(b"modified")
    commands = []
    monkeypatch.setattr(
        postgres_backup.subprocess,
        "run",
        lambda command, **kwargs: commands.append(command) or _result(),
    )

    result = postgres_backup.main(["verify", str(bundle)])

    assert result == 1
    assert "SHA-256 does not match" in capsys.readouterr().err
    assert commands == []


def test_restore_cli_requires_distinct_named_databases():
    with pytest.raises(SystemExit) as error:
        postgres_backup.main([
            "restore",
            "bundle",
            "--source-database",
            "infra_live",
        ])
    assert error.value.code == 2
