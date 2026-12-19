"""Create, verify, and restore InfraSecure PostgreSQL custom-format backups."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path


BACKUP_FILENAME = "database.dump"
MANIFEST_FILENAME = "manifest.json"
DATABASE_NAME_PATTERN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,62}\Z")
BACKUP_PREFIX_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}\Z")


class BackupError(Exception):
    """A backup or restore operation could not be completed safely."""


def database_name(value):
    if not DATABASE_NAME_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "database names must be 1-63 ASCII letters, digits, underscores, "
            "or hyphens, and may not start with a hyphen"
        )
    return value


def positive_seconds(value):
    try:
        seconds = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout must be a positive integer") from error
    if seconds < 1:
        raise argparse.ArgumentTypeError("timeout must be a positive integer")
    return seconds


def _connection_environment(pgpassfile):
    environment = os.environ.copy()
    environment.pop("PGPASSWORD", None)
    if pgpassfile:
        path = Path(pgpassfile).expanduser()
        if not path.is_file():
            raise BackupError(f"PGPASSFILE does not exist or is not a file: {path}")
        environment["PGPASSFILE"] = str(path.resolve())
    return environment


def _connection_arguments(args):
    result = []
    for option, value in (
        ("--host", args.host),
        ("--port", args.port),
        ("--username", args.username),
    ):
        if value:
            result.append(f"{option}={value}")
    return result


def _run(tool, arguments, environment, timeout):
    try:
        result = subprocess.run(
            [tool, *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
            env=environment,
        )
    except FileNotFoundError as error:
        raise BackupError(
            f"PostgreSQL utility '{tool}' was not found; install PostgreSQL "
            "client tools or specify its executable path."
        ) from error
    except subprocess.TimeoutExpired as error:
        raise BackupError(
            f"PostgreSQL utility '{tool}' exceeded the {timeout}-second timeout."
        ) from error

    if result.returncode:
        detail = result.stderr.strip()
        message = f"PostgreSQL utility '{tool}' failed with exit code {result.returncode}."
        if detail:
            message = f"{message} {detail}"
        raise BackupError(message)
    return result.stdout.strip()


def _psql(args, database, query, environment):
    return _run(
        args.psql,
        [
            "--no-psqlrc",
            "--no-password",
            "--quiet",
            "--tuples-only",
            "--no-align",
            *_connection_arguments(args),
            f"--dbname={database}",
            f"--command={query}",
        ],
        environment,
        args.timeout,
    )


def _migration_state(args, database, environment):
    present = _psql(
        args,
        database,
        "SELECT to_regclass('public.alembic_version') IS NOT NULL;",
        environment,
    )
    if present.lower() not in ("t", "true", "f", "false"):
        raise BackupError(
            f"Could not determine whether {database!r} has alembic_version."
        )
    if present.lower() in ("f", "false"):
        return {"table_present": False, "revisions": []}

    output = _psql(
        args,
        database,
        "SELECT version_num FROM public.alembic_version ORDER BY version_num;",
        environment,
    )
    revisions = [line.strip() for line in output.splitlines() if line.strip()]
    return {"table_present": True, "revisions": revisions}


def _sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as backup_file:
        for chunk in iter(lambda: backup_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validated_bundle(bundle_path, args, environment):
    bundle_path = Path(bundle_path).expanduser().resolve()
    if not bundle_path.is_dir():
        raise BackupError(f"Backup bundle directory does not exist: {bundle_path}")

    manifest_path = bundle_path / MANIFEST_FILENAME
    archive_path = bundle_path / BACKUP_FILENAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BackupError(f"Backup manifest is missing or invalid: {error}") from error

    alembic_state = manifest.get("alembic_state") if isinstance(manifest, dict) else None
    valid_alembic_state = (
        isinstance(alembic_state, dict)
        and isinstance(alembic_state.get("table_present"), bool)
        and isinstance(alembic_state.get("revisions"), list)
        and all(
            isinstance(revision, str)
            and re.fullmatch(r"[A-Za-z0-9_]{1,64}", revision)
            for revision in alembic_state["revisions"]
        )
        and (
            alembic_state["table_present"]
            or not alembic_state["revisions"]
        )
    )
    if (
        not isinstance(manifest, dict)
        or manifest.get("format") != "custom"
        or not isinstance(manifest.get("source_database"), str)
        or not isinstance(manifest.get("sha256"), str)
        or not re.fullmatch(r"[a-f0-9]{64}", manifest["sha256"])
        or not valid_alembic_state
    ):
        raise BackupError("Backup manifest is missing required integrity metadata.")
    if not archive_path.is_file():
        raise BackupError(f"Backup archive is missing: {archive_path}")
    if _sha256(archive_path) != manifest["sha256"]:
        raise BackupError("Backup archive SHA-256 does not match its manifest.")

    _run(args.pg_restore, ["--list", str(archive_path)], environment, args.timeout)
    return archive_path, manifest


def _backup(args):
    output_directory = Path(args.output_dir).expanduser().resolve()
    output_directory.mkdir(parents=True, exist_ok=True)
    if not output_directory.is_dir():
        raise BackupError(f"Backup output path is not a directory: {output_directory}")

    environment = _connection_environment(args.pgpassfile)
    source_state_before = _migration_state(args, args.database, environment)
    staging_directory = Path(
        tempfile.mkdtemp(prefix=".infrasecure-pg-", dir=output_directory)
    )
    try:
        archive_path = staging_directory / BACKUP_FILENAME
        _run(
            args.pg_dump,
            [
                "--format=custom",
                "--no-owner",
                "--no-acl",
                "--no-password",
                *_connection_arguments(args),
                f"--file={archive_path}",
                f"--dbname={args.database}",
            ],
            environment,
            args.timeout,
        )
        if not archive_path.is_file() or archive_path.stat().st_size == 0:
            raise BackupError("pg_dump completed without creating a non-empty archive.")

        _run(
            args.pg_restore,
            ["--list", str(archive_path)],
            environment,
            args.timeout,
        )
        source_state_after = _migration_state(args, args.database, environment)
        if source_state_before != source_state_after:
            raise BackupError(
                "The database migration revision changed during backup; "
                "retry when migrations are not running."
            )

        manifest = {
            "format": "custom",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "source_database": args.database,
            "alembic_state": source_state_after,
            "sha256": _sha256(archive_path),
        }
        (staging_directory / MANIFEST_FILENAME).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bundle_name = f"{args.prefix}_{timestamp}_{uuid.uuid4().hex}"
        final_directory = output_directory / bundle_name
        os.rename(staging_directory, final_directory)
        staging_directory = None
        print(f"Backup created and validated: {final_directory}")
        return 0
    finally:
        if staging_directory is not None and staging_directory.exists():
            shutil.rmtree(staging_directory)


def _verify(args):
    environment = _connection_environment(args.pgpassfile)
    archive_path, manifest = _validated_bundle(
        args.backup, args, environment
    )
    if args.target_database:
        restored_state = _migration_state(
            args, args.target_database, environment
        )
        if restored_state != manifest["alembic_state"]:
            raise BackupError(
                "Restored database Alembic revision does not match the backup "
                "manifest."
            )
    print(f"Backup archive and SHA-256 verified: {archive_path}")
    return 0


def _restore(args):
    if args.source_database == args.target_database:
        raise BackupError(
            "Refusing to restore into the source database. Choose a separate "
            "empty test database."
        )

    environment = _connection_environment(args.pgpassfile)
    archive_path, manifest = _validated_bundle(args.backup, args, environment)
    if args.source_database != manifest.get("source_database"):
        raise BackupError(
            "The supplied source database does not match the backup manifest."
        )
    configured_live_database = os.environ.get("DB_NAME")
    if not configured_live_database:
        raise BackupError(
            "Set DB_NAME to the configured application database before "
            "restoring; this is required to protect the live database."
        )
    if args.target_database == configured_live_database:
        raise BackupError(
            "Refusing to restore into DB_NAME, the configured application "
            "database. Choose a separate test database."
        )

    table_count = _psql(
        args,
        args.target_database,
        (
            "SELECT count(*) FROM pg_catalog.pg_class c "
            "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "AND n.nspname NOT LIKE 'pg_toast%' "
            "AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S');"
        ),
        environment,
    )
    if table_count != "0":
        raise BackupError(
            f"Target database {args.target_database!r} is not empty "
            f"({table_count} user objects found); no restore was attempted."
        )

    _run(
        args.pg_restore,
        [
            "--exit-on-error",
            "--single-transaction",
            "--no-owner",
            "--no-acl",
            "--no-password",
            *_connection_arguments(args),
            f"--dbname={args.target_database}",
            str(archive_path),
        ],
        environment,
        args.timeout,
    )

    restored_state = _migration_state(
        args, args.target_database, environment
    )
    if restored_state != manifest["alembic_state"]:
        raise BackupError(
            "Restore completed, but the target Alembic revision does not "
            "match the backup manifest. Keep this isolated database for "
            "investigation; do not use it as the live database."
        )
    print(
        f"Backup restored and migration state verified in "
        f"{args.target_database!r}."
    )
    return 0


def _build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Create, validate, and restore InfraSecure PostgreSQL custom "
            "archives. Passwords are read only through PostgreSQL's "
            "password-file mechanism."
        )
    )
    commands = parser.add_subparsers(dest="command", required=True)

    backup = commands.add_parser("backup", help="create a validated backup bundle")
    backup.add_argument(
        "--database",
        type=database_name,
        default=os.environ.get("PGDATABASE") or os.environ.get("DB_NAME"),
        required=not (os.environ.get("PGDATABASE") or os.environ.get("DB_NAME")),
    )
    backup.add_argument("--output-dir", required=True)
    backup.add_argument("--prefix", default="infrasecure")
    _add_connection_options(backup)
    backup.add_argument("--pg-dump", default="pg_dump")
    backup.add_argument("--pg-restore", default="pg_restore")
    backup.add_argument("--psql", default="psql")
    backup.set_defaults(handler=_backup)

    verify = commands.add_parser("verify", help="check a backup and optional restored database")
    verify.add_argument("backup")
    verify.add_argument("--target-database", type=database_name)
    _add_connection_options(verify)
    verify.add_argument("--pg-restore", default="pg_restore")
    verify.add_argument("--psql", default="psql")
    verify.set_defaults(handler=_verify)

    restore = commands.add_parser(
        "restore",
        help="restore only to a separate, empty database",
    )
    restore.add_argument("backup")
    restore.add_argument("--source-database", type=database_name, required=True)
    restore.add_argument("--target-database", type=database_name, required=True)
    _add_connection_options(restore)
    restore.add_argument("--pg-restore", default="pg_restore")
    restore.add_argument("--psql", default="psql")
    restore.set_defaults(handler=_restore)
    return parser


def _add_connection_options(parser):
    parser.add_argument("--host", default=os.environ.get("PGHOST"))
    parser.add_argument("--port", default=os.environ.get("PGPORT"))
    parser.add_argument("--username", default=os.environ.get("PGUSER"))
    parser.add_argument(
        "--pgpassfile",
        default=os.environ.get("PGPASSFILE"),
        help="PostgreSQL password file; never pass a password as an argument.",
    )
    parser.add_argument(
        "--timeout",
        type=positive_seconds,
        default=3600,
        help="timeout per PostgreSQL utility invocation in seconds",
    )


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "backup":
        if not BACKUP_PREFIX_PATTERN.fullmatch(args.prefix):
            parser.error("--prefix must contain only safe filename characters")
    try:
        return args.handler(args)
    except (BackupError, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
