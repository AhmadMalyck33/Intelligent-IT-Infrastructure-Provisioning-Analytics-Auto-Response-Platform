# Database setup and migrations

InfraSecure uses PostgreSQL and Flask-Migrate/Alembic. Migrations are the
authoritative way to create or update the application schema; do not use
`db.create_all()` for a real installation.

## New developer installation (Windows PowerShell)

1. Install PostgreSQL and Python 3.12, then create and activate a Python
   environment from the repository root:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   py -3.12 -m pip install -r backend\requirements.txt
   ```

2. Create a private environment file and edit it locally. Do not commit the
   copied `.env` or send its passwords/tokens to anyone:

   ```powershell
   Copy-Item backend\.env.example backend\.env
   code backend\.env
   ```

   Set `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT`, and `DB_NAME` for the
   local PostgreSQL instance, plus a private `SECRET_KEY`. Leave optional
   Splunk credentials blank if Splunk is not being configured.

3. Create the database named by `DB_NAME`. With PostgreSQL's command-line
   tools, replace the example database/user with the values from the private
   environment file; `createdb` prompts for a password when required:

   ```powershell
   createdb -U postgres infrastructure_platform
   ```

4. Apply the complete schema from the repository root:

   ```powershell
   Set-Location backend
   py -3.12 -m flask --app run.py db upgrade
   py -3.12 -m flask --app run.py db current
   py -3.12 -m flask --app run.py db check
   ```

   `db upgrade` applies all revisions in order. `db current` should report
   `e9f4b77c0a21 (head)`, and `db check` should report no new upgrade
   operations. All nine application tables and `alembic_version` are created
   by migrations alone.

## Updating an existing installation

Create and verify a PostgreSQL backup using the workflow below, then run
`py -3.12 -m flask --app run.py db upgrade` from `backend`. The development
database was at `dc4f6c1a8b27` before the additive `7e2a41c9b653`
provisioning-log migration. That revision adds only `provisioning_logs` and
preserves existing records. Do not run `db downgrade`, `db stamp head`, or
`db.create_all()` as a way to repair a live database.

The original `829cf5e869b9` revision was an empty placeholder used to stamp an
already-existing schema. It now contains the initial schema snapshot so a new,
unstamped database can be initialized. A database already stamped at that
revision will not rerun it; only use it for an empty database or follow the
existing database's verified migration history.

For a legacy database that already contains application tables but has no
`alembic_version`, do not stamp it automatically. Back it up, compare all
tables, columns, indexes, constraints and data to the migration history, and
only then choose a reviewed baseline/stamp procedure.

## Isolated migration verification

Use a separate, empty PostgreSQL database for migration and downgrade tests.
Never point these commands at the configured application database. If the
test database already exists, choose another unused name; do not overwrite it:

```powershell
createdb -U postgres infrastructure_platform_migration_test
$env:DB_NAME = "infrastructure_platform_migration_test"
Set-Location backend
py -3.12 -m flask --app run.py db upgrade
py -3.12 -m flask --app run.py db current
py -3.12 -m flask --app run.py db check
```

Only while `DB_NAME` is confirmed to be the isolated test database, the
empty-schema downgrade can be checked and reapplied:

```powershell
py -3.12 -m flask --app run.py db downgrade base
py -3.12 -m flask --app run.py db upgrade
py -3.12 -m flask --app run.py db current
Remove-Item Env:DB_NAME
```

The response-tracking downgrade makes `auto_response_log.attack_run_id`
non-nullable again. It is not safe for a populated database containing
alert-triggered response rows without an attack run; test this downgrade only
on the empty migration-test database. The full migration chain was verified
on a separately created temporary PostgreSQL database with upgrade, `db check`,
downgrade to `base`, and a second upgrade/check cycle. The temporary database
was removed afterward; the configured application database was not used for
downgrade testing.

## PostgreSQL backup and restore

Use the PostgreSQL client utilities (`pg_dump`, `pg_restore`, and `psql`) from
the same or a newer PostgreSQL major version than the server. The helper uses
the native custom archive format, stores a SHA-256 manifest, checks the archive
with `pg_restore --list`, and records the database's Alembic revision. It never
changes the source database. It excludes owner and ACL commands so the archive
can be restored by a different authorized database role; provision the target
database with the intended application owner/permissions first.

The database contains nine application tables. `systems` is referenced by
attack runs, response records, recovery records, and provisioning logs;
attack-run evidence is referenced by log samples, AI rules, evaluations,
responses, and recoveries; evaluations are referenced by baseline comparisons
and response records. `ai_rules` may also reference their source log sample.
The ORM does not configure cascading deletes for these foreign keys, so a
database-wide dump is preferable to selective table exports. JSON columns
contain configuration, raw/parsed telemetry, attack evidence, model analysis,
evaluation results, response details, and recovery verification. Timestamp
columns use timezone-aware database types. The inspected application does not
define automatic database-record retention or deletion; backups preserve the
database state at the dump's consistent snapshot.

### Configure credentials without command-line passwords

Install the PostgreSQL client tools and configure standard libpq connection
variables in the current PowerShell session. Put the password in PostgreSQL's
password file, not in command arguments or a shell command:

```powershell
$env:PGHOST = "localhost"
$env:PGPORT = "5432"
$env:PGUSER = "postgres"
$env:PGPASSFILE = Join-Path $env:APPDATA "postgresql\pgpass.conf"
```

Create the password file outside the repository and restrict access to the
account running the backup. Its line format is
`hostname:port:database:username:password`; escape colons and backslashes as
required by PostgreSQL's password-file format. On Windows, PostgreSQL reads
`%APPDATA%\postgresql\pgpass.conf` by default; setting `PGPASSFILE` explicitly
makes the selected file unambiguous. The script removes `PGPASSWORD` from its
child-process environment and uses `--no-password`, so missing credentials
fail clearly instead of prompting or being written to a log.

### Create and verify a backup

Choose a protected backup directory outside the repository. Backups contain
all application rows, including JSON evidence, log data, credentials-related
configuration values stored in records, and timestamps; protect and encrypt
them accordingly.

```powershell
$backupDirectory = "D:\InfraSecureBackups"
New-Item -ItemType Directory -Force $backupDirectory | Out-Null
py -3.12 backend\scripts\postgres_backup.py backup `
    --database infrastructure_platform `
    --output-dir $backupDirectory
```

Each successful run creates a new, uniquely named bundle containing
`database.dump` and `manifest.json`. A failed dump or validation removes its
staging files and does not publish a bundle. Verify a bundle before copying it
off-host or relying on it:

```powershell
py -3.12 backend\scripts\postgres_backup.py verify `
    "D:\InfraSecureBackups\<bundle-name>"
```

Verification checks the archive listing and SHA-256. Keep both bundle files
together. Archive changes invalidate the SHA-256 check; the JSON manifest is
not signed, so protect both files with restricted, preferably immutable,
storage. For a starting retention policy, keep 7 daily, 4 weekly, and 12
monthly recovery points, then adjust retention to the deployment's
recovery-point objective and legal requirements.
Periodically restore a retained backup into a disposable database; a successful
dump alone is not proof of recoverability. Retention and off-site replication
must preserve the manifest with the archive.

### Restore to an isolated test database

Never restore over the configured application database. The restore command
requires distinct source and target database names, refuses any target with
user tables, views, materialized/foreign tables, partitions, or sequences, and
does not use `pg_restore --clean`. Set `DB_NAME` to the live application's
configured database name before invoking restore; the helper requires it and
refuses that target even if it is empty. Create a new, empty database first;
`createdb` fails rather than replacing an existing database:

```powershell
## Set this to the live application's DB_NAME from its private environment file.
$env:DB_NAME = "infrastructure_platform"
## Set this to the application's DB_USER; PGUSER can remain the database administrator.
$env:DB_USER = "infrastructure_app"
createdb --no-password --owner $env:DB_USER infrastructure_platform_restore_test
py -3.12 backend\scripts\postgres_backup.py restore `
    "D:\InfraSecureBackups\<bundle-name>" `
    --source-database infrastructure_platform `
    --target-database infrastructure_platform_restore_test
```

Restore runs with `--single-transaction --exit-on-error`. PostgreSQL rolls back
the target restore if an object or row fails to restore. The helper compares
the target's `alembic_version` state with the state recorded at backup time;
afterward, independently verify the restored database against the checked-out
models and migrations:

```powershell
$env:DB_NAME = "infrastructure_platform_restore_test"
Push-Location backend
try {
    py -3.12 -m flask --app run.py db current
    py -3.12 -m flask --app run.py db check
} finally {
    Pop-Location
    Remove-Item Env:DB_NAME
}
```

For the current migration graph, the expected head is `e9f4b77c0a21`.
`db check` must report no ungenerated schema changes. If the restored backup is
from an older revision, first validate it in isolation, then run `db upgrade`
against this test database and repeat `db current` and `db check`. Do not run
those commands against the live database as part of a restore test. The backup
contains database objects and rows, not cluster roles or tablespaces; create
required roles and target ownership separately before restoring.

### Failed migration or suspected corruption

Before a planned migration, create and verify a backup. If a migration fails,
stop application writes where practical, preserve the failed database and its
logs for diagnosis, and restore the backup into a separate test database first.
Compare its Alembic revision, run `db check`, and verify application-critical
relationships and evidence before deciding on a recovery. Do not use
`db stamp`, `db downgrade`, or `pg_restore --clean` to conceal a failed
migration.

For suspected corruption, stop writes and preserve the original database for
forensics. Validate the last known-good backup by restoring it to a new,
isolated database and checking the migration state and application data. This
helper intentionally cannot overwrite the source database; any production
cutover or replacement requires a separately reviewed recovery plan, explicit
owner approval, and a verified rollback point. Database backups do not replace
PostgreSQL WAL archiving or point-in-time recovery where a deployment requires
recovery to a time between full backups.
