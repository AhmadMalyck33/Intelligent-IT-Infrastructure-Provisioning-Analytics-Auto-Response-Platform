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
   `7e2a41c9b653 (head)`, and `db check` should report no new upgrade
   operations. All nine application tables and `alembic_version` are created
   by migrations alone.

## Updating an existing installation

Back up the database using the normal PostgreSQL backup process, then run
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
