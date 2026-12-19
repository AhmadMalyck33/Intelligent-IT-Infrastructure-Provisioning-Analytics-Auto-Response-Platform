import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.integration
@pytest.mark.postgres
def test_postgres_migrations_match_models(tmp_path):
    repository_root = Path(__file__).resolve().parents[2]
    backend_directory = repository_root / "backend"
    report_directory = Path(
        os.environ.get("CI_REPORT_DIR", str(tmp_path))
    )
    report_directory.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(backend_directory)
    environment.setdefault(
        "SECRET_KEY",
        "integration-test-secret-key-with-at-least-32-characters",
    )
    environment.setdefault(
        "INFRASECURE_API_KEY",
        "integration-test-api-key-with-at-least-32-characters",
    )

    commands = (
        ("upgrade", "upgrade"),
        ("check", "check"),
        ("current", "current"),
        ("heads", "heads"),
    )
    outputs = {}

    for report_name, command in commands:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "flask",
                "--app",
                "run.py",
                "db",
                command,
            ],
            cwd=backend_directory,
            env=environment,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        output = result.stdout + result.stderr
        outputs[report_name] = output
        (report_directory / f"postgres-migration-{report_name}.txt").write_text(
            output,
            encoding="utf-8",
        )
        assert result.returncode == 0, (
            f"Flask migration command '{command}' failed:\n{output}"
        )

    head_lines = [
        line for line in outputs["heads"].splitlines() if line.strip()
    ]
    assert len(head_lines) == 1, (
        f"Expected exactly one Alembic head; found {head_lines!r}"
    )
