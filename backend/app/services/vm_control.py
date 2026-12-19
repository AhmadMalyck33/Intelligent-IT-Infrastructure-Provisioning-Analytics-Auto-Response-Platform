import csv
import io
import re
import shutil
import subprocess
from pathlib import Path

from flask import current_app


class VMControlError(RuntimeError):
    pass


class VirtualBoxControl:
    REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
    EXECUTABLES = {
        "vbox": (
            "VBOXMANAGE_EXECUTABLE",
            ("VBoxManage", "VBoxManage.exe"),
            (r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",),
        ),
        "vagrant": (
            "VAGRANT_EXECUTABLE",
            ("vagrant", "vagrant.exe"),
            (r"C:\Program Files\Vagrant\bin\vagrant.exe",),
        ),
    }
    OPERATION_TIMEOUTS = {
        "snapshot_take": ("VBOX_SNAPSHOT_TAKE_TIMEOUT_SECONDS", 240),
        "snapshot_restore": ("VBOX_SNAPSHOT_RESTORE_TIMEOUT_SECONDS", 240),
        "snapshot_delete": ("VBOX_SNAPSHOT_DELETE_TIMEOUT_SECONDS", 120),
        "snapshot_list": ("VBOX_SNAPSHOT_LIST_TIMEOUT_SECONDS", 30),
        "vbox_info": ("VBOX_INFO_TIMEOUT_SECONDS", 30),
        "vagrant_halt": ("VAGRANT_HALT_TIMEOUT_SECONDS", 120),
        "vagrant_up": ("VAGRANT_UP_TIMEOUT_SECONDS", 240),
        "vagrant_ssh": ("VAGRANT_SSH_TIMEOUT_SECONDS", 60),
        "vagrant_status": ("VAGRANT_STATUS_TIMEOUT_SECONDS", 30),
        "vagrant_resume": ("VAGRANT_RESUME_TIMEOUT_SECONDS", 120),
        "vagrant_destroy": ("VAGRANT_DESTROY_TIMEOUT_SECONDS", 300),
    }
    SNAPSHOT_ENTRY_PATTERN = re.compile(
        r'^Snapshot(Name|UUID)(?:-(\d+(?:-\d+)*))?="([^"]*)"$'
    )
    NO_SNAPSHOTS_MESSAGE = "This machine does not have any snapshots"

    @classmethod
    def resolve_executable(cls, tool):
        try:
            config_key, names, fallbacks = cls.EXECUTABLES[tool]
        except KeyError as error:
            raise VMControlError("Unsupported VM control executable") from error

        configured = current_app.config.get(config_key)
        if configured:
            return str(configured)

        for name in names:
            executable = shutil.which(name)
            if executable:
                return executable

        for fallback in fallbacks:
            if Path(fallback).is_file():
                return fallback

        label = "VBoxManage" if tool == "vbox" else "Vagrant"
        raise VMControlError(f"{label} was not found")

    @classmethod
    def run_vbox(
        cls,
        arguments,
        working_directory=None,
        timeout_operation=None,
    ):
        arguments = tuple(str(argument) for argument in arguments)
        operation = timeout_operation or cls._vbox_operation(arguments)
        command = [cls.resolve_executable("vbox"), *arguments]
        return cls.run_command(
            command,
            working_directory or cls.REPOSITORY_ROOT,
            operation,
        )

    @classmethod
    def run_vagrant(
        cls,
        arguments,
        working_directory=None,
        environment=None,
        timeout_operation=None,
    ):
        arguments = tuple(str(argument) for argument in arguments)
        operation = timeout_operation or cls._vagrant_operation(arguments)
        command = [cls.resolve_executable("vagrant"), *arguments]
        lab_directory = (
            working_directory
            or cls.REPOSITORY_ROOT / "infrastructure" / "multi-machine"
        )
        return cls.run_command(
            command,
            lab_directory,
            operation,
            environment=environment,
        )

    @classmethod
    def run_command(
        cls,
        command,
        working_directory,
        operation,
        environment=None,
    ):
        timeout = cls._operation_timeout(operation)
        try:
            result = subprocess.run(
                command,
                cwd=str(working_directory),
                env=environment,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            cls._log_failure(operation, getattr(error, "stderr", ""))
            raise VMControlError(
                f"The VM control operation '{operation}' failed"
            ) from None

        if result.returncode != 0:
            if (
                operation == "snapshot_list"
                and cls.NO_SNAPSHOTS_MESSAGE.casefold()
                in "\n".join((
                    str(result.stdout or ""),
                    str(result.stderr or ""),
                )).casefold()
            ):
                # VBoxManage reports an empty snapshot list with exit code 1.
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout="",
                    stderr="",
                )
            cls._log_failure(operation, result.stderr)
            raise VMControlError(
                f"The VM control operation '{operation}' failed"
            )
        return result

    @classmethod
    def _operation_timeout(cls, operation):
        try:
            config_key, default = cls.OPERATION_TIMEOUTS[operation]
        except KeyError as error:
            raise VMControlError("Unsupported VM control operation") from error

        timeout = current_app.config.get(config_key, default)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, int)
            or timeout <= 0
        ):
            raise VMControlError(
                f"The configured timeout for '{operation}' is invalid"
            )
        return timeout

    @classmethod
    def _log_failure(cls, operation, stderr):
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        else:
            stderr = str(stderr or "")
        current_app.logger.error(
            "VM control operation '%s' failed; stderr tail (up to 1000 chars): %s",
            operation,
            stderr[-1000:],
        )

    @staticmethod
    def _vbox_operation(arguments):
        if len(arguments) >= 3 and arguments[0] == "snapshot":
            return f"snapshot_{arguments[2]}"
        if arguments and arguments[0] == "showvminfo":
            return "vbox_info"
        raise VMControlError("Unsupported VirtualBox operation")

    @staticmethod
    def _vagrant_operation(arguments):
        if not arguments:
            raise VMControlError("Unsupported Vagrant operation")
        operation = f"vagrant_{arguments[0]}"
        if operation not in VirtualBoxControl.OPERATION_TIMEOUTS:
            raise VMControlError("Unsupported Vagrant operation")
        return operation

    @classmethod
    def parse_snapshot_list(cls, output):
        snapshots = {}
        for line in output.splitlines():
            match = cls.SNAPSHOT_ENTRY_PATTERN.fullmatch(line)
            if match is None:
                continue
            field_name, index, value = match.groups()
            entry = snapshots.setdefault(index or "", {})
            entry["name" if field_name == "Name" else "uuid"] = value

        def sort_key(index):
            return (
                ()
                if not index
                else tuple(int(part) for part in index.split("-"))
            )

        return [
            {
                "name": entry["name"],
                "uuid": entry.get("uuid"),
                "index": index,
            }
            for index, entry in sorted(
                snapshots.items(),
                key=lambda item: sort_key(item[0]),
            )
            if "name" in entry
        ]

    @staticmethod
    def parse_vagrant_status(output, machine_name):
        for row in csv.reader(io.StringIO(output)):
            if (
                len(row) >= 4
                and row[1] == machine_name
                and row[2].lower() == "state"
            ):
                return row[3].strip().lower()
        return None
