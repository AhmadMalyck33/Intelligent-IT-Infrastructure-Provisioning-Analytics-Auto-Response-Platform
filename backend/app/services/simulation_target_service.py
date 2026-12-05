import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from flask import current_app


class UnsupportedSimulationTarget(ValueError):
    pass


@dataclass(frozen=True)
class SimulationTarget:
    machine_name: str
    virtualbox_name: str
    hostname: str
    ip_address: str
    lab_directory: Path
    additional_targets: int | None
    expected_vm_uuid: str | None
    managed: bool


def resolve_simulation_target(system):
    if str(system.environment or "").lower() != "lab":
        raise UnsupportedSimulationTarget(
            "Controlled simulations are limited to registered lab systems."
        )

    project_root = Path(__file__).resolve().parents[3]
    legacy_lab_directory = Path(
        current_app.config.get(
            "VAGRANT_LAB_DIR",
            project_root / "infrastructure",
        )
    )
    if (
        system.ip_address == "192.168.56.30"
        and system.hostname == "fyp-linux-target"
    ):
        return SimulationTarget(
            machine_name="default",
            virtualbox_name="FYP-Linux-Target",
            hostname="fyp-linux-target",
            ip_address="192.168.56.30",
            lab_directory=legacy_lab_directory,
            additional_targets=None,
            expected_vm_uuid=None,
            managed=False,
        )

    configuration = system.configuration_state
    if not isinstance(configuration, dict):
        configuration = {}

    machine_name = configuration.get("vagrant_machine")
    if (
        configuration.get("managed_by") != "infrasecure-provisioner"
        or configuration.get("virtual_machine_state") == "destroyed"
        or str(system.status or "").lower() == "inactive"
        or configuration.get("guest_verified") is not True
        or str(configuration.get("provider", "")).lower() != "virtualbox"
        or not isinstance(machine_name, str)
        or re.fullmatch(r"target(?:0[2-9]|[1-6][0-9]|70)", machine_name) is None
    ):
        raise UnsupportedSimulationTarget(
            "Only verified, InfraSecure-managed VirtualBox lab VMs are supported."
        )

    machine_number = int(machine_name.removeprefix("target"))
    expected_hostname = f"infrasecure-{machine_name}"
    expected_ip = f"192.168.56.{29 + machine_number}"
    vm_uuid = configuration.get("vm_uuid")
    try:
        normalized_uuid = str(uuid.UUID(vm_uuid))
    except (AttributeError, TypeError, ValueError) as error:
        raise UnsupportedSimulationTarget(
            "The managed VM registration has no valid VirtualBox UUID."
        ) from error

    if (
        system.hostname != expected_hostname
        or system.ip_address != expected_ip
        or configuration.get("guest_hostname") != expected_hostname
        or configuration.get("guest_ip_address") != expected_ip
    ):
        raise UnsupportedSimulationTarget(
            "The registered VM hostname or address does not match its lab slot."
        )

    lab_directory = Path(
        current_app.config.get(
            "MULTI_MACHINE_VAGRANT_LAB_DIR",
            project_root / "infrastructure" / "multi-machine",
        )
    )
    return SimulationTarget(
        machine_name=machine_name,
        virtualbox_name=f"InfraSecure-{machine_name}",
        hostname=expected_hostname,
        ip_address=expected_ip,
        lab_directory=lab_directory,
        additional_targets=machine_number - 1,
        expected_vm_uuid=normalized_uuid,
        managed=True,
    )
