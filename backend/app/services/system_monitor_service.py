from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import ipaddress
import math
import platform
import subprocess

from flask import current_app


_MONITORING_STATE_KEY = "_monitoring"


def ping_host(ip_address, timeout_seconds):
    if platform.system() == "Windows":
        command = [
            "ping",
            "-n",
            "1",
            "-w",
            str(max(1, int(timeout_seconds * 1000))),
            ip_address,
        ]
    elif platform.system() == "Linux":
        command = [
            "ping",
            "-c",
            "1",
            "-W",
            str(max(1, math.ceil(timeout_seconds))),
            ip_address,
        ]
    else:
        raise RuntimeError("ICMP monitoring is unsupported on this platform")

    try:
        result = subprocess.run(
            command,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds + 1,
        )
    except subprocess.TimeoutExpired:
        return False

    return result.returncode == 0


def _monitor_target(ip_address, allowed_networks):
    if not isinstance(ip_address, str) or not ip_address.strip():
        return None, "unknown", "No IP address is registered"

    try:
        address = ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return None, "unknown", "The registered IP address is invalid"

    if (
        not address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or not any(
            address.version == network.version and address in network
            for network in allowed_networks
        )
    ):
        return (
            None,
            "not_monitored",
            "The address is outside the approved private lab networks",
        )

    return str(address), None, None


def refresh_registered_systems(systems):
    allowed_networks = tuple(
        ipaddress.ip_network(network)
        for network in current_app.config["SYSTEM_MONITOR_ALLOWED_NETWORKS"]
    )
    timeout_seconds = float(
        current_app.config["SYSTEM_MONITOR_TIMEOUT_SECONDS"]
    )
    max_workers = max(
        1,
        int(current_app.config["SYSTEM_MONITOR_MAX_WORKERS"]),
    )
    checked_at = datetime.now(timezone.utc).isoformat()

    results = {}
    probe_targets = []

    for system in systems:
        ip_address, status, detail = _monitor_target(
            system.ip_address,
            allowed_networks,
        )

        if ip_address is None:
            results[system.id] = {
                "connectivity_status": status,
                "detail": detail,
            }
        else:
            probe_targets.append((system.id, ip_address))

    if probe_targets:
        with ThreadPoolExecutor(
            max_workers=min(max_workers, len(probe_targets))
        ) as executor:
            futures = {
                executor.submit(ping_host, ip_address, timeout_seconds): (
                    system_id,
                    ip_address,
                )
                for system_id, ip_address in probe_targets
            }

            for future in as_completed(futures):
                system_id, _ = futures[future]
                reachable = future.result()
                results[system_id] = {
                    "connectivity_status": (
                        "reachable" if reachable else "unreachable"
                    ),
                    "detail": (
                        "Received an ICMP reply"
                        if reachable
                        else "No ICMP reply was received before the timeout"
                    ),
                }

    for system in systems:
        configuration_state = system.configuration_state
        if not isinstance(configuration_state, dict):
            configuration_state = {}
        else:
            configuration_state = dict(configuration_state)

        monitoring_state = configuration_state.get(_MONITORING_STATE_KEY)
        if not isinstance(monitoring_state, dict):
            monitoring_state = {}
        else:
            monitoring_state = dict(monitoring_state)

        result = results[system.id]
        monitoring_state["connectivity_status"] = result["connectivity_status"]
        monitoring_state["last_checked_at"] = checked_at
        monitoring_state["detail"] = result["detail"]

        if result["connectivity_status"] == "reachable":
            monitoring_state["last_successful_check_at"] = checked_at

        configuration_state[_MONITORING_STATE_KEY] = monitoring_state
        system.configuration_state = configuration_state

    counts = {
        "total": len(systems),
        "reachable": 0,
        "unreachable": 0,
        "unknown": 0,
        "not_monitored": 0,
    }

    for result in results.values():
        counts[result["connectivity_status"]] += 1

    return counts
