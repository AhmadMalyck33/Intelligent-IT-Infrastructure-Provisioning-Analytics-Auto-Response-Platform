from pathlib import Path

from app.services.attack_simulation_service import TECHNIQUE_SCENARIOS


ROOT = Path(__file__).resolve().parents[1]
TECHNIQUE_IDS = {
    "T1059.004",
    "T1053.003",
    "T1070.002",
    "T1136.001",
    "T1087.001",
    "T1082",
    "T1016",
    "T1057",
    "T1098.004",
    "T1548.003",
}
def technique_statuses(document: str) -> dict[str, str]:
    statuses = {}
    for line in document.splitlines():
        if not line.startswith("| T") or line.startswith("| Technique"):
            continue
        columns = [column.strip() for column in line.strip("|").split("|")]
        statuses[columns[0]] = columns[-1]
    return statuses


def test_readme_and_simulation_docs_agree_on_technique_status() -> None:
    verified_runs = {
        "T1136.001": "run 40",
        "T1082": "run 41",
        "T1548.003": "run 42",
    }
    documents = (
        (ROOT / "README.md").read_text(encoding="utf-8"),
        (ROOT / "documentation" / "controlled-attack-simulations.md").read_text(
            encoding="utf-8"
        ),
    )

    for document in documents:
        statuses = technique_statuses(document)
        assert set(statuses) == TECHNIQUE_IDS
        for technique_id in TECHNIQUE_IDS:
            status = statuses[technique_id].lower()
            assert "implemented" in status
            if technique_id in verified_runs:
                assert verified_runs[technique_id] in status
            elif technique_id == "T1059.004":
                assert "journal marker was missing" in status
            else:
                assert "verification pending" in status

    audit = (
        ROOT / "documentation" / "consolidated-requirements-audit.md"
    ).read_text(encoding="utf-8")
    fr3 = next(line for line in audit.splitlines() if "| FR-3:" in line)
    assert all(technique_id in fr3 for technique_id in TECHNIQUE_IDS)
    assert "unit-tested" in fr3
    assert "not live-verified" in fr3


def test_lab_documentation_states_network_and_telemetry_status() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    simulations = (
        ROOT / "documentation" / "controlled-attack-simulations.md"
    ).read_text(encoding="utf-8").lower()
    audit = (
        ROOT / "documentation" / "consolidated-requirements-audit.md"
    ).read_text(encoding="utf-8").lower()

    for document in (readme, simulations, audit):
        assert "192.168.56.0/24" in document
        assert "host-only" in document
        assert "nat" in document
        assert "192.168.56.1" in document
        assert "journald" in document
        assert "auditd" in document
    assert "live-lab verification pending" in simulations
    assert "not live-verified" in audit


def test_snapshot_docs_distinguish_implementation_tests_from_live_evidence() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    simulations = (
        ROOT / "documentation" / "controlled-attack-simulations.md"
    ).read_text(encoding="utf-8").lower()
    recovery = (
        ROOT / "documentation" / "recovery.md"
    ).read_text(encoding="utf-8").lower()
    audit = (
        ROOT / "documentation" / "consolidated-requirements-audit.md"
    ).read_text(encoding="utf-8").lower()

    normalized_readme = " ".join(readme.split())
    normalized_simulations = " ".join(simulations.split())
    normalized_recovery = " ".join(recovery.split())
    assert "per-run snapshots" in normalized_readme
    assert "unit-tested" in normalized_readme
    assert "other failure paths still need live verification" in normalized_readme
    assert "implemented and unit-tested" in normalized_simulations
    assert "records 40-42 verify execution" in normalized_simulations
    assert "records 40-42 report completed recovery" in normalized_recovery
    assert (
        "partially implemented; recent per-run restoration observed"
        in audit
    )
    assert "does not automatically bind" not in audit
    assert (
        "per-simulation snapshots and fallback reprovisioning are not implemented"
        not in readme
    )


def test_audit_records_kali_playbook_and_auditd_status_without_overclaiming() -> None:
    audit = (
        ROOT / "documentation" / "consolidated-requirements-audit.md"
    ).read_text(encoding="utf-8")
    evaluation = (
        ROOT / "documentation" / "evaluation-workflow.md"
    ).read_text(encoding="utf-8")

    for document in (audit, evaluation):
        normalized = " ".join(document.split())
        assert "ok=16 changed=2 unreachable=0 failed=0 skipped=1" in normalized
        assert "192.168.56.30" in normalized
        assert "auditd" in normalized
        assert "audisp-syslog" in normalized
        assert "probe" in normalized.lower()
        assert "INFRASECURE_AUDIT_PROBE_20261204T123955Z" in normalized
        assert "SYSLOG_FACILITY=22" in normalized
        assert "systemd:journal:auditd" in normalized

    normalized_audit = " ".join(audit.split())
    assert "No project database records were changed" in normalized_audit
    assert "no plugins" in normalized_audit.lower()
    assert "one active plugin" in normalized_audit.lower()
    assert "initialization" in normalized_audit.lower()
    assert "INFRASECURE_AUDIT_PROBE_20261204T115710Z" in normalized_audit
    assert "SYSLOG_FACILITY=1" in normalized_audit
    assert "initial Splunk searches returned zero" in normalized_audit


def test_audit_reports_classifier_comparison_and_limits() -> None:
    audit = (
        ROOT / "documentation" / "consolidated-requirements-audit.md"
    ).read_text(encoding="utf-8")

    assert "HuggingFaceTB/SmolLM2-135M-Instruct" in audit
    assert "100% detection and 75% category accuracy" in audit
    assert "Both typed classifiers got all five benign rows right" in audit
    assert "outputs remain review-only" in audit
    assert "neither candidate is integrated into Ollama/backend" in audit


def test_training_guide_reports_benign_followup_as_exploratory() -> None:
    guide = (ROOT / "training" / "README.md").read_text(encoding="utf-8")
    normalized_guide = " ".join(guide.split())

    assert "40 benign training examples" in guide
    assert "9,809 trainable parameters" in guide
    assert "100% | 100% / 100%" in guide
    assert "parser invalid-output rate is **not applicable**" in normalized_guide
    assert "not evidence of reliable generalization" in guide
    assert "not a new PEFT LoRA adapter" in guide


def test_local_readmes_use_path_placeholders() -> None:
    training = (ROOT / "training" / "README.md").read_text(encoding="utf-8")
    multi_machine = (
        ROOT / "infrastructure" / "multi-machine" / "README.md"
    ).read_text(encoding="utf-8")

    assert "<DATA_DIR>" in training
    assert r"C:\Users\Ahmad" not in training
    assert "<REPO_ROOT>" in multi_machine
    assert r"C:\FYP\IT-Infrastructure-Platform" not in multi_machine


def test_ansible_inventories_resolve_the_private_key_from_environment() -> None:
    inventory_dir = ROOT / "infrastructure" / "ansible" / "inventory"
    lab_inventory = (inventory_dir / "lab.ini").read_text(encoding="utf-8")
    key_variables = (
        inventory_dir / "group_vars" / "linux_targets.yml"
    ).read_text(encoding="utf-8")
    inventory_generator = (
        ROOT / "infrastructure" / "ansible" / "scripts"
        / "Generate-MultiLabInventory.ps1"
    ).read_text(encoding="utf-8")
    multi_machine = (
        ROOT / "infrastructure" / "multi-machine" / "README.md"
    ).read_text(encoding="utf-8")

    assert "ansible_ssh_private_key_file" not in lab_inventory
    assert "INFRASURE_ANSIBLE_PRIVATE_KEY_PATH" in key_variables
    assert "INFRASURE_ANSIBLE_PRIVATE_KEY_PATH" in multi_machine
    assert "/home/kali/.ssh/fyp_ansible" not in inventory_generator
    assert "ansible_ssh_private_key_file=" not in inventory_generator


def test_single_ssh_failure_is_not_mapped_to_brute_force() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    simulations = (
        ROOT / "documentation" / "controlled-attack-simulations.md"
    ).read_text(encoding="utf-8")

    for document in (readme, simulations):
        assert "`single_ssh_auth_failure`" in document
        assert "`UNMAPPED`" in document
        assert "T1110" in document


def test_dashboard_exposes_only_the_fixed_supported_scenarios() -> None:
    dashboard = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")

    for scenario in TECHNIQUE_SCENARIOS:
        assert f'value="{scenario}"' in dashboard

    assert 'value="single_ssh_auth_failure"' in dashboard
    assert "arbitrary_command" not in dashboard
