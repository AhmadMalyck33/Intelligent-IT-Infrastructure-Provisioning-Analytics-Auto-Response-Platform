from pathlib import Path

from jinja2 import Environment


ROOT = Path(__file__).parent.parent
ROLE = (
    ROOT
    / "infrastructure"
    / "ansible"
    / "roles"
    / "linux_baseline"
)


def test_linux_role_installs_auditd_and_enables_its_syslog_plugin():
    main_tasks = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8-sig")
    audit_tasks = (ROLE / "tasks" / "auditd.yml").read_text(encoding="utf-8")
    plugin_task = audit_tasks.split(
        "- name: Enable and start auditd", maxsplit=1
    )[0]

    assert "      - auditd" in main_tasks
    assert "      - audispd-plugins" in main_tasks
    assert "include_tasks: auditd.yml" in main_tasks
    assert "path = /sbin/audisp-syslog" in plugin_task
    assert "type = always" in plugin_task
    assert "active = yes" in plugin_task
    assert "args = LOG_LOCAL6 LOG_INFO" in plugin_task
    assert "      args =\n" not in plugin_task
    assert "dest: /etc/audit/syslog.conf" not in audit_tasks
    assert "name: auditd" in audit_tasks
    assert "state: started" in audit_tasks


def test_audit_rules_cover_requested_events_without_recursive_log_watch():
    rules = (
        ROLE
        / "templates"
        / "infrasecure-audit.rules.j2"
    ).read_text(encoding="utf-8")

    assert "-S execve -F auid>=1000 -F auid!=unset" in rules
    assert "arch=b64" in rules
    assert "arch=b32" in rules
    assert "-w /etc/passwd -p wa -k infrasecure_accounts" in rules
    assert "-w /etc/shadow -p wa -k infrasecure_accounts" in rules
    assert "infra_authorized_keys_directory.stat.exists" in rules
    assert "infra_authorized_keys_file.stat.exists" in rules
    assert "/var/log -p wa -k infrasecure_var_log" in rules
    assert "-F dir=/var/log" not in rules
    assert "infra_cron_watch_paths.results" in rules


def test_audit_rules_render_only_existing_cron_and_ssh_paths():
    template = Environment().from_string(
        (
            ROLE
            / "templates"
            / "infrasecure-audit.rules.j2"
        ).read_text(encoding="utf-8")
    )
    rendered = template.render(
        infra_cron_watch_paths={
            "results": [
                {"item": "/etc/cron.d", "stat": {"exists": True}},
                {"item": "/etc/cron.monthly", "stat": {"exists": False}},
            ]
        },
        infra_authorized_keys_directory={"stat": {"exists": True}},
        infra_authorized_keys_file={"stat": {"exists": False}},
    )

    assert "-w /etc/cron.d -p wa -k infrasecure_cron" in rendered
    assert "/etc/cron.monthly" not in rendered
    assert "-w /home/vagrant/.ssh -p wa -k infrasecure_ssh_keys" in rendered
    assert "/home/vagrant/.ssh/authorized_keys" not in rendered
    assert "-w /var/log -p wa -k infrasecure_var_log" in rendered
