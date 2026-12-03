from app.extensions import db
from app.models import (
    AIRule,
    AttackRun,
    AutoResponseLog,
    BaselineComparison,
    Evaluation,
    LogSample,
    ProvisioningLog,
    RecoveryLog,
    System,
)


def test_empty_summary_returns_zero_counts_and_empty_statuses(client):
    response = client.get("/api/results/summary")

    assert response.status_code == 200
    data = response.get_json()
    assert data["systems"] == {"registered": 0}
    assert data["attack_runs"] == {"total": 0, "by_status": {}}
    assert data["log_samples"] == {"total": 0}
    assert data["ai_rules"] == {"total": 0, "by_status": {}}
    assert data["evaluations"] == {"total": 0, "by_status": {}}
    assert data["baseline_comparisons"] == {"total": 0}
    assert data["auto_responses"] == {"total": 0, "by_status": {}}
    assert data["recoveries"] == {"total": 0, "by_status": {}}
    assert data["provisioning_logs"] == {"total": 0, "by_status": {}}
    assert data["generated_at"]


def test_summary_aggregates_each_module_without_promoting_pending_records(
    client,
    app,
):
    with app.app_context():
        system = System(
            name="Summary API Test System",
            environment="lab",
            status="unknown",
        )
        db.session.add(system)
        db.session.flush()

        attack_run = AttackRun(
            system_id=system.id,
            technique_id="UNMAPPED",
            technique_name="Test fixture",
            execution_status="pending",
        )
        db.session.add(attack_run)
        db.session.flush()

        log_sample = LogSample(
            attack_run_id=attack_run.id,
            source="test-fixture",
            raw_log="not execution evidence",
        )
        rule = AIRule(
            attack_run_id=attack_run.id,
            rule_name="Summary API test rule",
            rule_type="SPL",
            detection_query="search index=fyp_security",
            status="candidate",
        )
        db.session.add_all([log_sample, rule])
        db.session.flush()

        evaluation = Evaluation(
            attack_run_id=attack_run.id,
            ai_rule_id=rule.id,
            evaluation_status="pending",
        )
        response_log = AutoResponseLog(
            system_id=system.id,
            response_type="TEST_ONLY",
            execution_status="pending",
        )
        recovery_log = RecoveryLog(
            system_id=system.id,
            recovery_type="TEST_ONLY",
            recovery_method="API fixture",
            recovery_status="pending",
        )
        provisioning_log = ProvisioningLog(
            execution_id="94cfcfa3-c971-4f3d-b8bf-091b1a579d7d",
            machine_name="target02",
            step_name="Preflight",
            status="started",
        )
        db.session.add_all([
            evaluation,
            response_log,
            recovery_log,
            provisioning_log,
        ])
        db.session.flush()
        db.session.add(BaselineComparison(
            evaluation_id=evaluation.id,
            baseline_rule_name="Test baseline",
        ))
        db.session.commit()

    response = client.get("/api/results/summary")

    assert response.status_code == 200
    data = response.get_json()
    assert data["systems"]["registered"] == 1
    assert data["attack_runs"] == {
        "total": 1,
        "by_status": {"pending": 1},
    }
    assert data["log_samples"]["total"] == 1
    assert data["ai_rules"] == {
        "total": 1,
        "by_status": {"candidate": 1},
    }
    assert data["evaluations"] == {
        "total": 1,
        "by_status": {"pending": 1},
    }
    assert data["baseline_comparisons"]["total"] == 1
    assert data["auto_responses"] == {
        "total": 1,
        "by_status": {"pending": 1},
    }
    assert data["recoveries"] == {
        "total": 1,
        "by_status": {"pending": 1},
    }
    assert data["provisioning_logs"] == {
        "total": 1,
        "by_status": {"started": 1},
    }
