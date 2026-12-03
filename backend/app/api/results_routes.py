from datetime import datetime, timezone

from flask import Blueprint, jsonify
from sqlalchemy import func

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


results_bp = Blueprint("results", __name__, url_prefix="/api/results")


def _count(model):
    return db.session.query(func.count()).select_from(model).scalar()


def _count_by_status(model, status_column):
    rows = (
        db.session.query(status_column, func.count())
        .group_by(status_column)
        .all()
    )
    return {status: count for status, count in rows}


@results_bp.route("/summary", methods=["GET"])
def get_results_summary():
    return jsonify({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "systems": {
            "registered": _count(System),
        },
        "attack_runs": {
            "total": _count(AttackRun),
            "by_status": _count_by_status(
                AttackRun,
                AttackRun.execution_status,
            ),
        },
        "log_samples": {
            "total": _count(LogSample),
        },
        "ai_rules": {
            "total": _count(AIRule),
            "by_status": _count_by_status(AIRule, AIRule.status),
        },
        "evaluations": {
            "total": _count(Evaluation),
            "by_status": _count_by_status(
                Evaluation,
                Evaluation.evaluation_status,
            ),
        },
        "baseline_comparisons": {
            "total": _count(BaselineComparison),
        },
        "auto_responses": {
            "total": _count(AutoResponseLog),
            "by_status": _count_by_status(
                AutoResponseLog,
                AutoResponseLog.execution_status,
            ),
        },
        "recoveries": {
            "total": _count(RecoveryLog),
            "by_status": _count_by_status(
                RecoveryLog,
                RecoveryLog.recovery_status,
            ),
        },
        "provisioning_logs": {
            "total": _count(ProvisioningLog),
            "by_status": _count_by_status(
                ProvisioningLog,
                ProvisioningLog.status,
            ),
        },
    }), 200
