"""Assessment coverage, completion criteria, and stall/dead-end detection (#50).

The coverage model is derived deterministically from durable engagement state
(scope rules, recon candidates/coverage, targets/endpoints/tasks, findings and
approval gates) and persisted as a single snapshot per engagement. Orchestration
uses the snapshot to explain what remains, to complete an engagement only when
policy criteria are satisfied, and to escalate genuinely stalled branches as
explicit human-attention requests without pausing unrelated work.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict

from apps.agents.poc_policy import (
    NON_PASSING_POC_RESULTS,
    PASSING_POC_RESULTS,
    poc_acceptance_for,
    poc_result_from_record,
)
from apps.approvals.models import ApprovalRequest
from apps.engagements.audit import record_audit_event
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    ReconCandidate,
    ReconCoverage,
    ScopeRule,
    default_completion_policy,
)
from apps.events.sanitize import sanitize_data, sanitize_text
from apps.events.services import record_event
from apps.evidence import services as evidence_services
from apps.evidence.models import EvidenceScanFinding
from apps.findings.models import Finding, FindingChallenge
from apps.targets.auth import normalize_auth_context
from apps.targets.classification import classify_endpoint_model
from apps.targets.models import Endpoint, Target
from apps.tasks.models import Task
from django.db import transaction
from django.utils import timezone

from .models import (
    AgentMessage,
    AgentRun,
    AssessmentCoverage,
    OrchestrationDecision,
)

ACTIVE_TASK_STATUSES = frozenset(
    {
        Task.Status.QUEUED,
        Task.Status.CLAIMED,
        Task.Status.RUNNING,
        Task.Status.WAITING_FOR_INPUT,
        Task.Status.WAITING_FOR_APPROVAL,
        Task.Status.PAUSED,
    }
)
UNRESOLVED_RECON_STATUSES = frozenset(
    {
        ReconCoverage.Status.PENDING,
        ReconCoverage.Status.IN_PROGRESS,
        ReconCoverage.Status.RETRYING,
        ReconCoverage.Status.PARTIAL,
        ReconCoverage.Status.BLOCKED,
        ReconCoverage.Status.FAILED,
        ReconCoverage.Status.ABANDONED,
    }
)
BLOCKING_RECON_STATUSES = frozenset(
    {
        ReconCoverage.Status.BLOCKED,
        ReconCoverage.Status.FAILED,
        ReconCoverage.Status.ABANDONED,
    }
)
CANDIDATE_FINDING_STATUSES = frozenset(
    {
        Finding.Status.NEW,
        Finding.Status.TRIAGE,
        Finding.Status.NEEDS_EVIDENCE,
        Finding.Status.VALIDATING,
        Finding.Status.NEEDS_HUMAN_REVIEW,
    }
)
CATEGORIES = ("recon", "web", "api", "validation", "poc")
SKIP_RATIONALE_KEYS = ("skip_rationale", "skip_reason", "skipped_rationale")
FINDING_HANDOFF_SOURCES = {
    "finding_validation_handoff",
    "validation_review_handoff",
    "finding_challenge_review",
    "confirmed_finding_poc",
}


def _decision_key(prefix: str, engagement_id, suffix: str) -> str:
    return f"{prefix}:{engagement_id}:{suffix}"[:200]


def effective_completion_policy(engagement: Engagement, override: dict | None = None) -> dict:
    policy = default_completion_policy()
    configured = override if override is not None else (engagement.completion_policy or {})
    if isinstance(configured, dict):
        policy.update(configured)
    required = policy.get("required_categories")
    if not isinstance(required, list):
        required = list(default_completion_policy()["required_categories"])
    policy["required_categories"] = [
        str(item).strip().lower() for item in required if str(item).strip().lower() in CATEGORIES
    ]
    return policy


def _endpoint_class(endpoint: Endpoint) -> str:
    return classify_endpoint_model(endpoint)


def _skip_rationale(metadata: dict) -> str:
    for key in SKIP_RATIONALE_KEYS:
        value = metadata.get(key)
        if isinstance(value, str) and value.strip():
            return sanitize_text(value.strip(), max_length=500)
    return ""


def _task_is_explicitly_skipped(task: Task) -> bool:
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    return bool(
        (metadata.get("skipped") is True or task.status == Task.Status.CANCELLED)
        and _skip_rationale(metadata)
    )


def _task_coverage_state(task: Task) -> str:
    if _task_is_explicitly_skipped(task):
        return "SKIPPED"
    if task.status == Task.Status.COMPLETED:
        return "COVERED"
    if task.status == Task.Status.FAILED:
        return "BLOCKED"
    if task.status == Task.Status.CANCELLED:
        return "ABANDONED"
    if task.status in ACTIVE_TASK_STATUSES:
        return "IN_PROGRESS"
    return "PENDING"


def _combine_states(states: list[str]) -> str:
    if not states:
        return "PENDING"
    if any(state == "IN_PROGRESS" for state in states):
        if any(state in {"BLOCKED", "ABANDONED"} for state in states):
            return "BLOCKED"
        return "IN_PROGRESS"
    if any(state in {"BLOCKED", "ABANDONED"} for state in states):
        return "BLOCKED"
    if all(state == "SKIPPED" for state in states):
        return "SKIPPED"
    if all(state in {"COVERED", "SKIPPED"} for state in states):
        return "COVERED"
    return "PENDING"


def _is_endpoint_task(task: Task) -> bool:
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    source = str(metadata.get("source") or "")
    if source in FINDING_HANDOFF_SOURCES:
        return False
    if task.assigned_agent in {"web-testing-agent", "api-testing-agent"}:
        return True
    if "follow_up" in source or "follow-up" in source:
        return True
    return bool(metadata.get("endpoint_ids"))


def _finding_poc_state(finding: Finding, tasks: list[Task]) -> tuple[str, str]:
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    poc = metadata.get("poc")
    if isinstance(poc, dict):
        result = poc_result_from_record(poc)
        if result in PASSING_POC_RESULTS:
            return "COVERED", f"PoC recorded with result {result}."
        acceptance = poc_acceptance_for(finding, poc)
        if acceptance is not None:
            actor = acceptance.get("actor_name") or "human"
            return (
                "SKIPPED",
                f"Non-passing PoC result {result or 'UNKNOWN'} explicitly accepted by {actor}.",
            )
        if result in NON_PASSING_POC_RESULTS:
            return (
                "BLOCKED",
                (
                    f"PoC recorded with result {result}; requires a passing rerun "
                    "or explicit human acceptance."
                ),
            )
        return (
            "BLOCKED",
            (
                "PoC recorded without a passing test result; requires a passing "
                "rerun or explicit human acceptance."
            ),
        )
    poc_skip = metadata.get("poc_skip_rationale") or metadata.get("poc_skipped_rationale")
    if isinstance(poc_skip, str) and poc_skip.strip():
        return "SKIPPED", sanitize_text(poc_skip.strip(), max_length=500)
    poc_tasks = [
        task
        for task in tasks
        if isinstance(task.metadata, dict)
        and str(task.metadata.get("finding_id") or "") == str(finding.id)
        and (
            task.metadata.get("poc_for_finding_id")
            or task.metadata.get("source") == "confirmed_finding_poc"
        )
    ]
    if not poc_tasks:
        return "PENDING", "No per-vulnerability PoC/test recorded or scheduled."
    states = [_task_coverage_state(task) for task in poc_tasks]
    combined = _combine_states(states)
    reasons = []
    for task in poc_tasks:
        if task.status == Task.Status.FAILED:
            reasons.append(f"PoC task '{task.title}' failed.")
        if task.status == Task.Status.CANCELLED and not _task_is_explicitly_skipped(task):
            reasons.append(f"PoC task '{task.title}' was cancelled without skip rationale.")
    if combined == "COVERED":
        return (
            "BLOCKED",
            (
                "PoC task completed without a recorded PASSED result; requires a "
                "passing rerun or explicit human acceptance."
            ),
        )
    if combined == "SKIPPED":
        return "SKIPPED", "PoC task explicitly skipped with rationale."
    return combined, " ".join(reasons) or "PoC task state derived from durable task history."


def _category_summary(
    status: str,
    *,
    applicable: bool,
    reasons: list[str] | None = None,
    counts: dict | None = None,
) -> dict:
    return {
        "applicable": applicable,
        "status": status if applicable else "NOT_APPLICABLE",
        "complete": (not applicable) or status in {"COMPLETED", "SKIPPED"},
        "reasons": [sanitize_text(item, max_length=500) for item in (reasons or [])][:20],
        "counts": counts or {},
    }


def compute_assessment_coverage(
    engagement: Engagement,
    *,
    completion_policy: dict | None = None,
    now=None,
) -> dict:
    """Compute deterministic coverage and completion state without mutating."""
    stamp = now or timezone.now()
    policy = effective_completion_policy(engagement, completion_policy)

    scope_rules = list(
        ScopeRule.objects.filter(
            engagement=engagement, rule_type=ScopeRule.RuleType.ALLOW
        ).order_by("created_at", "id")
    )
    candidates = list(
        ReconCandidate.objects.filter(engagement=engagement).order_by("first_seen_at", "id")
    )
    recon_rows = list(
        ReconCoverage.objects.filter(engagement=engagement).order_by("created_at", "id")
    )
    targets = list(Target.objects.filter(engagement=engagement).order_by("created_at", "id"))
    endpoints = list(Endpoint.objects.filter(engagement=engagement).order_by("created_at", "id"))
    tasks = list(
        Task.objects.filter(engagement=engagement)
        .prefetch_related("depends_on", "endpoints", "targets")
        .order_by("created_at", "id")
    )
    findings = list(Finding.objects.filter(engagement=engagement).order_by("created_at", "id"))
    challenges = list(
        FindingChallenge.objects.filter(
            engagement=engagement, status=FindingChallenge.Status.OPEN
        ).order_by("created_at", "id")
    )
    pending_approvals = list(
        ApprovalRequest.objects.filter(
            engagement=engagement, status=ApprovalRequest.Status.PENDING
        ).order_by("created_at", "id")
    )
    unresolved_messages = list(
        AgentMessage.objects.filter(
            engagement=engagement,
            message_type__in=(
                AgentMessage.MessageType.QUESTION,
                AgentMessage.MessageType.EVIDENCE_REQUEST,
            ),
            replies__isnull=True,
        ).order_by("created_at", "id")
    )
    pending_evidence_review = evidence_services.unresolved_review_artifacts(
        engagement=engagement
    )

    coverage_by_candidate = {
        row.candidate_id: row for row in recon_rows if row.candidate_id is not None
    }
    recon_by_target = defaultdict(list)
    for row in recon_rows:
        if row.target_id is not None:
            recon_by_target[row.target_id].append(row)

    task_endpoint_ids: dict = defaultdict(list)
    target_tasks: dict = defaultdict(list)
    for task in tasks:
        metadata = task.metadata if isinstance(task.metadata, dict) else {}
        for endpoint_id in metadata.get("endpoint_ids") or []:
            task_endpoint_ids[str(endpoint_id)].append(task)
        for endpoint in task.endpoints.all():
            if task not in task_endpoint_ids[str(endpoint.id)]:
                task_endpoint_ids[str(endpoint.id)].append(task)
        target_id = metadata.get("target_id")
        if target_id:
            target_tasks[str(target_id)].append(task)
        for target in task.targets.all():
            if task not in target_tasks[str(target.id)]:
                target_tasks[str(target.id)].append(task)

    # ---- Scope units (approved ALLOW rules + derived recon candidates) ----
    candidates_by_rule: dict = defaultdict(list)
    for candidate in candidates:
        sources = candidate.sources if isinstance(candidate.sources, list) else []
        for source in sources:
            if isinstance(source, dict) and source.get("rule_id"):
                candidates_by_rule[str(source["rule_id"])].append(candidate)
    scope_units = []
    for rule in scope_rules:
        rule_candidates = candidates_by_rule.get(str(rule.id), [])
        reasons = []
        if not rule_candidates:
            status = "PENDING"
            reasons.append("No recon candidate has been materialized for this scope rule.")
        else:
            states = []
            for candidate in rule_candidates:
                row = coverage_by_candidate.get(candidate.id)
                if candidate.state == ReconCandidate.State.PENDING_APPROVAL:
                    states.append("BLOCKED")
                    reasons.append(
                        f"Candidate {candidate.value} is waiting for scope expansion approval."
                    )
                elif candidate.state in (
                    ReconCandidate.State.REJECTED,
                    ReconCandidate.State.EXPANDED,
                ):
                    states.append("SKIPPED")
                elif row is None:
                    states.append("PENDING")
                    reasons.append(f"Candidate {candidate.value} has no recon coverage yet.")
                elif row.status in BLOCKING_RECON_STATUSES:
                    states.append("BLOCKED")
                    reasons.append(
                        f"Candidate {candidate.value} recon coverage is {row.status}: {row.reason}"
                    )
                elif row.status in (
                    ReconCoverage.Status.COVERED,
                    ReconCoverage.Status.SKIPPED,
                ):
                    states.append("COVERED")
                else:
                    states.append("IN_PROGRESS")
                    reasons.append(f"Candidate {candidate.value} recon coverage is {row.status}.")
            combined = _combine_states(states)
            status = {
                "COVERED": "COVERED",
                "SKIPPED": "SKIPPED",
                "IN_PROGRESS": "IN_PROGRESS",
                "BLOCKED": "BLOCKED",
                "PENDING": "PENDING",
            }.get(combined, "IN_PROGRESS")
        scope_units.append(
            {
                "id": str(rule.id),
                "rule_type": rule.rule_type,
                "target_kind": rule.target_kind,
                "pattern": rule.pattern,
                "status": status,
                "candidate_ids": [str(item.id) for item in rule_candidates],
                "reasons": reasons[:10],
            }
        )

    # ---- Endpoints and their test coverage ----
    endpoint_rows = []
    by_class = defaultdict(list)
    by_auth = defaultdict(list)
    for endpoint in endpoints:
        cls = _endpoint_class(endpoint)
        auth = normalize_auth_context(endpoint.auth_context)
        linked_tasks = [
            task for task in task_endpoint_ids.get(str(endpoint.id), []) if _is_endpoint_task(task)
        ]
        reasons = []
        if not linked_tasks:
            status = "PENDING"
            reasons.append("No specialist test task has been linked to this endpoint.")
        else:
            states = [_task_coverage_state(task) for task in linked_tasks]
            combined = _combine_states(states)
            status = combined
            for task in linked_tasks:
                if task.status == Task.Status.FAILED:
                    reasons.append(f"Task '{task.title}' failed.")
                if task.status == Task.Status.CANCELLED and not _task_is_explicitly_skipped(task):
                    reasons.append(
                        f"Task '{task.title}' was cancelled without an explicit skip rationale."
                    )
            if status == "COVERED":
                reasons.append("Endpoint test task completed.")
            elif status == "SKIPPED":
                reasons.append("Endpoint test explicitly skipped with rationale.")
            elif status == "IN_PROGRESS":
                reasons.append("Endpoint test work is queued or running.")
        row = {
            "id": str(endpoint.id),
            "target_id": str(endpoint.target_id),
            "method": endpoint.method,
            "url": endpoint.url,
            "endpoint_class": cls,
            "auth_context": auth,
            "status": status,
            "task_ids": [str(task.id) for task in linked_tasks],
            "reasons": reasons[:10],
        }
        endpoint_rows.append(row)
        by_class[cls].append(row)
        by_auth[auth].append(row)

    def _endpoint_group_summary(rows: list[dict]) -> dict:
        statuses = [row["status"] for row in rows]
        if not statuses:
            return {"total": 0, "status": "PENDING", "reasons": []}
        if any(item == "IN_PROGRESS" for item in statuses):
            status = "IN_PROGRESS"
        elif any(item == "BLOCKED" for item in statuses):
            status = "BLOCKED"
        elif any(item == "PENDING" for item in statuses):
            status = "PENDING"
        elif all(item == "SKIPPED" for item in statuses):
            status = "SKIPPED"
        else:
            status = "COMPLETED"
        return {
            "total": len(statuses),
            "covered": sum(1 for item in statuses if item in {"COVERED", "COMPLETED"}),
            "skipped": statuses.count("SKIPPED"),
            "in_progress": statuses.count("IN_PROGRESS"),
            "pending": statuses.count("PENDING"),
            "blocked": statuses.count("BLOCKED"),
            "status": status,
        }

    endpoint_classes = {
        cls: {
            "total": len(rows),
            **_endpoint_group_summary(rows),
            "endpoint_ids": [row["id"] for row in rows],
        }
        for cls, rows in by_class.items()
    }
    auth_contexts = {
        auth: {
            "total": len(rows),
            **_endpoint_group_summary(rows),
            "endpoint_ids": [row["id"] for row in rows],
        }
        for auth, rows in by_auth.items()
    }

    # ---- Targets ----
    target_rows = []
    for target in targets:
        linked_endpoints = [row for row in endpoint_rows if row["target_id"] == str(target.id)]
        linked_cov = recon_by_target.get(target.id, [])
        linked_tasks = target_tasks.get(str(target.id), [])
        reasons = []
        states = []
        for row in linked_endpoints:
            states.append(row["status"])
            if row["status"] in {"PENDING", "IN_PROGRESS", "BLOCKED"}:
                reasons.append(f"Endpoint {row['method']} {row['url']} is {row['status']}.")
        for cov in linked_cov:
            if cov.status in BLOCKING_RECON_STATUSES:
                states.append("BLOCKED")
                reasons.append(f"Recon coverage is {cov.status}: {cov.reason}")
            elif cov.status in UNRESOLVED_RECON_STATUSES:
                states.append("IN_PROGRESS")
                reasons.append(f"Recon coverage is {cov.status}.")
            elif cov.status in (ReconCoverage.Status.COVERED, ReconCoverage.Status.SKIPPED):
                reasons.append(f"Recon coverage is {cov.status}.")
        for task in linked_tasks:
            if _task_coverage_state(task) == "BLOCKED":
                states.append("BLOCKED")
                reasons.append(f"Task '{task.title}' failed.")
        if any(state == "BLOCKED" for state in states):
            status = "BLOCKED"
        elif any(state in {"IN_PROGRESS", "PENDING"} for state in states):
            status = "IN_PROGRESS"
        elif linked_endpoints or linked_cov or linked_tasks:
            status = "COVERED"
            if not reasons:
                reasons.append("All linked endpoint tests and recon coverage are settled.")
        else:
            status = "PENDING"
            reasons.append("No endpoint, recon coverage, or test work recorded yet.")
        target_rows.append(
            {
                "id": str(target.id),
                "kind": target.kind,
                "identifier": target.identifier,
                "status": status,
                "endpoint_ids": [row["id"] for row in linked_endpoints],
                "endpoint_count": len(linked_endpoints),
                "reasons": reasons[:10],
            }
        )

    # ---- Findings / validation / PoC ----
    unresolved_findings = [
        finding for finding in findings if finding.status in CANDIDATE_FINDING_STATUSES
    ]
    confirmed_findings = [
        finding for finding in findings if finding.status == Finding.Status.CONFIRMED
    ]
    poc_rows = []
    for finding in findings:
        poc_state, poc_reason = _finding_poc_state(finding, tasks)
        if finding.status == Finding.Status.CONFIRMED or poc_state != "PENDING":
            poc_rows.append(
                {
                    "finding_id": str(finding.id),
                    "title": finding.title,
                    "status": poc_state,
                    "reason": sanitize_text(poc_reason, max_length=500),
                }
            )
    validation_tasks = [
        task
        for task in tasks
        if task.assigned_agent in {"validation-agent", "reviewer-agent"}
        and not (
            isinstance(task.metadata, dict)
            and (
                task.metadata.get("poc_for_finding_id")
                or task.metadata.get("source") == "confirmed_finding_poc"
            )
        )
    ]

    # ---- Category summaries ----
    recon_scope_statuses = [
        row.status for row in recon_rows if row.stage == ReconCoverage.Stage.SCOPE
    ]
    recon_reasons = []
    for unit in scope_units:
        if unit["status"] not in {"COVERED", "SKIPPED"}:
            recon_reasons.extend(
                unit["reasons"] or [f"Scope unit {unit['pattern']} is {unit['status']}."]
            )
    for row in recon_rows:
        if row.stage == ReconCoverage.Stage.SCOPE and row.status in BLOCKING_RECON_STATUSES:
            recon_reasons.append(f"Recon branch {row.branch_key} is {row.status}: {row.reason}")
    if not scope_units and not recon_rows:
        recon_cat = _category_summary(
            "NOT_APPLICABLE", applicable=False, reasons=["No approved scope units or recon work."]
        )
    else:
        if scope_units and all(unit["status"] in {"COVERED", "SKIPPED"} for unit in scope_units):
            recon_status = "COMPLETED"
        elif any(unit["status"] == "BLOCKED" for unit in scope_units) or any(
            status in BLOCKING_RECON_STATUSES for status in recon_scope_statuses
        ):
            recon_status = "BLOCKED"
        elif any(unit["status"] in {"IN_PROGRESS", "PENDING"} for unit in scope_units) or any(
            status in UNRESOLVED_RECON_STATUSES for status in recon_scope_statuses
        ):
            recon_status = "IN_PROGRESS"
        elif not scope_units and not recon_rows:
            recon_status = "NOT_APPLICABLE"
        else:
            recon_status = "COMPLETED"
        recon_cat = _category_summary(
            recon_status,
            applicable=True,
            reasons=recon_reasons,
            counts={
                "scope_units": len(scope_units),
                "covered": sum(
                    1 for unit in scope_units if unit["status"] in {"COVERED", "SKIPPED"}
                ),
            },
        )

    def _endpoint_category(cls: str) -> dict:
        rows = by_class.get(cls, [])
        agent = f"{cls}-testing-agent"
        category_tasks = [
            task for task in tasks if task.assigned_agent == agent and _is_endpoint_task(task)
        ]
        if rows:
            summary = _endpoint_group_summary(rows)
            reasons = []
            for row in rows:
                if row["status"] not in {"COVERED", "SKIPPED"}:
                    reasons.extend(row["reasons"] or [f"Endpoint {row['url']} is {row['status']}."])
            status = "COMPLETED" if summary["status"] == "COMPLETED" else summary["status"]
            return _category_summary(
                status,
                applicable=True,
                reasons=reasons,
                counts={
                    k: summary[k]
                    for k in ("total", "covered", "skipped", "in_progress", "pending", "blocked")
                },
            )
        if category_tasks:
            states = [_task_coverage_state(task) for task in category_tasks]
            combined = _combine_states(states)
            status = {
                "COVERED": "COMPLETED",
                "SKIPPED": "COMPLETED",
                "BLOCKED": "BLOCKED",
                "IN_PROGRESS": "IN_PROGRESS",
                "PENDING": "PENDING",
            }.get(combined, combined)
            return _category_summary(
                status,
                applicable=True,
                reasons=["Coverage derived from specialist tasks without linked endpoints."],
                counts={"tasks": len(category_tasks)},
            )
        return _category_summary(
            "NOT_APPLICABLE",
            applicable=False,
            reasons=[f"No {cls} endpoints or specialist work discovered."],
        )

    web_cat = _endpoint_category("web")
    api_cat = _endpoint_category("api")

    validation_reasons = []
    for finding in unresolved_findings:
        validation_reasons.append(f"Finding '{finding.title}' is unresolved ({finding.status}).")
    for challenge in challenges:
        validation_reasons.append(
            f"Open {challenge.kind} on finding {challenge.finding_id}: {challenge.message[:160]}"
        )
    validation_task_states = [_task_coverage_state(task) for task in validation_tasks]
    if not findings and not validation_tasks:
        validation_cat = _category_summary(
            "NOT_APPLICABLE",
            applicable=False,
            reasons=["No candidate findings or validation work discovered."],
        )
    else:
        if (
            not unresolved_findings
            and not challenges
            and all(state in {"COVERED", "SKIPPED"} for state in validation_task_states)
        ):
            validation_status = "COMPLETED"
        elif any(state == "IN_PROGRESS" for state in validation_task_states):
            validation_status = "IN_PROGRESS"
        elif (
            any(
                finding.status == Finding.Status.NEEDS_HUMAN_REVIEW
                for finding in unresolved_findings
            )
            or challenges
            or any(state in {"BLOCKED", "ABANDONED"} for state in validation_task_states)
        ):
            validation_status = "BLOCKED"
        elif unresolved_findings:
            validation_status = "IN_PROGRESS"
        else:
            validation_status = "PENDING"
        validation_cat = _category_summary(
            validation_status,
            applicable=True,
            reasons=validation_reasons,
            counts={
                "findings": len(findings),
                "unresolved": len(unresolved_findings),
                "confirmed": len(confirmed_findings),
                "open_challenges": len(challenges),
            },
        )

    poc_reasons = [
        f"Finding '{row['title']}' PoC is {row['status']}: {row['reason']}"
        for row in poc_rows
        if row["status"] not in {"COVERED", "SKIPPED"}
    ]
    poc_task_states = []
    for task in tasks:
        if isinstance(task.metadata, dict) and (
            task.metadata.get("poc_for_finding_id")
            or task.metadata.get("source") == "confirmed_finding_poc"
        ):
            poc_task_states.append(_task_coverage_state(task))
    if not poc_rows and not poc_task_states:
        poc_cat = _category_summary(
            "NOT_APPLICABLE",
            applicable=False,
            reasons=["No confirmed findings require reproducible tests/PoCs."],
        )
    else:
        if all(row["status"] in {"COVERED", "SKIPPED"} for row in poc_rows) and all(
            state in {"COVERED", "SKIPPED"} for state in poc_task_states
        ):
            poc_status = "COMPLETED"
        elif any(state == "IN_PROGRESS" for state in poc_task_states) or any(
            row["status"] == "IN_PROGRESS" for row in poc_rows
        ):
            poc_status = "IN_PROGRESS"
        elif any(state in {"BLOCKED", "ABANDONED"} for state in poc_task_states) or any(
            row["status"] == "BLOCKED" for row in poc_rows
        ):
            poc_status = "BLOCKED"
        elif poc_rows or poc_task_states:
            poc_status = "IN_PROGRESS"
        else:
            poc_status = "PENDING"
        poc_cat = _category_summary(
            poc_status,
            applicable=True,
            reasons=poc_reasons,
            counts={
                "confirmed_findings": len(confirmed_findings),
                "settled": sum(1 for row in poc_rows if row["status"] in {"COVERED", "SKIPPED"}),
            },
        )

    categories = {
        "recon": recon_cat,
        "web": web_cat,
        "api": api_cat,
        "validation": validation_cat,
        "poc": poc_cat,
    }
    for name, summary in categories.items():
        summary["required"] = name in policy["required_categories"]

    # ---- Unresolved evidence/questions and pending gates ----
    needs_evidence_findings = [
        finding for finding in findings if finding.status == Finding.Status.NEEDS_EVIDENCE
    ]
    unresolved_evidence = []
    for finding in needs_evidence_findings:
        unresolved_evidence.append(
            {
                "kind": "FINDING_NEEDS_EVIDENCE",
                "id": str(finding.id),
                "summary": f"Finding '{finding.title}' needs evidence.",
            }
        )
    for challenge in challenges:
        unresolved_evidence.append(
            {
                "kind": f"OPEN_{challenge.kind}",
                "id": str(challenge.id),
                "summary": sanitize_text(str(challenge.message), max_length=300),
            }
        )
    for message in unresolved_messages:
        payload = message.payload if isinstance(message.payload, dict) else {}
        summary = (
            payload.get("summary")
            or payload.get("question")
            or payload.get("message")
            or payload.get("request")
            or f"{message.message_type} from {message.sender_name or message.sender_type}"
        )
        unresolved_evidence.append(
            {
                "kind": f"OPEN_AGENT_{message.message_type}",
                "id": str(message.id),
                "summary": sanitize_text(str(summary), max_length=300),
            }
        )
    pending_human_attention = [
        approval
        for approval in pending_approvals
        if approval.action_type == ApprovalRequest.ActionType.HUMAN_ATTENTION
    ]
    pending_gates = [
        {
            "id": str(approval.id),
            "action_type": approval.action_type,
            "status": approval.status,
            "rationale": sanitize_text(approval.rationale, max_length=300),
            "task_id": str(approval.task_id) if approval.task_id else None,
        }
        for approval in pending_approvals
    ]

    # ---- Completion criteria ----
    blocker_items = []
    if policy["require_all_scope_units"]:
        if not scope_units:
            blocker_items.append(
                {
                    "criterion": "require_all_scope_units",
                    "kind": "SCOPE_MISSING",
                    "message": "No approved scope units are defined for this engagement.",
                }
            )
        for unit in scope_units:
            if unit["status"] not in {"COVERED", "SKIPPED"}:
                blocker_items.append(
                    {
                        "criterion": "require_all_scope_units",
                        "kind": "SCOPE_UNPROCESSED",
                        "id": unit["id"],
                        "message": (f"Scope unit {unit['pattern']} is {unit['status']}."),
                    }
                )
    if policy["require_all_targets_processed"]:
        for row in target_rows:
            if row["status"] not in {"COVERED", "SKIPPED"}:
                blocker_items.append(
                    {
                        "criterion": "require_all_targets_processed",
                        "kind": "TARGET_UNPROCESSED",
                        "id": row["id"],
                        "message": (f"Target {row['identifier']} is {row['status']}."),
                    }
                )
    if policy["require_endpoint_tests"]:
        for row in endpoint_rows:
            if row["status"] not in {"COVERED", "SKIPPED"}:
                blocker_items.append(
                    {
                        "criterion": "require_endpoint_tests",
                        "kind": "ENDPOINT_UNCOVERED",
                        "id": row["id"],
                        "message": (f"Endpoint {row['method']} {row['url']} is {row['status']}."),
                    }
                )
    for name in policy["required_categories"]:
        summary = categories.get(name)
        if summary and summary["applicable"] and summary["status"] not in {"COMPLETED", "SKIPPED"}:
            blocker_items.append(
                {
                    "criterion": "required_categories",
                    "kind": "CATEGORY_INCOMPLETE",
                    "id": name,
                    "message": (
                        f"Required category '{name}' is {summary['status']}: "
                        + ("; ".join(summary["reasons"][:3]) or "coverage incomplete.")
                    ),
                }
            )
    if policy["require_candidate_findings_resolved"]:
        for finding in unresolved_findings:
            blocker_items.append(
                {
                    "criterion": "require_candidate_findings_resolved",
                    "kind": "FINDING_UNRESOLVED",
                    "id": str(finding.id),
                    "message": f"Finding '{finding.title}' is {finding.status}.",
                }
            )
        for challenge in challenges:
            blocker_items.append(
                {
                    "criterion": "require_candidate_findings_resolved",
                    "kind": "CHALLENGE_OPEN",
                    "id": str(challenge.id),
                    "message": f"Open {challenge.kind} on finding {challenge.finding_id}.",
                }
            )
    if policy["require_pocs_settled"]:
        for row in poc_rows:
            if row["status"] not in {"COVERED", "SKIPPED"}:
                blocker_items.append(
                    {
                        "criterion": "require_pocs_settled",
                        "kind": "POC_UNSETTLED",
                        "id": row["finding_id"],
                        "message": (
                            f"PoC for finding '{row['title']}' is {row['status']}: "
                            f"{row['reason']}"
                        ),
                    }
                )
    if policy.get("require_evidence_review_resolved", True):
        for artifact in pending_evidence_review:
            open_finding_count = sum(
                1
                for finding in artifact.scan_findings.all()
                if finding.status == EvidenceScanFinding.Status.OPEN
            )
            blocker_items.append(
                {
                    "criterion": "require_evidence_review_resolved",
                    "kind": "EVIDENCE_REVIEW_PENDING",
                    "id": str(artifact.id),
                    "message": (
                        f"Evidence artifact {artifact.id} requires sensitive-data "
                        "review or redaction resolution "
                        f"({open_finding_count} open finding(s))."
                    ),
                }
            )
    if policy["require_no_blocking_attention"]:
        for gate in pending_gates:
            blocker_items.append(
                {
                    "criterion": "require_no_blocking_attention",
                    "kind": "PENDING_GATE",
                    "id": gate["id"],
                    "message": (
                        f"Pending {gate['action_type']} gate {gate['id']} requires "
                        "a human decision."
                    ),
                }
            )

    blocking_reasons = [item["message"] for item in blocker_items]
    can_complete = not blocking_reasons
    is_complete = engagement.status == Engagement.Status.COMPLETED
    snapshot = {
        "schema_version": 1,
        "engagement": engagement.slug,
        "evaluated_at": stamp.isoformat(),
        "completion_policy": policy,
        "scope": {
            "approved_units": len(scope_units),
            "status": (
                "COVERED"
                if scope_units and all(u["status"] in {"COVERED", "SKIPPED"} for u in scope_units)
                else "BLOCKED"
                if any(u["status"] == "BLOCKED" for u in scope_units)
                else "IN_PROGRESS"
                if scope_units
                else "PENDING"
            ),
            "units": scope_units,
        },
        "targets": {
            "total": len(target_rows),
            "processed": sum(1 for row in target_rows if row["status"] == "COVERED"),
            "items": target_rows,
        },
        "endpoints": {
            "total": len(endpoint_rows),
            "covered": sum(1 for row in endpoint_rows if row["status"] == "COVERED"),
            "skipped": sum(1 for row in endpoint_rows if row["status"] == "SKIPPED"),
            "unresolved": [
                row for row in endpoint_rows if row["status"] not in {"COVERED", "SKIPPED"}
            ],
            "items": endpoint_rows,
        },
        "endpoint_classes": endpoint_classes,
        "auth_contexts": auth_contexts,
        "categories": categories,
        "findings": {
            "total": len(findings),
            "confirmed": [str(finding.id) for finding in confirmed_findings],
            "unresolved": [str(finding.id) for finding in unresolved_findings],
            "by_status": {
                status: sum(1 for finding in findings if finding.status == status)
                for status in sorted({finding.status for finding in findings})
            },
            "open_challenges": [
                {
                    "id": str(challenge.id),
                    "finding_id": str(challenge.finding_id),
                    "kind": challenge.kind,
                    "message": sanitize_text(challenge.message, max_length=300),
                }
                for challenge in challenges
            ],
        },
        "pocs": {
            "settled": sum(1 for row in poc_rows if row["status"] in {"COVERED", "SKIPPED"}),
            "items": poc_rows,
        },
        "evidence_review": {
            "pending_count": len(pending_evidence_review),
            "pending_artifacts": [
                {
                    "id": str(artifact.id),
                    "artifact_type": artifact.artifact_type,
                    "scan_status": artifact.scan_status,
                    "requires_review": artifact.requires_review,
                    "open_finding_count": sum(
                        1
                        for finding in artifact.scan_findings.all()
                        if finding.status == EvidenceScanFinding.Status.OPEN
                    ),
                    "finding_id": (
                        str(artifact.finding_id) if artifact.finding_id else None
                    ),
                }
                for artifact in pending_evidence_review
            ],
        },
        "unresolved_evidence_questions": unresolved_evidence,
        "pending_attention": {
            "human_attention": [str(item.id) for item in pending_human_attention],
            "gates": pending_gates,
        },
        "completion": {
            "is_complete": is_complete,
            "can_complete": can_complete,
            "eligible": can_complete,
            "auto_complete": bool(policy.get("auto_complete", True)),
            "blocking_reasons": blocking_reasons,
            "blocking_items": blocker_items,
            "criteria": {
                "require_all_scope_units": policy["require_all_scope_units"],
                "require_all_targets_processed": policy["require_all_targets_processed"],
                "require_endpoint_tests": policy["require_endpoint_tests"],
                "require_candidate_findings_resolved": policy[
                    "require_candidate_findings_resolved"
                ],
                "require_pocs_settled": policy["require_pocs_settled"],
                "require_evidence_review_resolved": policy.get(
                    "require_evidence_review_resolved", True
                ),
                "require_no_blocking_attention": policy["require_no_blocking_attention"],
                "required_categories": policy["required_categories"],
            },
        },
        "stats": {
            "scope_units": len(scope_units),
            "targets": len(target_rows),
            "endpoints": len(endpoint_rows),
            "tasks": len(tasks),
            "findings": len(findings),
            "confirmed_findings": len(confirmed_findings),
            "unresolved_findings": len(unresolved_findings),
            "pending_evidence_review": len(pending_evidence_review),
            "pending_gates": len(pending_approvals),
        },
    }
    return snapshot


def _snapshot_digest(snapshot: dict) -> str:
    stable = dict(snapshot)
    stable.pop("evaluated_at", None)
    return hashlib.sha256(
        json.dumps(stable, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def _record_audit_and_event(
    *,
    engagement: Engagement,
    action: str,
    event_type: str,
    target_type: str,
    target_id: str,
    summary: str,
    details: dict,
    rationale: str = "",
) -> str:
    correlation_id = hashlib.sha256(
        f"{action}:{engagement.id}:{target_id}:{json.dumps(details, sort_keys=True, default=str)}".encode()
    ).hexdigest()[:32]
    record_audit_event(
        engagement=engagement,
        actor=None,
        action=action,
        target_type=target_type,
        target_id=target_id,
        summary=summary,
        details=details,
        rationale=rationale,
        correlation_id=correlation_id,
    )
    record_event(
        engagement=engagement,
        event_type=event_type,
        payload={**details, "summary": summary},
        correlation_id=correlation_id,
    )
    return correlation_id


def _maybe_complete_engagement(engagement: Engagement, snapshot: dict) -> tuple[bool, str | None]:
    policy = snapshot["completion_policy"]
    if engagement.status != Engagement.Status.ACTIVE:
        return False, None
    if not snapshot["completion"]["can_complete"]:
        return False, None
    if not policy.get("auto_complete", True):
        return False, None
    from apps.engagements import services as engagement_services

    engagement_services.update_engagement(
        engagement=engagement,
        actor=None,
        changes={"status": Engagement.Status.COMPLETED},
    )
    engagement.refresh_from_db()
    key = _decision_key("assessment-completed", engagement.id, snapshot["_digest"])
    OrchestrationDecision.objects.get_or_create(
        idempotency_key=key,
        defaults={
            "engagement": engagement,
            "action": OrchestrationDecision.Action.ASSESSMENT_COMPLETED,
            "rationale": (
                "All policy-configured assessment completion criteria were "
                "satisfied; engagement marked COMPLETED with no blocking gates "
                "or missing required coverage."
            ),
            "details": sanitize_data(
                {
                    "digest": snapshot["_digest"],
                    "stats": snapshot["stats"],
                    "completion": snapshot["completion"],
                }
            ),
        },
    )
    _record_audit_and_event(
        engagement=engagement,
        action=EngagementAuditEvent.Action.ASSESSMENT_COMPLETED,
        event_type="assessment.completed",
        target_type="engagement",
        target_id=str(engagement.id),
        summary=(
            f"Assessment complete for engagement '{engagement.slug}': all "
            "required coverage criteria satisfied."
        ),
        details={
            "digest": snapshot["_digest"],
            "stats": snapshot["stats"],
            "blocking_reasons": [],
        },
    )
    return True, snapshot["_digest"]


def sync_assessment_coverage(
    engagement: Engagement,
    *,
    persist: bool = True,
    now=None,
) -> dict:
    """Evaluate, persist, and audit assessment coverage/completion state."""
    snapshot = compute_assessment_coverage(engagement, now=now)
    digest = _snapshot_digest(snapshot)
    snapshot["_digest"] = digest
    completion = snapshot["completion"]
    changed = False
    if persist:
        with transaction.atomic():
            coverage, created = AssessmentCoverage.objects.select_for_update().get_or_create(
                engagement=engagement,
                defaults={
                    "snapshot": snapshot,
                    "is_complete": completion["is_complete"],
                    "can_complete": completion["can_complete"],
                    "blocking_reasons": completion["blocking_reasons"],
                    "digest": digest,
                    "last_evaluated_at": snapshot["evaluated_at"],
                },
            )
            if created:
                changed = True
            else:
                if (
                    coverage.digest != digest
                    or coverage.is_complete != completion["is_complete"]
                    or coverage.can_complete != completion["can_complete"]
                    or coverage.blocking_reasons != completion["blocking_reasons"]
                ):
                    coverage.snapshot = snapshot
                    coverage.is_complete = completion["is_complete"]
                    coverage.can_complete = completion["can_complete"]
                    coverage.blocking_reasons = completion["blocking_reasons"]
                    coverage.digest = digest
                    coverage.last_evaluated_at = snapshot["evaluated_at"]
                    coverage.save(
                        update_fields=[
                            "snapshot",
                            "is_complete",
                            "can_complete",
                            "blocking_reasons",
                            "digest",
                            "last_evaluated_at",
                            "updated_at",
                        ]
                    )
                    changed = True
                else:
                    # Keep the evaluation timestamp fresh without emitting noise.
                    AssessmentCoverage.objects.filter(pk=coverage.pk).update(
                        last_evaluated_at=snapshot["evaluated_at"]
                    )
        if changed:
            summary = (
                f"Assessment coverage updated for '{engagement.slug}': "
                f"{snapshot['stats']['scope_units']} scope unit(s), "
                f"{snapshot['stats']['endpoints']} endpoint(s), "
                f"{len(completion['blocking_reasons'])} blocker(s)."
            )
            _record_audit_and_event(
                engagement=engagement,
                action=EngagementAuditEvent.Action.ASSESSMENT_COVERAGE_UPDATED,
                event_type="assessment.coverage.updated",
                target_type="engagement",
                target_id=str(engagement.id),
                summary=summary,
                details={
                    "digest": digest,
                    "stats": snapshot["stats"],
                    "completion": completion,
                    "categories": {
                        name: {
                            "status": value["status"],
                            "applicable": value["applicable"],
                            "required": value["required"],
                        }
                        for name, value in snapshot["categories"].items()
                    },
                },
                rationale="Assessment coverage snapshot changed from durable state.",
            )
            OrchestrationDecision.objects.get_or_create(
                idempotency_key=_decision_key("assessment-coverage", engagement.id, digest),
                defaults={
                    "engagement": engagement,
                    "action": OrchestrationDecision.Action.ASSESSMENT_COVERAGE_UPDATED,
                    "rationale": summary,
                    "details": sanitize_data(
                        {
                            "digest": digest,
                            "stats": snapshot["stats"],
                            "completion": completion,
                        }
                    ),
                },
            )
        completed, _ = _maybe_complete_engagement(engagement, snapshot)
        if completed:
            snapshot = compute_assessment_coverage(engagement, now=now)
            digest = _snapshot_digest(snapshot)
            snapshot["_digest"] = digest
            AssessmentCoverage.objects.filter(engagement=engagement).update(
                snapshot=snapshot,
                is_complete=snapshot["completion"]["is_complete"],
                can_complete=snapshot["completion"]["can_complete"],
                blocking_reasons=snapshot["completion"]["blocking_reasons"],
                digest=digest,
                last_evaluated_at=snapshot["evaluated_at"],
            )
    return snapshot


# ------------------------------------------------------------ stall detection


def detect_stalls(engagement: Engagement, *, now=None) -> list[dict]:
    """Deterministically detect stalled/dead-end work without mutating state."""
    stamp = now or timezone.now()
    if engagement.status != Engagement.Status.ACTIVE:
        return []
    policy = effective_completion_policy(engagement)
    max_failed_attempts = int(policy.get("max_failed_attempts", 3))
    no_progress_seconds = int(policy.get("stall_no_progress_seconds", 1800))

    tasks = list(
        Task.objects.filter(engagement=engagement)
        .prefetch_related("depends_on")
        .order_by("created_at", "id")
    )
    recon_rows = list(
        ReconCoverage.objects.filter(engagement=engagement).order_by("created_at", "id")
    )
    findings = list(Finding.objects.filter(engagement=engagement))
    pending_approvals = list(
        ApprovalRequest.objects.filter(engagement=engagement, status=ApprovalRequest.Status.PENDING)
    )
    pending_by_task = defaultdict(list)
    for approval in pending_approvals:
        if approval.task_id:
            pending_by_task[str(approval.task_id)].append(approval)
    pending_human_attention = [
        approval
        for approval in pending_approvals
        if approval.action_type == ApprovalRequest.ActionType.HUMAN_ATTENTION
    ]

    stalls: list[dict] = []
    for task in tasks:
        if task.status == Task.Status.FAILED and not any(
            approval.action_type == ApprovalRequest.ActionType.HUMAN_ATTENTION
            for approval in pending_by_task.get(str(task.id), [])
        ):
            stalls.append(
                {
                    "kind": "TASK_FAILED_EXHAUSTED",
                    "object_type": "task",
                    "object_id": str(task.id),
                    "task": task,
                    "signature": f"failed:{task.id}:{task.attempt_count}:{task.status}",
                    "reason": (
                        f"Task '{task.title}' failed terminally after "
                        f"{task.attempt_count} attempt(s) with "
                        f"max_retries={task.max_retries}."
                    ),
                    "details": {
                        "task_id": str(task.id),
                        "attempt_count": task.attempt_count,
                        "max_retries": task.max_retries,
                        "max_failed_attempts": max_failed_attempts,
                    },
                }
            )
        if task.status == Task.Status.WAITING_FOR_APPROVAL and not pending_by_task.get(
            str(task.id)
        ):
            stalls.append(
                {
                    "kind": "DEAD_APPROVAL_WAIT",
                    "object_type": "task",
                    "object_id": str(task.id),
                    "task": task,
                    "signature": f"dead-approval:{task.id}:{task.attempt_count}",
                    "reason": (
                        f"Task '{task.title}' is WAITING_FOR_APPROVAL but has no "
                        "pending approval request; the wait is dead."
                    ),
                    "details": {"task_id": str(task.id), "task_status": task.status},
                }
            )
        if task.status in {
            Task.Status.QUEUED,
            Task.Status.WAITING_FOR_INPUT,
            Task.Status.WAITING_FOR_APPROVAL,
            Task.Status.PAUSED,
        }:
            dead_deps = [
                dep
                for dep in task.depends_on.all()
                if dep.status in {Task.Status.FAILED, Task.Status.CANCELLED}
            ]
            if dead_deps:
                dep_sig = ",".join(
                    f"{dep.id}:{dep.status}"
                    for dep in sorted(dead_deps, key=lambda item: str(item.id))
                )
                stalls.append(
                    {
                        "kind": "DEAD_DEPENDENCY",
                        "object_type": "task",
                        "object_id": str(task.id),
                        "task": task,
                        "signature": f"dead-dep:{task.id}:{dep_sig}",
                        "reason": (
                            f"Task '{task.title}' depends on terminal unsuccessful "
                            f"task(s): "
                            + ", ".join(f"{dep.title} ({dep.status})" for dep in dead_deps)
                            + "."
                        ),
                        "details": {
                            "task_id": str(task.id),
                            "dead_dependency_ids": [str(dep.id) for dep in dead_deps],
                        },
                    }
                )
        if (
            task.status == Task.Status.CANCELLED
            and not _task_is_explicitly_skipped(task)
            and not any(
                approval.action_type == ApprovalRequest.ActionType.HUMAN_ATTENTION
                for approval in pending_by_task.get(str(task.id), [])
            )
        ):
            stalls.append(
                {
                    "kind": "ABANDONED_BRANCH",
                    "object_type": "task",
                    "object_id": str(task.id),
                    "task": task,
                    "signature": f"abandoned-task:{task.id}:{task.attempt_count}",
                    "reason": (
                        f"Task '{task.title}' was cancelled without an explicit "
                        "skip rationale; the branch is abandoned."
                    ),
                    "details": {
                        "task_id": str(task.id),
                        "task_status": task.status,
                    },
                }
            )

    for row in recon_rows:
        if row.status == ReconCoverage.Status.ABANDONED and not row.attention_request_id:
            pending_for_coverage = any(
                isinstance(approval.provenance, dict)
                and approval.provenance.get("coverage_id") == str(row.id)
                for approval in pending_human_attention
            )
            if not pending_for_coverage:
                stalls.append(
                    {
                        "kind": "ABANDONED_BRANCH",
                        "object_type": "recon_coverage",
                        "object_id": str(row.id),
                        "task": row.task,
                        "signature": f"abandoned-coverage:{row.id}:{row.status}",
                        "reason": (
                            f"Recon coverage branch {row.branch_key} is abandoned "
                            f"({row.reason or 'no reason recorded'})."
                        ),
                        "details": {
                            "coverage_id": str(row.id),
                            "branch_key": row.branch_key,
                            "status": row.status,
                        },
                    }
                )

    # No-progress window: open work that is not healthily blocked on a pending gate.
    run_times = list(
        AgentRun.objects.filter(engagement=engagement).values_list("updated_at", "created_at")
    )
    task_times = [task.updated_at for task in tasks]
    cov_times = [row.last_transition_at for row in recon_rows]
    finding_times = [finding.updated_at for finding in findings]
    activity_times = [stamp for stamp in (*task_times, *cov_times, *finding_times)]
    for updated_at, created_at in run_times:
        activity_times.append(updated_at or created_at)
    last_activity = max(activity_times) if activity_times else engagement.created_at
    open_work = False
    for task in tasks:
        if task.status in {
            Task.Status.QUEUED,
            Task.Status.CLAIMED,
            Task.Status.RUNNING,
            Task.Status.PAUSED,
        }:
            open_work = True
        elif task.status == Task.Status.WAITING_FOR_APPROVAL:
            # A pending gate of any type is a healthy, explicit wait.
            if not pending_by_task.get(str(task.id)):
                open_work = True
        elif task.status == Task.Status.WAITING_FOR_INPUT:
            pending = pending_by_task.get(str(task.id), [])
            if not any(
                approval.action_type == ApprovalRequest.ActionType.HUMAN_ATTENTION
                for approval in pending
            ):
                open_work = True
    for row in recon_rows:
        if row.status in UNRESOLVED_RECON_STATUSES:
            if row.status in BLOCKING_RECON_STATUSES and row.attention_request_id:
                continue
            open_work = True
    for finding in findings:
        if finding.status in CANDIDATE_FINDING_STATUSES:
            if finding.status == Finding.Status.NEEDS_HUMAN_REVIEW and pending_human_attention:
                continue
            open_work = True
    if open_work:
        elapsed = (stamp - last_activity).total_seconds()
        if elapsed >= no_progress_seconds:
            activity_digest = hashlib.sha256(
                f"{last_activity.isoformat()}:{len(tasks)}:{len(recon_rows)}:{len(findings)}".encode()
            ).hexdigest()[:16]
            stalls.append(
                {
                    "kind": "NO_PROGRESS",
                    "object_type": "engagement",
                    "object_id": str(engagement.id),
                    "task": None,
                    "signature": f"no-progress:{activity_digest}",
                    "reason": (
                        f"No durable progress for {int(elapsed)} seconds "
                        f"(threshold {no_progress_seconds}s) while work remains unresolved."
                    ),
                    "details": {
                        "last_activity_at": last_activity.isoformat(),
                        "elapsed_seconds": int(elapsed),
                        "threshold_seconds": no_progress_seconds,
                    },
                }
            )
    return stalls


def escalate_stalls(engagement: Engagement, *, now=None, stalls: list[dict] | None = None) -> dict:
    """Escalate detected stalls via explicit human-attention requests once.

    Escalation is branch-scoped: nothing is paused globally, so unrelated
    authorized work continues while the affected branch awaits a decision.
    """
    from apps.approvals import services as approval_services

    stamp = now or timezone.now()
    detected = stalls if stalls is not None else detect_stalls(engagement, now=stamp)
    created = 0
    approval_ids: list[str] = []
    for stall in detected:
        key = _decision_key(
            "stall",
            engagement.id,
            f"{stall['kind']}:{stall['object_type']}:{stall['object_id']}:{stall['signature']}",
        )
        if OrchestrationDecision.objects.filter(idempotency_key=key).exists():
            continue
        proposed_action = {
            "source": "assessment_stall",
            "kind": stall["kind"],
            "object_type": stall["object_type"],
            "object_id": stall["object_id"],
            "signature": stall["signature"],
            "details": sanitize_data(stall.get("details") or {}),
        }
        approval = approval_services.request_human_attention(
            engagement=engagement,
            actor=None,
            task=stall.get("task"),
            reason=sanitize_text(
                f"Assessment stall ({stall['kind']}): {stall['reason']}",
                max_length=500,
            ),
            rationale=(
                "Deterministic stall/dead-end detection found genuinely blocked "
                "work. The affected branch is escalated for human attention while "
                "unrelated authorized branches continue."
            ),
            proposed_action=proposed_action,
            provenance={
                "source": "assessment_stall",
                "kind": stall["kind"],
                "object_type": stall["object_type"],
                "object_id": stall["object_id"],
                "signature": stall["signature"],
                "details": sanitize_data(stall.get("details") or {}),
            },
        )
        decision, was_created = OrchestrationDecision.objects.get_or_create(
            idempotency_key=key,
            defaults={
                "engagement": engagement,
                "action": OrchestrationDecision.Action.STALL_ESCALATED,
                "rationale": sanitize_text(stall["reason"], max_length=2000),
                "details": sanitize_data(
                    {
                        "approval_id": str(approval.id),
                        "stall_kind": stall["kind"],
                        "object_type": stall["object_type"],
                        "object_id": stall["object_id"],
                        "signature": stall["signature"],
                        **({"task_id": str(stall["task"].id)} if stall.get("task") else {}),
                    }
                ),
                "task": stall.get("task"),
            },
        )
        if not was_created:
            continue
        created += 1
        approval_ids.append(str(approval.id))
        summary = sanitize_text(
            f"Escalated stalled {stall['object_type']} {stall['object_id']}: {stall['reason']}",
            max_length=500,
        )
        _record_audit_and_event(
            engagement=engagement,
            action=EngagementAuditEvent.Action.STALL_ESCALATED,
            event_type="assessment.stall_escalated",
            target_type=stall["object_type"],
            target_id=stall["object_id"],
            summary=summary,
            details={
                "approval_id": str(approval.id),
                "kind": stall["kind"],
                "signature": stall["signature"],
                "details": sanitize_data(stall.get("details") or {}),
                "decision_id": str(decision.id),
            },
            rationale=stall["reason"],
        )
    return {
        "detected": len(detected),
        "escalated": created,
        "approval_ids": sorted(set(approval_ids)),
        "kinds": sorted({stall["kind"] for stall in detected}),
    }


def assessment_coverage_summary(engagement: Engagement) -> dict:
    """Operator-facing summary; evaluates fresh state and persists snapshot."""
    snapshot = sync_assessment_coverage(engagement)
    snapshot.pop("_digest", None)
    return snapshot
