import pytest
from apps.agents import autonomy
from apps.agents.models import OrchestrationDecision
from apps.approvals import services as approval_services
from apps.approvals.models import ApprovalRequest
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    EngagementMembership,
    ReconCandidate,
    ScopeRule,
)
from apps.engagements.recon_scope import (
    DnsResolutionError,
    expansion_summary,
)
from apps.events.models import Event
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def lead():
    return User.objects.create_user(username="recon-lead", password="pw")


def _engagement(lead, slug="recon-scope", **kwargs):
    return Engagement.objects.create(
        slug=slug,
        name="Recon Scope Engagement",
        status=Engagement.Status.ACTIVE,
        allowed_tools=["httpx"],
        created_by=lead,
        **kwargs,
    )


def _rule(engagement, lead, kind, pattern, rule_type="ALLOW"):
    return ScopeRule.objects.create(
        engagement=engagement,
        rule_type=rule_type,
        target_kind=kind,
        pattern=pattern,
        added_by=lead,
    )


def _recon_tasks(engagement):
    return list(
        Task.objects.filter(
            engagement=engagement, assigned_agent="recon-agent"
        ).order_by("created_at", "id")
    )


def test_cidr_ipv4_and_ipv6_expansion_deduplicates_overlapping_rules(lead, settings):
    settings.METIS_RECON_CIDR_HOST_LIMIT = 16
    settings.METIS_RECON_EXPANSION_ABSOLUTE_LIMIT = 64
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.0/30")
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.1/32")
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "2001:db8::/126")
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.2/32", "EXCLUDE")

    task_ids = autonomy.kickoff_engagement(engagement=eng, actor=lead)
    assert len(task_ids) == 4
    tasks = _recon_tasks(eng)
    # IPv6 /126 expands to ::1-::3; IPv4 /30 has .1 and .2 with .2 excluded.
    assert {task.scope for task in tasks} == {
        "198.51.100.1",
        "2001:db8::1",
        "2001:db8::2",
        "2001:db8::3",
    }
    # Overlapping /32 for .1 did not create a duplicate candidate or task.
    candidate = ReconCandidate.objects.get(engagement=eng, key="IP:198.51.100.1")
    assert len(candidate.sources) == 2
    assert Task.objects.filter(engagement=eng, scope="198.51.100.1").count() == 1
    rejected = ReconCandidate.objects.get(engagement=eng, key="IP:198.51.100.2")
    assert rejected.state == ReconCandidate.State.REJECTED
    assert "EXCLUDE" in rejected.reason
    assert EngagementAuditEvent.objects.filter(
        engagement=eng,
        action=EngagementAuditEvent.Action.RECON_EXPANSION_EVALUATED,
    ).count() == 3

    # Replay/kickoff retries are idempotent.
    assert len(autonomy.kickoff_engagement(engagement=eng, actor=lead)) == 4
    assert len(_recon_tasks(eng)) == 4
    assert OrchestrationDecision.objects.filter(
        engagement=eng, action=OrchestrationDecision.Action.KICKOFF_ENQUEUED
    ).count() == 4


def test_wildcard_expansion_uses_bounded_labels_and_dedupes_exact_rule(lead, settings):
    settings.METIS_RECON_WILDCARD_LABELS = ["www", "api"]
    settings.METIS_RECON_WILDCARD_HOST_LIMIT = 5
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "*.example.test")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "www.example.test")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "api.example.test", "EXCLUDE")

    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    tasks = _recon_tasks(eng)
    assert [task.scope for task in tasks] == ["www.example.test"]
    candidate = ReconCandidate.objects.get(
        engagement=eng, key="DOMAIN:www.example.test"
    )
    assert candidate.state == ReconCandidate.State.READY
    assert candidate.resolved_addresses == ["93.184.216.34"]
    assert len(candidate.sources) == 2
    rejected = ReconCandidate.objects.get(
        engagement=eng, key="DOMAIN:api.example.test"
    )
    assert rejected.state == ReconCandidate.State.REJECTED
    assert "EXCLUDE" in rejected.reason


def test_large_cidr_requires_approval_then_expands_boundedly(lead, settings):
    settings.METIS_RECON_CIDR_HOST_LIMIT = 4
    settings.METIS_RECON_EXPANSION_ABSOLUTE_LIMIT = 16
    eng = _engagement(lead)
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.0/29")

    assert autonomy.kickoff_engagement(engagement=eng, actor=lead) == []
    marker = ReconCandidate.objects.get(engagement=eng, key="CIDR:198.51.100.0/29")
    assert marker.state == ReconCandidate.State.PENDING_APPROVAL
    assert marker.approval is not None
    approval = ApprovalRequest.objects.get(engagement=eng)
    assert approval.action_type == ApprovalRequest.ActionType.RECON_EXPANSION
    assert approval.action["requested_count"] == 6
    assert approval.action["limit"] == 4
    assert approval.action["hard_limit"] == 16
    assert not _recon_tasks(eng)
    assert Event.objects.filter(
        engagement=eng, event_type="recon.candidate.gated"
    ).exists()
    assert OrchestrationDecision.objects.filter(
        engagement=eng,
        action=OrchestrationDecision.Action.RECON_CANDIDATE_GATED,
    ).exists()

    # Replaying kickoff while pending does not create another approval.
    assert autonomy.kickoff_engagement(engagement=eng, actor=lead) == []
    assert ApprovalRequest.objects.filter(engagement=eng).count() == 1

    approval_services.decide_approval_request(
        approval_request=approval,
        actor=lead,
        decision="APPROVED",
        rationale="Approved bounded /29 recon.",
    )
    approval.refresh_from_db()
    assert approval.status == ApprovalRequest.Status.APPROVED
    marker.refresh_from_db()
    assert marker.state == ReconCandidate.State.EXPANDED
    tasks = _recon_tasks(eng)
    assert len(tasks) == 6
    assert {task.scope for task in tasks} == {
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
        "198.51.100.5",
        "198.51.100.6",
    }
    assert Event.objects.filter(
        engagement=eng, event_type="recon.expansion.approved"
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=eng,
        action=EngagementAuditEvent.Action.RECON_EXPANSION_APPROVED,
    ).exists()
    # Idempotent after approval: no duplicate tasks or expansion.
    assert len(autonomy.kickoff_engagement(engagement=eng, actor=lead)) == 6
    assert _recon_tasks(eng) and len(_recon_tasks(eng)) == 6


def test_denied_expansion_gate_never_expands_and_marks_rejected(lead, settings):
    settings.METIS_RECON_CIDR_HOST_LIMIT = 2
    settings.METIS_RECON_EXPANSION_ABSOLUTE_LIMIT = 16
    eng = _engagement(lead, slug="deny-recon")
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.0/29")
    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    approval = ApprovalRequest.objects.get(engagement=eng)
    approval_services.decide_approval_request(
        approval_request=approval,
        actor=lead,
        decision="DENIED",
        rationale="Too broad for the approved window.",
    )
    marker = ReconCandidate.objects.get(engagement=eng, key="CIDR:198.51.100.0/29")
    assert marker.state == ReconCandidate.State.REJECTED
    assert not _recon_tasks(eng)
    assert not ReconCandidate.objects.filter(
        engagement=eng, kind=ReconCandidate.Kind.IP
    ).exists()


def test_expansion_above_absolute_limit_is_rejected_with_audit(lead, settings):
    settings.METIS_RECON_CIDR_HOST_LIMIT = 2
    settings.METIS_RECON_EXPANSION_ABSOLUTE_LIMIT = 4
    eng = _engagement(lead, slug="hard-limit-recon")
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "198.51.100.0/24")
    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    marker = ReconCandidate.objects.get(engagement=eng, key="CIDR:198.51.100.0/24")
    assert marker.state == ReconCandidate.State.REJECTED
    assert "absolute limit" in marker.reason
    assert not ApprovalRequest.objects.filter(engagement=eng).exists()
    assert not _recon_tasks(eng)
    assert EngagementAuditEvent.objects.filter(
        engagement=eng,
        action=EngagementAuditEvent.Action.RECON_CANDIDATE_REJECTED,
    ).exists()


def test_dns_resolution_failure_and_unsafe_addresses_are_rejected(
    lead, monkeypatch
):
    from apps.engagements import recon_scope

    eng = _engagement(lead, slug="dns-recon")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "unresolved.example.test")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "loopback.example.test")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "metadata.example.test")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "private.example.test")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "mixed.example.test")

    def fake_resolve(host):
        if host == "unresolved.example.test":
            raise DnsResolutionError("NXDOMAIN")
        if host == "loopback.example.test":
            return ["127.0.0.1"]
        if host == "metadata.example.test":
            return ["169.254.169.254"]
        if host == "private.example.test":
            return ["10.0.0.5"]
        if host == "mixed.example.test":
            return ["93.184.216.34", "127.0.0.1"]
        return ["93.184.216.34"]

    monkeypatch.setattr(recon_scope, "resolve_hostname", fake_resolve)
    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    assert not _recon_tasks(eng)
    assert ReconCandidate.objects.filter(engagement=eng).count() == 5
    reasons = {
        candidate.key: candidate.reason
        for candidate in ReconCandidate.objects.filter(engagement=eng)
    }
    assert "DNS resolution failed" in reasons["DOMAIN:unresolved.example.test"]
    assert "loopback" in reasons["DOMAIN:loopback.example.test"]
    assert "link-local" in reasons["DOMAIN:metadata.example.test"]
    assert "private address" in reasons["DOMAIN:private.example.test"]
    # A mixed answer containing an unsafe address rejects the whole host.
    assert "loopback" in reasons["DOMAIN:mixed.example.test"]
    assert Event.objects.filter(
        engagement=eng, event_type="recon.candidate.rejected"
    ).count() == 5


def test_private_resolved_address_allowed_when_explicitly_cidr_authorized(
    lead, monkeypatch
):
    from apps.engagements import recon_scope

    eng = _engagement(lead, slug="private-authorized-recon")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "internal.example.test")
    _rule(eng, lead, ScopeRule.TargetKind.CIDR, "10.0.0.0/30")
    monkeypatch.setattr(
        recon_scope, "resolve_hostname", lambda host: ["10.0.0.1"]
    )
    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    candidate = ReconCandidate.objects.get(
        engagement=eng, key="DOMAIN:internal.example.test"
    )
    assert candidate.state == ReconCandidate.State.READY
    assert candidate.resolved_addresses == ["10.0.0.1"]
    assert "internal.example.test" in {task.scope for task in _recon_tasks(eng)}


def test_expansion_summary_api_and_permissions(lead, monkeypatch):
    from apps.engagements import recon_scope

    eng = _engagement(lead, slug="recon-summary")
    _rule(eng, lead, ScopeRule.TargetKind.DOMAIN, "summary.example.test")
    monkeypatch.setattr(
        recon_scope, "resolve_hostname", lambda host: ["93.184.216.34"]
    )
    autonomy.kickoff_engagement(engagement=eng, actor=lead)
    summary = expansion_summary(eng)
    assert summary["total"] == 1
    assert summary["counts"]["READY"] == 1
    assert summary["candidates"][0]["value"] == "summary.example.test"
    assert summary["candidates"][0]["resolved_addresses"] == ["93.184.216.34"]

    observer = User.objects.create_user(username="recon-observer", password="pw")
    outsider = User.objects.create_user(username="recon-outsider", password="pw")
    EngagementMembership.objects.create(
        engagement=eng, user=observer, role="OBSERVER"
    )
    client = APIClient()
    client.force_authenticate(user=observer)
    response = client.get("/api/engagements/recon-summary/recon/expansion/")
    assert response.status_code == 200
    assert response.data["counts"]["READY"] == 1
    client.force_authenticate(user=outsider)
    assert (
        client.get("/api/engagements/recon-summary/recon/expansion/").status_code
        == 404
    )
