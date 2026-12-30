import subprocess
from datetime import timedelta

import pytest
from apps.agents.models import AgentRun
from apps.approvals.models import ApprovalRequest
from apps.engagements.models import (
    Engagement,
    EngagementAuditEvent,
    EngagementDeletionAudit,
    EngagementMembership,
    ScopeRule,
)
from apps.events.models import Event
from apps.evidence import services as evidence_services
from apps.evidence.models import EvidenceArtifact
from apps.evidence.storage import EvidenceStorageError, LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from apps.findings.models import Finding
from apps.gitstore.exceptions import PathTraversalError
from apps.gitstore.service import GitStoreService
from apps.targets.models import Target
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.fixture
def lead():
    return User.objects.create_user(username="lead", password="pw")


@pytest.fixture
def client():
    return APIClient()


def _permanent_delete_url(slug: str) -> str:
    return f"/api/engagements/{slug}/permanent-delete/"


def _create_engagement(client, user, slug="acme-delete"):
    client.force_authenticate(user=user)
    response = client.post(
        "/api/engagements/",
        {
            "slug": slug,
            "name": "Acme Delete Assessment",
            "description": "Engagement to permanently delete.",
            "status": Engagement.Status.ACTIVE,
            "allowed_tools": ["httpx"],
        },
        format="json",
    )
    assert response.status_code == 201, response.data
    return Engagement.objects.get(slug=slug)


def _populate_engagement(engagement, user):
    target = Target.objects.create(
        engagement=engagement,
        kind=Target.Kind.DOMAIN,
        identifier="app.example.local",
    )
    finding = Finding.objects.create(
        engagement=engagement,
        title="SQL injection",
        description="Confirmed SQLi in login parameter.",
        status=Finding.Status.CONFIRMED,
        target=target,
        reported_by=user,
        reported_by_name=user.username,
    )
    completed_task = Task.objects.create(
        engagement=engagement,
        title="Completed discovery",
        status=Task.Status.COMPLETED,
        created_by=user,
    )
    artifact = evidence_services.create_evidence_artifact(
        engagement=engagement,
        text="sensitive evidence bytes",
        media_type="text/plain",
        finding_id=finding.id,
        captured_by=user,
    )
    invocation = ToolInvocation.objects.create(
        engagement=engagement,
        tool_id="httpx",
        tool_version="1.0.0",
        transport=ToolInvocation.Transport.CLI,
        status=ToolInvocation.Status.SUCCEEDED,
        targets=["app.example.local"],
    )
    return {
        "target": target,
        "finding": finding,
        "task": completed_task,
        "artifact": artifact,
        "invocation": invocation,
    }


def test_permanent_delete_removes_records_evidence_files_and_git_workspace(
    client, lead, metis_repos
):
    engagement = _create_engagement(client, lead, slug="acme-delete")
    related = _populate_engagement(engagement, lead)
    git_service = GitStoreService(repo_root=metis_repos["git"])
    git_service.write_and_commit(
        relative_path="engagements/acme-delete/reports/report.md",
        content="# Sensitive report\n",
        commit_message="Add report artifact",
    )
    evidence_storage = LocalEvidenceStorage()
    artifact_path = evidence_storage._resolve_ref(related["artifact"].storage_ref)
    assert artifact_path.exists()
    assert (metis_repos["git"] / "engagements" / "acme-delete").is_dir()

    # Non-managers and outsiders cannot permanently delete.
    operator = User.objects.create_user(username="operator")
    reviewer = User.objects.create_user(username="reviewer")
    outsider = User.objects.create_user(username="outsider")
    EngagementMembership.objects.create(
        engagement=engagement, user=operator, role=EngagementMembership.Role.OPERATOR
    )
    EngagementMembership.objects.create(
        engagement=engagement, user=reviewer, role=EngagementMembership.Role.REVIEWER
    )
    for actor, expected in ((operator, 403), (reviewer, 403), (outsider, 404)):
        client.force_authenticate(user=actor)
        response = client.delete(
            _permanent_delete_url(engagement.slug),
            {"confirmation_slug": engagement.slug},
            format="json",
        )
        assert response.status_code == expected, (actor.username, response.data)
    assert Engagement.objects.filter(pk=engagement.pk).exists()
    assert artifact_path.exists()

    # Exact typed-slug confirmation is required.
    client.force_authenticate(user=lead)
    for body in ({}, {"confirmation_slug": "wrong-slug"}, {"confirmation_slug": " acme-delete"}):
        response = client.delete(
            _permanent_delete_url(engagement.slug), body, format="json"
        )
        assert response.status_code == 400, body
        assert "confirmation_slug" in response.data
    assert Engagement.objects.filter(pk=engagement.pk).exists()
    assert artifact_path.exists()
    assert not EngagementDeletionAudit.objects.exists()

    response = client.delete(
        _permanent_delete_url(engagement.slug),
        {"confirmation_slug": engagement.slug},
        format="json",
    )
    assert response.status_code == 204, response.data

    engagement_id = engagement.pk
    assert not Engagement.objects.filter(pk=engagement_id).exists()
    assert not Finding.objects.filter(engagement_id=engagement_id).exists()
    assert not Target.objects.filter(engagement_id=engagement_id).exists()
    assert not Task.objects.filter(engagement_id=engagement_id).exists()
    assert not EvidenceArtifact.objects.filter(engagement_id=engagement_id).exists()
    assert not ToolInvocation.objects.filter(engagement_id=engagement_id).exists()
    assert not ScopeRule.objects.filter(engagement_id=engagement_id).exists()
    assert not EngagementMembership.objects.filter(engagement_id=engagement_id).exists()
    assert not EngagementAuditEvent.objects.filter(engagement_id=engagement_id).exists()
    assert not Event.objects.filter(engagement_id=engagement_id).exists()

    assert not artifact_path.exists()
    assert not (evidence_storage.base_dir / "acme-delete").exists()
    assert not (metis_repos["git"] / "engagements" / "acme-delete").exists()
    log = subprocess.run(
        ["git", "log", "--format=%s"],
        cwd=metis_repos["git"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Permanently delete engagement acme-delete" in log.stdout.splitlines()

    audit = EngagementDeletionAudit.objects.get(engagement_id=engagement_id)
    assert audit.engagement_slug == "acme-delete"
    assert audit.actor == lead
    assert audit.actor_username == "lead"
    assert len(audit.git_commit_hash) == 40
    assert audit.deleted_counts["engagements.Engagement"] == 1
    assert audit.deleted_counts["findings.Finding"] == 1
    assert audit.deleted_counts["targets.Target"] == 1
    assert audit.deleted_counts["tasks.Task"] == 1
    assert audit.deleted_counts["evidence.EvidenceArtifact"] == 1
    assert audit.deleted_counts["executions.ToolInvocation"] == 1
    assert "sensitive evidence bytes" not in str(audit.deleted_counts)

    assert client.get(f"/api/engagements/{engagement.slug}/").status_code == 404


def test_staff_can_permanently_delete_archived_engagement(client, lead, metis_repos):
    engagement = _create_engagement(client, lead, slug="archived-delete")
    client.force_authenticate(user=lead)
    assert client.delete(f"/api/engagements/{engagement.slug}/").status_code == 204
    engagement.refresh_from_db()
    assert engagement.status == Engagement.Status.ARCHIVED

    staff = User.objects.create_user(username="staff", is_staff=True)
    client.force_authenticate(user=staff)
    response = client.delete(
        _permanent_delete_url(engagement.slug),
        {"confirmation_slug": engagement.slug},
        format="json",
    )
    assert response.status_code == 204, response.data
    assert not Engagement.objects.filter(pk=engagement.pk).exists()
    audit = EngagementDeletionAudit.objects.get(engagement_id=engagement.pk)
    assert audit.actor == staff
    assert audit.actor_username == "staff"


def test_permanent_delete_blocked_by_active_work_and_pending_approvals(
    client, lead, metis_repos
):
    engagement = _create_engagement(client, lead, slug="busy-delete")
    queued_task = Task.objects.create(
        engagement=engagement,
        title="Queued recon",
        status=Task.Status.QUEUED,
    )
    paused_task = Task.objects.create(
        engagement=engagement,
        title="Paused validation",
        status=Task.Status.PAUSED,
    )
    agent_run = AgentRun.objects.create(
        engagement=engagement,
        agent_id="recon",
        status=AgentRun.Status.RUNNING,
    )
    approval = ApprovalRequest.objects.create(
        engagement=engagement,
        action_type=ApprovalRequest.ActionType.TOOL_EXECUTION,
        status=ApprovalRequest.Status.PENDING,
        action_fingerprint="a" * 64,
        rationale="Approve intrusive probe.",
        expires_at=timezone.now() + timedelta(hours=1),
    )
    invocation = ToolInvocation.objects.create(
        engagement=engagement,
        tool_id="httpx",
        status=ToolInvocation.Status.RUNNING,
    )

    client.force_authenticate(user=lead)
    response = client.delete(
        _permanent_delete_url(engagement.slug),
        {"confirmation_slug": engagement.slug},
        format="json",
    )
    assert response.status_code == 409
    assert response.data["blocked"] is True
    assert response.data["blocking"] == {
        "active_tasks": 2,
        "active_agent_runs": 1,
        "pending_approvals": 1,
        "active_tool_invocations": 1,
    }
    assert Engagement.objects.filter(pk=engagement.pk).exists()
    assert (metis_repos["git"] / "engagements" / "busy-delete").is_dir()
    assert not EngagementDeletionAudit.objects.exists()

    queued_task.status = Task.Status.CANCELLED
    queued_task.save(update_fields=["status"])
    paused_task.status = Task.Status.CANCELLED
    paused_task.save(update_fields=["status"])
    agent_run.status = AgentRun.Status.CANCELLED
    agent_run.save(update_fields=["status"])
    approval.status = ApprovalRequest.Status.CANCELLED
    approval.save(update_fields=["status"])
    invocation.status = ToolInvocation.Status.SUCCEEDED
    invocation.save(update_fields=["status"])

    response = client.delete(
        _permanent_delete_url(engagement.slug),
        {"confirmation_slug": engagement.slug},
        format="json",
    )
    assert response.status_code == 204, response.data
    assert not Engagement.objects.filter(pk=engagement.pk).exists()
    assert not AgentRun.objects.filter(pk=agent_run.pk).exists()
    assert not ApprovalRequest.objects.filter(pk=approval.pk).exists()
    assert not ToolInvocation.objects.filter(pk=invocation.pk).exists()


def test_permanent_delete_blocked_by_active_legal_hold_until_released(
    client, lead, metis_repos
):
    engagement = _create_engagement(client, lead, slug="held-delete")
    _populate_engagement(engagement, lead)
    hold = evidence_services.place_legal_hold(
        engagement=engagement,
        artifact=None,
        actor=lead,
        reason="Litigation hold",
    )
    evidence_storage = LocalEvidenceStorage()
    artifact_dir = evidence_storage.base_dir / engagement.slug
    assert artifact_dir.exists()

    client.force_authenticate(user=lead)
    response = client.delete(
        _permanent_delete_url(engagement.slug),
        {"confirmation_slug": engagement.slug},
        format="json",
    )
    assert response.status_code == 409
    assert response.data["blocked"] is True
    assert response.data["blocking"] == {"active_legal_holds": 1}
    assert "active legal hold" in response.data["detail"]
    assert Engagement.objects.filter(pk=engagement.pk).exists()
    assert artifact_dir.exists()
    assert (metis_repos["git"] / "engagements" / "held-delete").is_dir()
    assert not EngagementDeletionAudit.objects.exists()

    evidence_services.release_legal_hold(
        hold=hold, actor=lead, reason="Litigation resolved"
    )
    response = client.delete(
        _permanent_delete_url(engagement.slug),
        {"confirmation_slug": engagement.slug},
        format="json",
    )
    assert response.status_code == 204, response.data
    assert not Engagement.objects.filter(pk=engagement.pk).exists()
    assert not artifact_dir.exists()


def test_git_delete_directory_and_evidence_cleanup_reject_unsafe_paths(
    temp_git_repo, tmp_path
):
    service = GitStoreService(repo_root=temp_git_repo)
    for bad_path in ("../outside", "engagements/../../outside", ".git"):
        with pytest.raises(PathTraversalError):
            service.delete_directory_and_commit(
                relative_path=bad_path, commit_message="Should not commit"
            )

    storage = LocalEvidenceStorage(tmp_path / "evidence")
    for bad_slug in ("../outside", "a/b", "..", ".", "", " slug"):
        with pytest.raises(EvidenceStorageError):
            storage.delete_engagement_data(bad_slug)
