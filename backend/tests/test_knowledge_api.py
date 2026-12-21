"""API tests for engagement-scoped knowledge curation and review workflow."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.findings.models import Finding
from apps.gitstore.catalog import CatalogRegistry
from apps.knowledge.models import KnowledgeProposal
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        name: User.objects.create_user(
            username=name, password="pw", email=f"{name}@example.test"
        )
        for name in ("lead", "operator", "reviewer", "observer", "outsider")
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="knowledge-eng",
        name="Knowledge Engagement",
        status=Engagement.Status.ACTIVE,
        created_by=people["lead"],
    )
    for name, role in (
        ("operator", "OPERATOR"),
        ("reviewer", "REVIEWER"),
        ("observer", "OBSERVER"),
    ):
        EngagementMembership.objects.create(
            engagement=eng, user=people[name], role=role
        )
    return eng


@pytest.fixture
def client():
    return APIClient()


@pytest.fixture
def metis_repos(metis_repos):
    """Seed the temporary Git repo with the schema and knowledge catalogue."""
    import shutil

    source_root = Path(__file__).resolve().parents[2]
    repo = metis_repos["git"]
    shutil.copytree(
        source_root / "schemas",
        repo / "schemas",
        dirs_exist_ok=True,
    )
    shutil.copytree(
        source_root / "knowledge-base",
        repo / "knowledge-base",
        dirs_exist_ok=True,
    )
    subprocess.run(["git", "add", "schemas", "knowledge-base"], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Seed",
            "-c",
            "user.email=seed@local",
            "commit",
            "-m",
            "seed knowledge schema and catalogue",
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    return metis_repos


def _payload(**overrides):
    data = {
        "entry_id": "test-sql-pattern",
        "version": "1.0.0",
        "title": "Test SQL Pattern",
        "category": "vulnerability-pattern",
        "summary": "A reusable pattern for authorized SQL injection testing.",
        "content": "Check parameterized queries and validate with controlled evidence.",
        "tags": ["sql", "injection"],
        "safety_notes": ["Only test authorized targets."],
        "source": "engagement:knowledge-eng",
    }
    data.update(overrides)
    return data


def _create(client, user, payload, slug="knowledge-eng"):
    client.force_authenticate(user=user)
    return client.post(
        f"/api/engagements/{slug}/knowledge/", payload, format="json"
    )


def _confirmed_finding(engagement, people):
    return Finding.objects.create(
        engagement=engagement,
        title="Confirmed SQL injection",
        description="Reproduced with a controlled request.",
        severity=Finding.Severity.HIGH,
        confidence=Finding.Confidence.HIGH,
        status=Finding.Status.CONFIRMED,
        reported_by=people["operator"],
        reported_by_name="operator",
        reviewed_by=people["reviewer"],
        validation_rationale="Reproduced in staging.",
    )


class TestProposalWorkflow:
    def test_submit_review_and_publish_to_git_and_catalog(
        self, client, people, engagement, metis_repos
    ):
        response = _create(client, people["operator"], _payload())
        assert response.status_code == 201, response.data
        data = response.data
        assert data["status"] == "PENDING_REVIEW"
        assert data["submitted_by"] == "operator"
        assert data["entry_id"] == "test-sql-pattern"
        assert data["version"] == "1.0.0"
        proposal = KnowledgeProposal.objects.get(id=data["id"])
        assert proposal.engagement == engagement

        audit = EngagementAuditEvent.objects.get(
            engagement=engagement,
            action=EngagementAuditEvent.Action.KNOWLEDGE_SUBMITTED,
            target_id=str(proposal.id),
        )
        assert audit.actor == people["operator"]
        assert Event.objects.filter(
            engagement=engagement,
            event_type="knowledge.submitted",
        ).exists()

        # Operator cannot review; observer cannot propose.
        client.force_authenticate(user=people["operator"])
        denied = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{proposal.id}/review/",
            {"decision": "APPROVE"},
            format="json",
        )
        assert denied.status_code == 403
        assert (
            _create(
                client,
                people["observer"],
                _payload(entry_id="observer-entry"),
            ).status_code
            == 403
        )

        client.force_authenticate(user=people["reviewer"])
        reviewed = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{proposal.id}/review/",
            {"decision": "APPROVE", "rationale": "Validated and safe."},
            format="json",
        )
        assert reviewed.status_code == 200, reviewed.data
        result = reviewed.data
        assert result["status"] == "PUBLISHED"
        assert result["reviewed_by"] == "reviewer"
        assert result["review_rationale"] == "Validated and safe."
        assert len(result["git_commit_hash"]) == 40
        assert result["git_path"] == (
            "knowledge-base/vulnerability-pattern/test-sql-pattern.yaml"
        )
        assert result["published_at"] is not None

        published_path = metis_repos["git"] / result["git_path"]
        assert published_path.is_file()
        entry = yaml.safe_load(published_path.read_text())
        assert entry["id"] == "test-sql-pattern"
        assert entry["version"] == "1.0.0"
        assert entry["category"] == "vulnerability-pattern"
        assert entry["provenance"]["source"] == "engagement:knowledge-eng"
        assert entry["provenance"]["engagement_slug"] == "knowledge-eng"
        assert entry["provenance"]["curated_by"] == "reviewer"

        catalog = CatalogRegistry().load_knowledge()
        assert "test-sql-pattern" in catalog
        assert catalog["test-sql-pattern"].git_commit_hash == result["git_commit_hash"]

        # Audit + events record review, publication, and Git provenance.
        reviewed_audit = EngagementAuditEvent.objects.get(
            engagement=engagement,
            action=EngagementAuditEvent.Action.KNOWLEDGE_REVIEWED,
            target_id=str(proposal.id),
        )
        assert reviewed_audit.actor == people["reviewer"]
        published_audit = EngagementAuditEvent.objects.get(
            engagement=engagement,
            action=EngagementAuditEvent.Action.KNOWLEDGE_PUBLISHED,
            target_id=str(proposal.id),
        )
        assert (
            published_audit.details["git_commit_hash"]
            == result["git_commit_hash"]
        )
        assert Event.objects.filter(
            engagement=engagement, event_type="knowledge.reviewed"
        ).count() == 1
        assert Event.objects.filter(
            engagement=engagement, event_type="knowledge.published"
        ).count() == 1

        client.force_authenticate(user=people["operator"])
        catalog_response = client.get("/api/knowledge/catalog/")
        assert catalog_response.status_code == 200
        by_id = {item["id"]: item for item in catalog_response.data}
        assert by_id["test-sql-pattern"]["version"] == "1.0.0"
        assert by_id["test-sql-pattern"]["commit_hash"] == result["git_commit_hash"]
        assert "vuln-sql-injection" in by_id

    def test_draft_edit_submit_and_reject_requires_rationale(
        self, client, people, engagement, metis_repos
    ):
        created = _create(
            client, people["operator"], _payload(submit=False)
        )
        assert created.status_code == 201, created.data
        proposal_id = created.data["id"]
        assert created.data["status"] == "DRAFT"

        # Draft can be edited.
        patched = client.patch(
            f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/",
            {"title": "Edited Draft Title", "version": "1.0.1"},
            format="json",
        )
        assert patched.status_code == 200, patched.data
        assert patched.data["title"] == "Edited Draft Title"
        assert patched.data["version"] == "1.0.1"
        assert patched.data["status"] == "DRAFT"

        submitted = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/submit/",
            {},
            format="json",
        )
        assert submitted.status_code == 200
        assert submitted.data["status"] == "PENDING_REVIEW"

        # Pending proposal cannot be edited or resubmitted.
        assert (
            client.patch(
                f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/",
                {"title": "Nope"},
                format="json",
            ).status_code
            == 400
        )
        assert (
            client.post(
                f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/submit/",
                {},
                format="json",
            ).status_code
            == 400
        )

        client.force_authenticate(user=people["reviewer"])
        no_rationale = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/review/",
            {"decision": "REJECT"},
            format="json",
        )
        assert no_rationale.status_code == 400
        rejected = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/review/",
            {"decision": "REJECT", "rationale": "Duplicate guidance."},
            format="json",
        )
        assert rejected.status_code == 200
        assert rejected.data["status"] == "REJECTED"
        assert rejected.data["review_rationale"] == "Duplicate guidance."
        assert not (metis_repos["git"] / "knowledge-base/vulnerability-pattern/test-sql-pattern.yaml").exists()

        # Rejected proposal cannot transition again.
        assert (
            client.post(
                f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/review/",
                {"decision": "APPROVE"},
                format="json",
            ).status_code
            == 400
        )

    def test_request_changes_returns_to_draft(
        self, client, people, engagement, metis_repos
    ):
        created = _create(client, people["operator"], _payload())
        proposal_id = created.data["id"]
        client.force_authenticate(user=people["reviewer"])
        response = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/review/",
            {"decision": "REQUEST_CHANGES", "rationale": "Add validation steps."},
            format="json",
        )
        assert response.status_code == 200
        assert response.data["status"] == "DRAFT"
        assert response.data["review_rationale"] == "Add validation steps."

        client.force_authenticate(user=people["operator"])
        edited = client.patch(
            f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/",
            {"content": "Updated with explicit validation steps."},
            format="json",
        )
        assert edited.status_code == 200
        assert edited.data["status"] == "DRAFT"

    def test_versioning_and_duplicate_rules(
        self, client, people, engagement, metis_repos
    ):
        first = _create(client, people["operator"], _payload())
        assert first.status_code == 201
        proposal_id = first.data["id"]
        client.force_authenticate(user=people["reviewer"])
        published = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/review/",
            {"decision": "APPROVE"},
            format="json",
        )
        assert published.status_code == 200

        # Duplicate same id/version while published is rejected.
        client.force_authenticate(user=people["operator"])
        duplicate = _create(client, people["operator"], _payload())
        assert duplicate.status_code == 400
        assert "entry_id" in duplicate.data

        # A newer version can be proposed and republished at the same path.
        newer = _create(
            client,
            people["operator"],
            _payload(version="1.1.0", title="Test SQL Pattern v1.1"),
        )
        assert newer.status_code == 201, newer.data
        client.force_authenticate(user=people["reviewer"])
        republished = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{newer.data['id']}/review/",
            {"decision": "APPROVE"},
            format="json",
        )
        assert republished.status_code == 200, republished.data
        assert republished.data["git_path"] == published.data["git_path"]
        assert (
            republished.data["git_commit_hash"]
            != published.data["git_commit_hash"]
        )
        entry = yaml.safe_load(
            (metis_repos["git"] / republished.data["git_path"]).read_text()
        )
        assert entry["version"] == "1.1.0"
        assert CatalogRegistry().load_knowledge()["test-sql-pattern"].version == "1.1.0"

        # Equal version is rejected as a duplicate; lower version is rejected
        # at review approval because it would downgrade the published entry.
        equal = _create(
            client, people["operator"], _payload(version="1.0.0", title="Equal")
        )
        assert equal.status_code == 400
        candidate = _create(
            client, people["operator"], _payload(version="0.9.0", title="Bad 0.9.0")
        )
        assert candidate.status_code == 201, candidate.data
        client.force_authenticate(user=people["reviewer"])
        rejected = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{candidate.data['id']}/review/",
            {"decision": "APPROVE"},
            format="json",
        )
        assert rejected.status_code == 400
        assert "version" in rejected.data

        # Changing category for an existing id is rejected.
        client.force_authenticate(user=people["operator"])
        wrong_category = _create(
            client,
            people["operator"],
            _payload(version="2.0.0", category="technology"),
        )
        assert wrong_category.status_code == 201
        client.force_authenticate(user=people["reviewer"])
        rejected = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{wrong_category.data['id']}/review/",
            {"decision": "APPROVE"},
            format="json",
        )
        assert rejected.status_code == 400
        assert "category" in rejected.data


class TestLessonsLearned:
    def test_requires_completed_engagement_and_confirmed_finding(
        self, client, people, engagement, metis_repos
    ):
        finding = _confirmed_finding(engagement, people)
        lesson = _payload(
            entry_id="lesson-completed-only",
            category="lesson-learned",
            finding_ids=[str(finding.id)],
        )
        response = _create(client, people["operator"], lesson)
        assert response.status_code == 400
        assert "category" in response.data

        # Complete the engagement; non-confirmed or foreign findings still fail.
        engagement.status = Engagement.Status.COMPLETED
        engagement.save(update_fields=["status"])
        candidate = Finding.objects.create(
            engagement=engagement,
            title="Unconfirmed",
            description="",
            severity=Finding.Severity.LOW,
            confidence=Finding.Confidence.LOW,
            status=Finding.Status.NEW,
            reported_by=people["operator"],
            reported_by_name="operator",
        )
        unconfirmed = _create(
            client,
            people["operator"],
            _payload(
                entry_id="lesson-needs-confirmed",
                category="lesson-learned",
                finding_ids=[str(candidate.id)],
            ),
        )
        assert unconfirmed.status_code == 400
        assert "CONFIRMED" in str(unconfirmed.data)

        missing = _create(
            client,
            people["operator"],
            _payload(
                entry_id="lesson-no-findings",
                category="lesson-learned",
                finding_ids=[],
            ),
        )
        assert missing.status_code == 400

        other = Engagement.objects.create(
            slug="other-completed",
            name="Other",
            status=Engagement.Status.COMPLETED,
            created_by=people["lead"],
        )
        other_finding = _confirmed_finding(other, people)
        foreign = _create(
            client,
            people["operator"],
            _payload(
                entry_id="lesson-foreign",
                category="lesson-learned",
                finding_ids=[str(other_finding.id)],
            ),
        )
        assert foreign.status_code == 400

        valid = _create(
            client,
            people["operator"],
            _payload(
                entry_id="lesson-valid",
                category="lesson-learned",
                finding_ids=[str(finding.id)],
            ),
        )
        assert valid.status_code == 201, valid.data
        client.force_authenticate(user=people["reviewer"])
        published = client.post(
            f"/api/engagements/knowledge-eng/knowledge/{valid.data['id']}/review/",
            {"decision": "APPROVE", "rationale": "Grounded in confirmed finding."},
            format="json",
        )
        assert published.status_code == 200, published.data
        assert published.data["git_path"] == (
            "knowledge-base/lesson-learned/lesson-valid.yaml"
        )
        entry = yaml.safe_load(
            (metis_repos["git"] / published.data["git_path"]).read_text()
        )
        assert entry["provenance"]["finding_ids"] == [str(finding.id)]
        assert entry["provenance"]["engagement_slug"] == "knowledge-eng"


class TestKnowledgePermissionsAndIsolation:
    def test_cross_engagement_isolation_and_auth(self, client, people, engagement, metis_repos):
        created = _create(client, people["operator"], _payload())
        assert created.status_code == 201
        proposal_id = created.data["id"]

        client.force_authenticate(user=people["outsider"])
        assert client.get("/api/engagements/knowledge-eng/knowledge/").status_code == 404
        assert (
            client.get(
                f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/"
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/engagements/knowledge-eng/knowledge/{proposal_id}/review/",
                {"decision": "APPROVE"},
                format="json",
            ).status_code
            == 404
        )

        other = Engagement.objects.create(
            slug="other-knowledge-eng",
            name="Other",
            status=Engagement.Status.ACTIVE,
            created_by=people["lead"],
        )
        EngagementMembership.objects.create(
            engagement=other, user=people["operator"], role="OPERATOR"
        )
        client.force_authenticate(user=people["operator"])
        listed = client.get("/api/engagements/other-knowledge-eng/knowledge/")
        assert listed.status_code == 200
        assert listed.data == []
        assert (
            client.get(
                f"/api/engagements/other-knowledge-eng/knowledge/{proposal_id}/"
            ).status_code
            == 404
        )

        client.force_authenticate(user=None)
        assert client.get("/api/knowledge/catalog/").status_code == 403

    def test_malformed_catalog_returns_safe_503(
        self, client, people, metis_repos
    ):
        bad = metis_repos["git"] / "knowledge-base" / "technology" / "broken.yaml"
        bad.write_text("id: broken\nversion: not-semver\n", encoding="utf-8")
        client.force_authenticate(user=people["operator"])
        response = client.get("/api/knowledge/catalog/")
        assert response.status_code == 503
        assert response.json() == {"detail": "Knowledge catalog is unavailable."}
        assert str(metis_repos["git"]) not in json.dumps(response.json())

    def test_invalid_input_rejected_by_api(self, client, people, engagement, metis_repos):
        for bad in (
            _payload(entry_id="../escape"),
            _payload(version="1.0"),
            _payload(content="   "),
            _payload(category="not-a-category"),
            _payload(tags="not-a-list"),
        ):
            response = _create(client, people["operator"], bad)
            assert response.status_code == 400, (bad, response.data)
        assert KnowledgeProposal.objects.count() == 0
