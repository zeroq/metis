import pytest
from apps.engagements.models import Engagement, EngagementAuditEvent, EngagementMembership
from apps.events.models import Event
from apps.targets import services
from apps.targets.models import Endpoint, Target
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def people():
    return {
        name: User.objects.create_user(
            username=name, password="pw", is_staff=(name == "staff")
        )
        for name in ("lead", "operator", "reviewer", "observer", "outsider", "staff")
    }


@pytest.fixture
def engagement(people):
    eng = Engagement.objects.create(
        slug="target-eng",
        name="Target Engagement",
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


def test_target_and_endpoint_normalization_dedup_and_variants(people, engagement):
    task = Task.objects.create(engagement=engagement, title="Recon")

    target, created = services.discover_target(
        engagement=engagement,
        actor=people["operator"],
        data={
            "kind": "DOMAIN",
            "identifier": "  APP.Target-Eng.Local. ",
            "name": "Main app",
            "metadata": {"source": "manual"},
            "discovery_source": "manual",
            "task_ids": [task.id],
        },
    )
    assert created is True
    assert target.identifier == "app.target-eng.local"
    assert target.tasks.filter(pk=task.pk).exists()
    assert len(target.provenance) == 1

    duplicate, created_again = services.discover_target(
        engagement=engagement,
        actor=people["reviewer"],
        data={
            "kind": "DOMAIN",
            "identifier": "app.target-eng.local.",
            "description": "Should not replace empty name",
            "metadata": {"scanner": "passive"},
            "discovery_source": "recon-agent",
        },
    )
    assert created_again is False
    assert duplicate.id == target.id
    assert duplicate.name == "Main app"
    assert duplicate.metadata == {"source": "manual", "scanner": "passive"}
    assert len(duplicate.provenance) == 2
    assert duplicate.provenance[1]["source"] == "recon-agent"
    assert Target.objects.filter(engagement=engagement).count() == 1

    ip_target, _ = services.discover_target(
        engagement=engagement,
        actor=people["operator"],
        data={"kind": "IP", "identifier": "10.0.0.10"},
    )
    cidr, _ = services.discover_target(
        engagement=engagement,
        actor=people["operator"],
        data={"kind": "CIDR", "identifier": "10.0.0.44/24"},
    )
    assert ip_target.identifier == "10.0.0.10"
    assert cidr.identifier == "10.0.0.0/24"

    endpoint, endpoint_created = services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={
            "target_id": target.id,
            "method": "get",
            "scheme": "HTTPS",
            "host": "APP.target-eng.local.",
            "port": 443,
            "path": "api/users?x=1",
            "auth_context": "Authenticated: Operator",
            "parameters": {"id": "1"},
            "behavior": "JSON list",
            "technology_hints": ["django"],
        },
    )
    assert endpoint_created is True
    assert endpoint.method == "GET"
    assert endpoint.scheme == "https"
    assert endpoint.host == "app.target-eng.local"
    assert endpoint.path == "/api/users?x=1"
    assert endpoint.parameter_shape == ["id"]
    assert endpoint.url == "https://app.target-eng.local:443/api/users?x=1"

    again, endpoint_created_again = services.discover_endpoint(
        engagement=engagement,
        actor=people["reviewer"],
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "https",
            "host": "app.target-eng.local",
            "port": 443,
            "path": "/api/users?x=1",
            "auth_context": "authenticated: operator",
            "parameters": {"id": "2"},
            "behavior": "JSON list",
        },
    )
    assert endpoint_created_again is False
    assert again.id == endpoint.id
    assert len(again.provenance) == 2

    variants = [
        {"method": "POST"},
        {"auth_context": ""},
        {"parameters": {"page": "1"}},
        {"behavior": "Redirect"},
        {"path": "/api/users/../users"},
    ]
    for variant in variants:
        payload = {
            "target_id": target.id,
            "method": "GET",
            "scheme": "https",
            "host": "app.target-eng.local",
            "port": 443,
            "path": "/api/users?x=1",
            "auth_context": "authenticated: operator",
            "parameters": {"id": "1"},
            "behavior": "JSON list",
        }
        payload.update(variant)
        variant_endpoint, created_variant = services.discover_endpoint(
            engagement=engagement, actor=people["operator"], data=payload
        )
        assert created_variant is True, variant
        assert variant_endpoint.id != endpoint.id
    assert Endpoint.objects.filter(engagement=engagement, target=target).count() == 6


def test_target_and_endpoint_validation(people, engagement):
    other = Engagement.objects.create(
        slug="other-target-eng", name="Other", created_by=people["lead"]
    )
    other_task = Task.objects.create(engagement=other, title="Other task")
    other_target, _ = services.discover_target(
        engagement=other,
        actor=people["lead"],
        data={"kind": "DOMAIN", "identifier": "other.local"},
    )
    other_endpoint, _ = services.discover_endpoint(
        engagement=other,
        actor=people["lead"],
        data={"target_id": other_target.id, "path": "/"},
    )
    target, _ = services.discover_target(
        engagement=engagement,
        actor=people["operator"],
        data={"kind": "DOMAIN", "identifier": "target.local"},
    )
    for kind, identifier in (
        ("DOMAIN", "https://target.local"),
        ("DOMAIN", "bad domain"),
        ("IP", "999.1.1.1"),
        ("CIDR", "not-a-cidr"),
        ("URL", "javascript:alert(1)"),
    ):
        with pytest.raises(ValidationError):
            services.discover_target(
                engagement=engagement,
                actor=people["operator"],
                data={"kind": kind, "identifier": identifier},
            )
    with pytest.raises(ValidationError):
        services.discover_target(
            engagement=engagement,
            actor=people["operator"],
            data={
                "kind": "DOMAIN",
                "identifier": "x.local",
                "task_ids": [other_task.id],
            },
        )
    with pytest.raises(ValidationError):
        services.discover_endpoint(
            engagement=engagement,
            actor=people["operator"],
            data={"target_id": other_target.id, "path": "/"},
        )
    with pytest.raises(ValidationError):
        services.discover_endpoint(
            engagement=engagement,
            actor=people["operator"],
            data={
                "target_id": target.id,
                "path": "/",
                "task_ids": [other_task.id],
            },
        )
    with pytest.raises(ValidationError):
        services.update_target(
            target=target,
            actor=people["operator"],
            changes={"identifier": "changed.local"},
        )
    endpoint, _ = services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={"target_id": target.id, "path": "/a", "method": "GET"},
    )
    with pytest.raises(ValidationError):
        services.update_endpoint(
            endpoint=endpoint,
            actor=people["operator"],
            changes={"path": "/b"},
        )
    assert other_endpoint.engagement_id == other.id


def test_targets_and_endpoints_api_permissions_dedup_and_audit(people, engagement):
    client = APIClient()
    client.force_authenticate(user=people["operator"])
    task = Task.objects.create(engagement=engagement, title="Enumeration")

    created = client.post(
        "/api/engagements/target-eng/targets/",
        {
            "kind": "DOMAIN",
            "identifier": "Api.Target-Eng.Local.",
            "name": "API",
            "metadata": {"owner": "app-team"},
            "task_ids": [str(task.id)],
            "source_task_id": str(task.id),
        },
        format="json",
    )
    assert created.status_code == 201, created.data
    target_id = created.data["id"]
    assert created.data["identifier"] == "api.target-eng.local"
    assert created.data["task_ids"] == [str(task.id)]

    duplicate = client.post(
        "/api/engagements/target-eng/targets/",
        {"kind": "DOMAIN", "identifier": "api.target-eng.local"},
        format="json",
    )
    assert duplicate.status_code == 200
    assert duplicate.data["id"] == target_id
    assert len(duplicate.data["provenance"]) == 2

    endpoint = client.post(
        "/api/engagements/target-eng/endpoints/",
        {
            "target_id": target_id,
            "method": "post",
            "scheme": "https",
            "host": "api.target-eng.local",
            "path": "/login",
            "auth_context": "anonymous",
            "parameters": {"username": "a", "password": "b"},
            "behavior": "401 on invalid credentials",
            "technology_hints": ["django", "django"],
            "task_ids": [str(task.id)],
            "source_task_id": str(task.id),
        },
        format="json",
    )
    assert endpoint.status_code == 201, endpoint.data
    endpoint_id = endpoint.data["id"]
    assert endpoint.data["method"] == "POST"
    assert endpoint.data["parameter_shape"] == ["password", "username"]
    assert endpoint.data["technology_hints"] == ["django"]
    assert endpoint.data["task_ids"] == [str(task.id)]

    duplicate_endpoint = client.post(
        "/api/engagements/target-eng/endpoints/",
        {
            "target_id": target_id,
            "method": "POST",
            "scheme": "https",
            "host": "api.target-eng.local",
            "path": "/login",
            "auth_context": "anonymous",
            "parameters": {"username": "other", "password": "x"},
            "behavior": "401 on invalid credentials",
        },
        format="json",
    )
    assert duplicate_endpoint.status_code == 200
    assert duplicate_endpoint.data["id"] == endpoint_id

    variant = client.post(
        "/api/engagements/target-eng/endpoints/",
        {
            "target_id": target_id,
            "method": "POST",
            "scheme": "https",
            "host": "api.target-eng.local",
            "path": "/login",
            "auth_context": "authenticated:user",
            "parameters": {"username": "other", "password": "x"},
            "behavior": "401 on invalid credentials",
        },
        format="json",
    )
    assert variant.status_code == 201
    assert variant.data["id"] != endpoint_id
    assert variant.data["normalized_key"] != endpoint.data["normalized_key"]

    listed_targets = client.get("/api/engagements/target-eng/targets/")
    assert listed_targets.status_code == 200
    assert listed_targets.data["count"] == 1
    assert listed_targets.data["results"][0]["endpoint_count"] == 2
    filtered_targets = client.get(
        "/api/engagements/target-eng/targets/?kind=DOMAIN&task=" + str(task.id)
    )
    assert filtered_targets.data["count"] == 1
    assert (
        client.get(
            "/api/engagements/target-eng/targets/?kind=BOGUS"
        ).status_code
        == 400
    )

    listed_endpoints = client.get(
        f"/api/engagements/target-eng/endpoints/?target={target_id}&method=post"
    )
    assert listed_endpoints.status_code == 200
    assert listed_endpoints.data["count"] == 2

    updated_endpoint = client.patch(
        f"/api/engagements/target-eng/endpoints/{endpoint_id}/",
        {
            "validation_status": "VALIDATED",
            "confidence": "HIGH",
            "technology_hints": ["django", "postgres"],
        },
        format="json",
    )
    assert updated_endpoint.status_code == 200, updated_endpoint.data
    assert updated_endpoint.data["validation_status"] == "VALIDATED"
    assert updated_endpoint.data["confidence"] == "HIGH"

    # Read-only roles can read; mutation is denied.
    for name in ("reviewer", "observer"):
        client.force_authenticate(user=people[name])
        assert client.get("/api/engagements/target-eng/targets/").status_code == 200
        assert client.get("/api/engagements/target-eng/endpoints/").status_code == 200
        assert (
            client.post(
                "/api/engagements/target-eng/targets/",
                {"kind": "DOMAIN", "identifier": f"{name}.target.local"},
                format="json",
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/engagements/target-eng/endpoints/",
                {"target_id": target_id, "path": "/denied"},
                format="json",
            ).status_code
            == 403
        )

    client.force_authenticate(user=people["outsider"])
    assert client.get("/api/engagements/target-eng/targets/").status_code == 404
    assert client.get("/api/engagements/target-eng/endpoints/").status_code == 404

    client.force_authenticate(user=people["staff"])
    assert (
        client.patch(
            f"/api/engagements/target-eng/targets/{target_id}/",
            {"validation_status": "VALIDATED", "confidence": "HIGH"},
            format="json",
        ).status_code
        == 200
    )

    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TARGET_DISCOVERED,
        target_id=target_id,
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.ENDPOINT_DISCOVERED,
        target_id=endpoint_id,
    ).exists()
    assert EngagementAuditEvent.objects.filter(
        engagement=engagement,
        action=EngagementAuditEvent.Action.TARGET_UPDATED,
        target_id=target_id,
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="target.discovered", task_id=task.id
    ).exists()
    assert Event.objects.filter(
        engagement=engagement, event_type="endpoint.discovered", task_id=task.id
    ).exists()


def test_endpoint_classification_shared_rules_and_explicit_override(engagement, people):
    from apps.targets.classification import classify_endpoint

    assert classify_endpoint(path="/api/items") == "api"
    assert classify_endpoint(path="/rest/user/login") == "api"
    assert classify_endpoint(path="/graphql") == "api"
    assert classify_endpoint(path="/docs", host="api.target.local") == "api"
    assert classify_endpoint(path="/docs", technology_hints=["OpenAPI 3"]) == "api"
    assert classify_endpoint(path="/login") == "web"
    assert classify_endpoint(path="/custom", metadata={"endpoint_class": "api"}) == "api"

    target, _ = services.discover_target(
        engagement=engagement,
        actor=people["operator"],
        data={"kind": "DOMAIN", "identifier": "app.target-eng.local"},
    )
    rest, created = services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "https",
            "host": "app.target-eng.local",
            "port": 443,
            "path": "/rest/user/login",
            "discovery_source": "recon-agent",
        },
    )
    assert created is True
    assert rest.metadata["endpoint_class"] == "api"

    override, created = services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "https",
            "host": "app.target-eng.local",
            "port": 443,
            "path": "/custom",
            "metadata": {"endpoint_class": "api"},
            "discovery_source": "recon-agent",
        },
    )
    assert created is True
    again, created_again = services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "https",
            "host": "app.target-eng.local",
            "port": 443,
            "path": "/custom",
            "discovery_source": "recon-agent",
        },
    )
    assert created_again is False
    assert again.id == override.id
    assert again.metadata["endpoint_class"] == "api"


def test_anonymous_auth_context_aliases_share_endpoint_identity_and_keep_authenticated_variants(
    people, engagement
):
    target, _ = services.discover_target(
        engagement=engagement,
        actor=people["operator"],
        data={"kind": "DOMAIN", "identifier": "auth.target-eng.local"},
    )
    base = {
        "target_id": target.id,
        "method": "GET",
        "scheme": "http",
        "host": "auth.target-eng.local",
        "port": 80,
        "path": "/api/Feedbacks",
    }
    endpoint, created = services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={**base, "auth_context": ""},
    )
    assert created is True
    assert endpoint.auth_context == "anonymous"

    for alias in ("anonymous", "ANONYMOUS", "unauthenticated", "unknown", "  "):
        again, created_again = services.discover_endpoint(
            engagement=engagement,
            actor=people["operator"],
            data={**base, "auth_context": alias},
        )
        assert created_again is False, alias
        assert again.id == endpoint.id
        assert again.auth_context == "anonymous"

    authenticated, created_authenticated = services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={**base, "auth_context": "Authenticated: Operator"},
    )
    assert created_authenticated is True
    assert authenticated.id != endpoint.id
    assert authenticated.auth_context == "authenticated: operator"
    assert authenticated.normalized_key != endpoint.normalized_key
    assert Endpoint.objects.filter(engagement=engagement, target=target).count() == 2


def test_legacy_blank_auth_endpoint_is_reused_and_canonicalized(people, engagement):
    import hashlib
    import json

    target, _ = services.discover_target(
        engagement=engagement,
        actor=people["operator"],
        data={"kind": "DOMAIN", "identifier": "legacy.target-eng.local"},
    )
    normalized, canonical_key, _ = services.normalize_endpoint(
        target=target,
        method="GET",
        scheme="http",
        host="legacy.target-eng.local",
        port=8080,
        path="/api/Feedbacks",
        auth_context="anonymous",
        parameters={},
        behavior="",
    )
    legacy_identity = {
        "target_id": str(target.id),
        "method": normalized["method"],
        "scheme": normalized["scheme"],
        "host": normalized["host"],
        "port": normalized["port"],
        "path": normalized["path"],
        "auth_context": "",
        "parameter_shape": normalized["parameter_shape"],
        "behavior": normalized["behavior"],
    }
    legacy_key = hashlib.sha256(
        json.dumps(legacy_identity, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()
    legacy = Endpoint.objects.create(
        engagement=engagement,
        target=target,
        method=normalized["method"],
        scheme=normalized["scheme"],
        host=normalized["host"],
        port=normalized["port"],
        path=normalized["path"],
        auth_context="",
        parameter_shape=normalized["parameter_shape"],
        behavior=normalized["behavior"],
        normalized_key=legacy_key,
    )

    reused, created = services.discover_endpoint(
        engagement=engagement,
        actor=people["operator"],
        data={
            "target_id": target.id,
            "method": "GET",
            "scheme": "http",
            "host": "legacy.target-eng.local",
            "port": 8080,
            "path": "/api/Feedbacks",
            "auth_context": "anonymous",
        },
    )
    assert created is False
    assert reused.id == legacy.id
    reused.refresh_from_db()
    assert reused.auth_context == "anonymous"
    assert reused.normalized_key == canonical_key
    assert Endpoint.objects.filter(engagement=engagement, target=target).count() == 1
