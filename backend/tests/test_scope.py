from django.contrib.auth import get_user_model
import pytest

from apps.engagements.models import Engagement, ScopeRule
from apps.engagements.scope import ScopeValidator

User = get_user_model()


@pytest.mark.django_db
def test_scope_validator_enforces_allow_exclude_and_default_deny():
    user = User.objects.create_user(username="operator", password="test-password-123")
    engagement = Engagement.objects.create(
        slug="acme-web",
        name="Acme Web Assessment",
        status=Engagement.Status.ACTIVE,
        allowed_tools=["httpx", "mcp.browser"],
        created_by=user,
    )

    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="app.acme.local",
        added_by=user,
    )
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="*.staging.acme.local",
        added_by=user,
    )
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.EXCLUDE,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="payments.staging.acme.local",
        added_by=user,
    )
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.CIDR,
        pattern="10.10.20.0/24",
        added_by=user,
    )

    validator = ScopeValidator(engagement)

    # Allowed targets
    assert validator.evaluate_target("https://app.acme.local").allowed is True
    assert validator.evaluate_target("api.staging.acme.local").allowed is True
    assert validator.evaluate_target("10.10.20.15").allowed is True

    # Excluded subdomain overrides wildcard allow
    excluded = validator.evaluate_target("payments.staging.acme.local")
    assert excluded.allowed is False
    assert "EXCLUDE" in excluded.reason

    # Unrelated subdomain without wildcard is blocked by default
    assert validator.evaluate_target("admin.app.acme.local").allowed is False
    assert validator.evaluate_target("10.10.99.1").allowed is False

    # Tool allowlist check
    assert validator.is_tool_allowed("mcp.browser") is True
    assert validator.is_tool_allowed("sqlmap") is False


@pytest.mark.django_db
def test_scope_validator_blocks_when_engagement_not_active():
    user = User.objects.create_user(username="lead", password="test-password-123")
    engagement = Engagement.objects.create(
        slug="draft-eng",
        name="Draft Engagement",
        status=Engagement.Status.DRAFT,
        created_by=user,
    )
    ScopeRule.objects.create(
        engagement=engagement,
        rule_type=ScopeRule.RuleType.ALLOW,
        target_kind=ScopeRule.TargetKind.DOMAIN,
        pattern="target.local",
        added_by=user,
    )

    validator = ScopeValidator(engagement)
    decision = validator.evaluate_target("target.local")
    assert decision.allowed is False
    assert "not ACTIVE" in decision.reason

