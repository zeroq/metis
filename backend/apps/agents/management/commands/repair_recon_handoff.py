"""Backfill normalized recon metadata and repair recon -> specialist handoff."""

from __future__ import annotations

import json

from apps.agents.autonomy import (
    backfill_recon_inventory,
    repair_observation_handoff,
    verify_recon_handoff,
)
from apps.engagements.models import Engagement
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = (
        "Normalize recon inventory metadata from persisted observations and "
        "ensure deduplicated web/API follow-up tasks exist."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--engagement",
            required=True,
            help="Engagement slug to repair.",
        )
        parser.add_argument(
            "--limit",
            type=int,
            default=1000,
            help="Maximum persisted observation events to inspect.",
        )
        parser.add_argument(
            "--verify-only",
            action="store_true",
            help="Only report consistency; do not modify data or enqueue tasks.",
        )
        parser.add_argument(
            "--normalize-only",
            action="store_true",
            help="Only backfill normalized target/endpoint metadata.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="With --normalize-only, report metadata changes without saving.",
        )

    def handle(self, *args, **options):
        slug = options["engagement"]
        try:
            engagement = Engagement.objects.get(slug=slug)
        except Engagement.DoesNotExist as exc:
            raise CommandError(f"Engagement '{slug}' not found.") from exc
        limit = max(1, min(int(options["limit"]), 5000))
        if options["verify_only"]:
            result = verify_recon_handoff(engagement=engagement)
        elif options["normalize_only"]:
            result = backfill_recon_inventory(
                engagement=engagement,
                limit=limit,
                dry_run=bool(options["dry_run"]),
            )
        else:
            result = repair_observation_handoff(
                engagement=engagement, limit=limit, normalize=True
            )
            result["verification"] = verify_recon_handoff(engagement=engagement)
        self.stdout.write(json.dumps(result, indent=2, sort_keys=True))
