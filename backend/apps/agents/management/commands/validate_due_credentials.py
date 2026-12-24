"""Validate secret credential references whose rotation interval is due."""

import json

from apps.agents import secret_services
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = (
        "Validate active secret credential references whose rotation interval "
        "is due. Secret values are never printed or stored."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--limit",
            type=int,
            default=100,
            help="Maximum due credentials to validate per run.",
        )

    def handle(self, *args, **options):
        due = list(secret_services.due_rotation_credentials()[: max(1, options["limit"])])
        results = []
        for credential in due:
            validated = secret_services.validate_credential(credential=credential)
            results.append(
                {
                    "id": str(validated.id),
                    "provider": validated.provider,
                    "name": validated.name,
                    "backend": validated.backend,
                    "status": validated.status,
                    "version": validated.version,
                }
            )
        self.stdout.write(json.dumps({"checked": len(results), "credentials": results}))
