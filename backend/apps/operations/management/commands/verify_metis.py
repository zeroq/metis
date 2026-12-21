"""Django management command: verify_metis."""

from __future__ import annotations

from pathlib import Path

from apps.operations.backup import verify_backup
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Verify a METIS backup directory and its integrity."

    def add_arguments(self, parser):
        parser.add_argument("backup_path", type=str, help="Backup directory to verify.")

    def handle(self, *args, **options):
        backup_path = Path(options["backup_path"]).resolve()
        result = verify_backup(backup_path)
        if not result["valid"]:
            raise CommandError(
                f"Backup verification failed: {result['reason']}"
            )
        self.stdout.write(
            self.style.SUCCESS(
                f"Backup verified: {backup_path} (schema v{result['schema_version']})"
            )
        )
