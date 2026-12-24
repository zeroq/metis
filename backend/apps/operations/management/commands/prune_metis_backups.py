"""Django management command: prune_metis_backups."""

from __future__ import annotations

from pathlib import Path

from apps.operations.backup import prune_backups
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Prune timestamped backup recovery points, retaining the newest N."

    def add_arguments(self, parser):
        parser.add_argument(
            "backup_root",
            type=str,
            help="Directory containing timestamped backup directories/archives.",
        )
        parser.add_argument(
            "--keep",
            type=int,
            required=True,
            help="Number of newest recovery points to keep (minimum 1).",
        )

    def handle(self, *args, **options):
        try:
            result = prune_backups(Path(options["backup_root"]), options["keep"])
        except (FileNotFoundError, ValueError, OSError) as exc:
            raise CommandError(f"Backup pruning failed: {exc}") from exc
        self.stdout.write(
            self.style.SUCCESS(
                f"Retained {len(result['kept'])} backup(s); removed {len(result['removed'])}."
            )
        )
