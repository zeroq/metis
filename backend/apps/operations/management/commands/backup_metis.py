"""Django management command: backup_metis."""

from __future__ import annotations

from pathlib import Path

from apps.operations.backup import create_backup
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Create a verified backup of METIS (SQLite, Git, evidence)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--target",
            type=str,
            default=None,
            help="Directory to write the backup to (default: var/backups).",
        )
        parser.add_argument(
            "--force",
            action="store_true",
            default=False,
            help="Overwrite an existing non-empty backup target.",
        )

    def handle(self, *args, **options):
        target_dir = Path(options["target"]) if options.get("target") else None
        try:
            result = create_backup(target_dir=target_dir, force=options["force"])
        except FileExistsError as exc:
            raise CommandError(str(exc)) from exc
        except (FileNotFoundError, RuntimeError, OSError) as exc:
            raise CommandError(f"Backup failed: {exc}") from exc
        self.stdout.write(
            self.style.SUCCESS(
                f"Backup created: {result['path']}\n"
                f"Manifest: {result['manifest_path']}\n"
                f"{result['message']}"
            )
        )
