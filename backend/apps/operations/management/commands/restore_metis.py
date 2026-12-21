"""Django management command: restore_metis."""

from __future__ import annotations

from pathlib import Path

from apps.operations.backup import restore_backup
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Verify and restore a METIS backup into a staging target directory."

    def add_arguments(self, parser):
        parser.add_argument(
            "backup_path",
            type=str,
            help="Backup directory containing manifest.json and components.",
        )
        parser.add_argument(
            "--target",
            type=str,
            default=None,
            help="Restore target directory (default: var/restored).",
        )
        parser.add_argument(
            "--force",
            action="store_true",
            default=False,
            help="Replace an existing non-empty restore target.",
        )

    def handle(self, *args, **options):
        backup_path = Path(options["backup_path"]).resolve()
        target_dir = Path(options["target"]) if options.get("target") else None
        try:
            result = restore_backup(
                backup_path, target_dir=target_dir, force=options["force"]
            )
        except FileExistsError as exc:
            raise CommandError(str(exc)) from exc
        except (FileNotFoundError, RuntimeError, OSError) as exc:
            raise CommandError(f"Restore failed: {exc}") from exc
        self.stdout.write(
            self.style.SUCCESS(
                f"Restored from: {result['backup_path']}\n"
                f"Restored to: {result['target_dir']}\n"
                f"{result['message']}"
            )
        )
