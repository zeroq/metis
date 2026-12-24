"""Django management command: restore_drill_metis."""

from __future__ import annotations

from pathlib import Path

from apps.operations.backup import run_restore_drill
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = (
        "Run an end-to-end restore drill against a backup directory or "
        "encrypted backup archive and verify DB, Git, and evidence integrity."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "backup_path",
            type=str,
            help="Backup directory or encrypted .tar.gz.enc archive.",
        )
        parser.add_argument(
            "--key-file",
            type=str,
            default=None,
            help="Encryption key file required for encrypted backup archives.",
        )
        parser.add_argument(
            "--work-dir",
            type=str,
            default=None,
            help="Optional parent directory for temporary restore workspace.",
        )

    def handle(self, *args, **options):
        backup_path = Path(options["backup_path"]).resolve()
        key_file = Path(options["key_file"]) if options.get("key_file") else None
        work_dir = Path(options["work_dir"]) if options.get("work_dir") else None
        try:
            result = run_restore_drill(
                backup_path, key_file=key_file, work_dir=work_dir
            )
        except (FileNotFoundError, RuntimeError, OSError) as exc:
            raise CommandError(f"Restore drill failed: {exc}") from exc
        self.stdout.write(
            self.style.SUCCESS(
                f"Restore drill passed for: {result['source']}\n"
                f"Checks: manifest, database, git, evidence\n"
                f"Evidence artifacts verified: {result['artifact_count']}"
            )
        )
