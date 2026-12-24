"""Django management command: restore_metis."""

from __future__ import annotations

import tempfile
from pathlib import Path

from apps.operations.backup import decrypt_backup, restore_backup
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Verify and restore a METIS backup into a staging target directory."

    def add_arguments(self, parser):
        parser.add_argument(
            "backup_path",
            type=str,
            help="Backup directory or encrypted .tar.gz.enc archive.",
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
        parser.add_argument(
            "--key-file",
            type=str,
            default=None,
            help="Encryption key file required for encrypted backup archives.",
        )

    def handle(self, *args, **options):
        backup_path = Path(options["backup_path"]).resolve()
        target_dir = Path(options["target"]) if options.get("target") else None
        try:
            if backup_path.is_file():
                if not options.get("key_file"):
                    raise RuntimeError(
                        "Encryption key file is required for encrypted backups."
                    )
                with tempfile.TemporaryDirectory(prefix="metis-restore-") as temp_dir:
                    decrypted_dir = Path(temp_dir) / "decrypted"
                    decrypt_backup(
                        backup_path,
                        Path(options["key_file"]),
                        decrypted_dir,
                    )
                    result = restore_backup(
                        decrypted_dir,
                        target_dir=target_dir,
                        force=options["force"],
                    )
            else:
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
