"""Django management command: backup_metis."""

from __future__ import annotations

from pathlib import Path

from apps.operations.backup import create_backup, encrypt_backup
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
        parser.add_argument(
            "--encrypt-key-file",
            type=str,
            default=None,
            help="Encrypt the completed backup with this key file (AES-256).",
        )
        parser.add_argument(
            "--encrypted-output",
            type=str,
            default=None,
            help="Output path for the encrypted archive (default: sibling .tar.gz.enc).",
        )

    def handle(self, *args, **options):
        target_dir = Path(options["target"]) if options.get("target") else None
        try:
            result = create_backup(target_dir=target_dir, force=options["force"])
            encrypted = None
            if options.get("encrypt_key_file"):
                output = (
                    Path(options["encrypted_output"])
                    if options.get("encrypted_output")
                    else None
                )
                encrypted = encrypt_backup(
                    Path(result["path"]),
                    Path(options["encrypt_key_file"]),
                    output_path=output,
                )
        except FileExistsError as exc:
            raise CommandError(str(exc)) from exc
        except (FileNotFoundError, RuntimeError, OSError) as exc:
            raise CommandError(f"Backup failed: {exc}") from exc
        message = (
            f"Backup created: {result['path']}\n"
            f"Manifest: {result['manifest_path']}\n"
            f"{result['message']}"
        )
        if encrypted:
            message += (
                f"\nEncrypted archive: {encrypted['encrypted_path']}"
                f"\nChecksum file: {encrypted['checksum_path']}"
            )
        self.stdout.write(self.style.SUCCESS(message))
