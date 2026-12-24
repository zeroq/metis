"""Flag published knowledge entries whose scheduled revalidation is due."""

from apps.knowledge.services import mark_due_revalidations
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Mark published knowledge entries whose revalidation interval elapsed."

    def add_arguments(self, parser):
        parser.add_argument(
            "--limit",
            type=int,
            default=1000,
            help="Maximum number of due entries to mark in one run.",
        )

    def handle(self, *args, **options):
        marked = mark_due_revalidations(limit=options["limit"])
        self.stdout.write(
            self.style.SUCCESS(f"Marked {marked} knowledge entr{'y' if marked == 1 else 'ies'} revalidation due.")
        )
