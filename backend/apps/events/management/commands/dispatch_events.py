"""Publish pending durable events through the configured Channels layer."""

import json
import time

from apps.events.services import dispatch_pending_events
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Dispatch pending transactional-outbox events to WebSocket clients."

    def add_arguments(self, parser):
        parser.add_argument(
            "--once",
            action="store_true",
            help="Dispatch one batch and exit.",
        )
        parser.add_argument(
            "--interval",
            type=float,
            default=1.0,
            help="Seconds to sleep between batches when running continuously.",
        )
        parser.add_argument(
            "--limit",
            type=int,
            default=100,
            help="Maximum pending events per batch.",
        )

    def handle(self, *args, **options):
        if options["once"]:
            result = dispatch_pending_events(limit=options["limit"])
            self.stdout.write(json.dumps(result))
            return

        self.stdout.write("Event dispatcher started; press Ctrl+C to stop.")
        try:
            while True:
                result = dispatch_pending_events(limit=options["limit"])
                if result["attempted"]:
                    self.stdout.write(json.dumps(result))
                time.sleep(max(0.1, options["interval"]))
        except KeyboardInterrupt:
            self.stdout.write("Event dispatcher stopped.")
