import argparse
import os
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.dev")

import django  # noqa: E402

django.setup()

from runtime.worker import check_worker_health, run_worker  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="METIS Agent Runtime Worker")
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="Verify database access and worker heartbeat freshness, then exit.",
    )
    args = parser.parse_args()

    if args.healthcheck:
        healthy, message = check_worker_health()
        print(message)
        sys.exit(0 if healthy else 1)

    run_worker()


if __name__ == "__main__":
    main()

