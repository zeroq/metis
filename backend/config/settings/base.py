import json
import os
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(REPO_ROOT / ".env")

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "insecure-dev-key-change-me")
DEBUG = os.environ.get("DJANGO_DEBUG", "False").lower() == "true"
ALLOWED_HOSTS = [
    h.strip() for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()
]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Third-party
    "rest_framework",
    "corsheaders",
    "channels",
    # METIS Phase 1/2 apps
    "apps.accounts",
    "apps.engagements",
    "apps.gitstore",
    "apps.evidence",
    "apps.executions",
    "apps.events",
    "apps.tasks",
    "apps.agents",
    "apps.targets",
    "apps.findings",
    "apps.approvals",
    "apps.reports",
    "apps.knowledge",
    "apps.operations",
    "apps.traffic",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
ASGI_APPLICATION = "config.asgi.application"
WSGI_APPLICATION = "config.wsgi.application"

# SQLite Operational Database (Section 3.2)
def _env_path(name: str, default: Path) -> Path:
    raw = os.environ.get(name)
    path = Path(raw) if raw else default
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path.resolve()


DB_PATH = _env_path("METIS_DB_PATH", REPO_ROOT / "var" / "metis.sqlite3")
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": DB_PATH,
        "OPTIONS": {
            "timeout": 20,  # Busy timeout in seconds
            "transaction_mode": "IMMEDIATE",
        },
        # Use a file-backed test database rather than Django's default
        # in-memory shared-cache database. Shared-cache SQLite raises
        # table-level "database table is locked" errors that ignore the busy
        # timeout and do not match the file-backed WAL behavior used in
        # production.
        "TEST": {
            "NAME": Path(
                os.environ.get(
                    "METIS_TEST_DB_PATH",
                    DB_PATH.with_name(f"test_{DB_PATH.name}"),
                )
            ).resolve(),
        },
    }
}

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]


# Hybrid Storage Locations
METIS_GIT_REPO_PATH = _env_path("METIS_GIT_REPO_PATH", REPO_ROOT)
METIS_DB_PATH = DB_PATH
METIS_EVIDENCE_DIR = _env_path("METIS_EVIDENCE_DIR", REPO_ROOT / "var" / "evidence")
METIS_EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
# Bounded HTTP traffic capture (#70). Bodies are stored as evidence artifacts;
# larger payloads are truncated for capture while original sizes are retained.
METIS_TRAFFIC_MAX_BODY_BYTES = int(
    os.environ.get("METIS_TRAFFIC_MAX_BODY_BYTES", "1048576")
)
METIS_TRAFFIC_MAX_HEADER_BYTES = int(
    os.environ.get("METIS_TRAFFIC_MAX_HEADER_BYTES", "65536")
)
# Optional runtime recording proxy for local CLI/MCP-stdio tool invocations.
# Off by default; Docker-insulated tool runs are not proxied by this setting.
METIS_TRAFFIC_RECORDING_ENABLED = (
    os.environ.get("METIS_TRAFFIC_RECORDING_ENABLED", "False").lower() == "true"
)

# Agent Runtime Settings (Sections 4.1 & 9)
METIS_WORKER_POLL_INTERVAL = float(os.environ.get("METIS_WORKER_POLL_INTERVAL", "2.0"))
METIS_WORKER_MAX_CONCURRENCY = int(os.environ.get("METIS_WORKER_MAX_CONCURRENCY", "2"))
METIS_WORKER_HEARTBEAT_FILE = _env_path(
    "METIS_WORKER_HEARTBEAT_FILE", REPO_ROOT / "var" / "worker.heartbeat"
)
METIS_WORKER_ID = os.environ.get("METIS_WORKER_ID", "")
METIS_WORKER_ENGAGEMENT_MAX_CONCURRENCY = int(
    os.environ.get("METIS_WORKER_ENGAGEMENT_MAX_CONCURRENCY", "2")
)
METIS_WORKER_AGENT_MAX_CONCURRENCY = int(
    os.environ.get("METIS_WORKER_AGENT_MAX_CONCURRENCY", "2")
)
METIS_WORKER_LEASE_SECONDS = float(os.environ.get("METIS_WORKER_LEASE_SECONDS", "600"))
METIS_WORKER_SHUTDOWN_GRACE_SECONDS = float(
    os.environ.get("METIS_WORKER_SHUTDOWN_GRACE_SECONDS", "10")
)
METIS_WORKER_CANCEL_POLL_INTERVAL = float(
    os.environ.get("METIS_WORKER_CANCEL_POLL_INTERVAL", "0.2")
)

# Provider-neutral model access (secrets are resolved from env/secret manager
# by name; never store or log secret values).
METIS_DEFAULT_PROVIDER = os.environ.get("METIS_DEFAULT_PROVIDER", "openai_compatible")
METIS_DEFAULT_MODEL = os.environ.get("METIS_DEFAULT_MODEL", "gpt-4o-mini")
METIS_OPENAI_BASE_URL = os.environ.get(
    "METIS_OPENAI_BASE_URL", "https://api.openai.com/v1"
)
METIS_OPENAI_API_KEY_ENV = os.environ.get("METIS_OPENAI_API_KEY_ENV", "OPENAI_API_KEY")
METIS_PROVIDER_MAX_RETRIES = int(os.environ.get("METIS_PROVIDER_MAX_RETRIES", "2"))
METIS_PROVIDER_TIMEOUT_SECONDS = float(
    os.environ.get("METIS_PROVIDER_TIMEOUT_SECONDS", "60")
)
# Health-aware routing thresholds (#28): consecutive failures before cooldown
# and cooldown duration for a provider/model route.
METIS_PROVIDER_FAILURE_THRESHOLD = int(
    os.environ.get("METIS_PROVIDER_FAILURE_THRESHOLD", "2")
)
METIS_PROVIDER_COOLDOWN_SECONDS = int(
    os.environ.get("METIS_PROVIDER_COOLDOWN_SECONDS", "60")
)

# Action-bound approval requests expire even if a human never responds.
METIS_APPROVAL_TTL_SECONDS = float(
    os.environ.get("METIS_APPROVAL_TTL_SECONDS", "86400")
)

# Model provider pricing for agent run cost accounting (#29). Keys are
# "provider/model", "model", "provider", or "default"; each value provides
# input_per_million and output_per_million (list-price estimates only).
_METIS_PROVIDER_PRICING_ENV = os.environ.get("METIS_PROVIDER_PRICING_JSON", "")
try:
    METIS_PROVIDER_PRICING = (
        json.loads(_METIS_PROVIDER_PRICING_ENV)
        if _METIS_PROVIDER_PRICING_ENV
        else {}
    )
except json.JSONDecodeError:
    METIS_PROVIDER_PRICING = {}


# Live streaming output from provider complete_stream() for run observability.
METIS_RUNTIME_LIVE_STREAMING = os.environ.get(
    "METIS_RUNTIME_LIVE_STREAMING", "True"
).lower() == "true"

# Maximum tool call rounds per agent run (bounded autonomy).
METIS_RUNTIME_MAX_TOOL_ROUNDS = int(
    os.environ.get("METIS_RUNTIME_MAX_TOOL_ROUNDS", "6")
)


# Recon scope expansion limits (#56). Large CIDR/wildcard expansions beyond
# these thresholds require an action-bound human approval gate and are always
# bounded by the absolute limit.
METIS_RECON_CIDR_HOST_LIMIT = int(os.environ.get("METIS_RECON_CIDR_HOST_LIMIT", "256"))
METIS_RECON_WILDCARD_HOST_LIMIT = int(
    os.environ.get("METIS_RECON_WILDCARD_HOST_LIMIT", "25")
)
METIS_RECON_EXPANSION_ABSOLUTE_LIMIT = int(
    os.environ.get("METIS_RECON_EXPANSION_ABSOLUTE_LIMIT", "4096")
)
METIS_RECON_WILDCARD_LABELS = [
    label.strip()
    for label in os.environ.get(
        "METIS_RECON_WILDCARD_LABELS", "www,api,app"
    ).split(",")
    if label.strip()
]

# Tool execution hardening (Sections 8.3)
METIS_TOOL_DOCKER_BIN = os.environ.get("METIS_TOOL_DOCKER_BIN", "docker")
METIS_TOOL_REQUIRE_ISOLATION = (
    os.environ.get("METIS_TOOL_REQUIRE_ISOLATION", "False").lower() == "true"
)
# Explicit single-host/development mode (#79): eligible pinned manifests that
# declare trusted_local_fallback may run in the local sandbox when Docker
# isolation is unavailable. Engagement require_isolation policy still wins.
METIS_TOOL_TRUSTED_LOCAL_FALLBACK = (
    os.environ.get("METIS_TOOL_TRUSTED_LOCAL_FALLBACK", "False").lower() == "true"
)

# Runtime network egress enforcement (#49). Precise per-invocation DNS/scope
# checks and MCP HTTP redirect validation are always active. These optional
# settings add deployment-level controls for arbitrary CLI and MCP stdio child
# processes. See docs/deployment.md for local-vs-production guarantees.
METIS_EGRESS_MAX_REDIRECTS = int(
    os.environ.get("METIS_EGRESS_MAX_REDIRECTS", "3")
)
METIS_EGRESS_MAX_RESOLVED_ADDRESSES = int(
    os.environ.get("METIS_EGRESS_MAX_RESOLVED_ADDRESSES", "32")
)
METIS_EGRESS_PROXY_URL = os.environ.get("METIS_EGRESS_PROXY_URL", "").strip()
METIS_EGRESS_PROXY_REQUIRED = (
    os.environ.get("METIS_EGRESS_PROXY_REQUIRED", "False").lower() == "true"
)
METIS_EGRESS_DOCKER_NETWORK = os.environ.get(
    "METIS_EGRESS_DOCKER_NETWORK", ""
).strip()

# UTC Storage Requirement (Section 9)
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 50,
}

CORS_ALLOWED_ORIGINS = [
    o.strip() for o in os.environ.get("CORS_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()
]
CORS_ALLOW_CREDENTIALS = True

CSRF_TRUSTED_ORIGINS = [
    o.strip() for o in os.environ.get("CSRF_TRUSTED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()
]

# Session / CSRF cookie hardening (AGENTS.md §8.4). Enable secure cookies
# behind HTTPS in deployment (DJANGO_SECURE_COOKIES=True).
SECURE_COOKIES = os.environ.get("DJANGO_SECURE_COOKIES", "False").lower() == "true"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = SECURE_COOKIES
CSRF_COOKIE_HTTPONLY = False  # SPA reads csrftoken cookie for X-CSRFToken
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = SECURE_COOKIES
CSRF_TRUSTED_ORIGINS = [
    o.strip()
    for o in os.environ.get("CSRF_TRUSTED_ORIGINS", "").split(",")
    if o.strip()
]

# Django Channels. In-memory is the single-process development default;
# deployments requiring cross-process fan-out configure a shared layer
# explicitly (AGENTS.md §3.3, ADR 0004).
CHANNEL_LAYER_BACKEND = os.environ.get(
    "METIS_CHANNEL_LAYER_BACKEND", "channels.layers.InMemoryChannelLayer"
)
if CHANNEL_LAYER_BACKEND.endswith("channels_redis.core.RedisChannelLayer"):
    CHANNEL_LAYERS = {
        "default": {
            "BACKEND": CHANNEL_LAYER_BACKEND,
            "CONFIG": {
                "hosts": [
                    os.environ.get("METIS_REDIS_URL", "redis://127.0.0.1:6379/0")
                ]
            },
        }
    }
else:
    CHANNEL_LAYERS = {"default": {"BACKEND": CHANNEL_LAYER_BACKEND}}

# Model Provider Settings (Section 4.2)
OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "")
OPENROUTER_BASE_URL = os.environ.get(
    "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
)
OPENROUTER_APP_NAME = os.environ.get("OPENROUTER_APP_NAME", "METIS")
OPENROUTER_SITE_URL = os.environ.get("OPENROUTER_SITE_URL", "http://localhost:5173")
