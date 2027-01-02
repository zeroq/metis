import logging
import os
from dataclasses import dataclass
from typing import Any

from apps.approvals import services as approval_services
from apps.approvals.services import ApprovalError
from apps.engagements.autonomy import approval_required_tool
from apps.engagements.models import Engagement
from apps.engagements.scope import ScopeValidator
from apps.events.services import record_event
from apps.evidence.services import create_tool_output_artifact
from apps.evidence.storage import LocalEvidenceStorage
from apps.executions.models import ToolInvocation
from apps.gitstore.catalog import CatalogRegistry, LoadedArtifact
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .exceptions import (
    ToolExecutionError,
    ToolPolicyViolation,
    ToolTimeoutError,
)
from .mcp import call_mcp_tool
from .network_policy import (
    EgressAudit,
    EgressBlocked,
    EgressPolicy,
    docker_egress_network,
    egress_proxy_environment,
    egress_proxy_required,
    egress_proxy_url,
    extract_target_host,
    validate_proxy_configuration,
)
from .policy import (
    enforce_blackout,
    extract_scope_values,
    resolve_execution_limits,
    validate_cli_args,
    validate_mcp_arguments,
)
from .rate_limit import (
    admit_target_concurrency,
    enforce_target_throttle,
    request_hosts,
)
from .recon_normalize import PARSER_VERSION, SUPPORTED_TOOL_IDS
from .sandbox import DockerSandbox, LocalSandbox, SandboxSpec

logger = logging.getLogger("metis.runtime.tools")


@dataclass(frozen=True)
class ToolInvocationRequest:
    tool_id: str
    targets: list[str]
    args: list[str] | None = None
    mcp_tool_name: str | None = None
    mcp_arguments: dict[str, Any] | None = None
    approved: bool = False
    approval_request_id: str | None = None
    task_id: str | None = None
    finding_id: str | None = None
    endpoint_id: str | None = None
    target_id: str | None = None
    agent_run_id: str | None = None


@dataclass(frozen=True)
class ToolExecutionResult:
    tool_id: str
    tool_version: str
    catalog_commit_hash: str
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool
    invocation_id: str | None = None
    stdout_ref: str | None = None
    stderr_ref: str | None = None
    isolation_mode: str = ""


class ToolExecutor:
    """Controlled execution interface enforcing scope, allowlists, approvals,
    per-engagement resource limits, isolation, and durable audit (AGENTS.md §8).
    """

    def __init__(
        self,
        engagement: Engagement,
        catalog: CatalogRegistry | None = None,
        *,
        evidence_storage: LocalEvidenceStorage | None = None,
        audit: bool = True,
        docker_bin: str | None = None,
        global_require_isolation: bool | None = None,
        trusted_local_fallback: bool | None = None,
    ) -> None:
        self.engagement = engagement
        self.catalog = catalog or CatalogRegistry()
        self.scope_validator = ScopeValidator(engagement)
        self.evidence_storage = evidence_storage
        self.audit = audit
        self.docker_bin = docker_bin or getattr(settings, "METIS_TOOL_DOCKER_BIN", "docker")
        self.global_require_isolation = (
            global_require_isolation
            if global_require_isolation is not None
            else getattr(settings, "METIS_TOOL_REQUIRE_ISOLATION", False)
        )
        self.trusted_local_fallback = (
            trusted_local_fallback
            if trusted_local_fallback is not None
            else getattr(settings, "METIS_TOOL_TRUSTED_LOCAL_FALLBACK", False)
        )
        self.local_sandbox = LocalSandbox()
        self.docker_sandbox = DockerSandbox(self.docker_bin)

    # ------------------------------------------------------------------ policy

    def _build_isolated_env(self, allowlist: list[str]) -> dict[str, str]:
        safe_env: dict[str, str] = {}
        if "PATH" in os.environ:
            safe_env["PATH"] = os.environ["PATH"]
        for key in allowlist:
            if key in os.environ:
                safe_env[key] = os.environ[key]
        return safe_env

    def _load_tool(self, request: ToolInvocationRequest) -> LoadedArtifact:
        tools = self.catalog.load_tools()
        if request.tool_id not in tools:
            raise ToolPolicyViolation(
                f"Unknown tool '{request.tool_id}' is not in catalog."
            )
        return tools[request.tool_id]

    def _validate_request(
        self,
        request: ToolInvocationRequest,
        tool: LoadedArtifact,
        *,
        egress: EgressAudit | None = None,
    ):
        spec = tool.data
        execution_cfg = spec["execution"]
        limits = resolve_execution_limits(
            self.engagement,
            spec,
            global_require_isolation=self.global_require_isolation,
        )
        egress_audit = egress or EgressAudit()
        egress_policy = EgressPolicy(
            self.engagement,
            scope_validator=self.scope_validator,
            audit=egress_audit,
        )

        # 0. Explicit operator emergency stop blocks all tool execution (#53).
        self._assert_execution_not_stopped()

        # 1. Engagement-level tool allowlist (Section 8.3)
        if not self.scope_validator.is_tool_allowed(request.tool_id):
            raise ToolPolicyViolation(
                f"Tool '{request.tool_id}' is not enabled for engagement '{self.engagement.slug}'."
            )

        # 2. Transport-specific input validation
        kind = spec["kind"]
        if kind in ("mcp_stdio", "mcp_http"):
            self._validate_mcp_request(request, spec)
        else:
            validate_cli_args(
                request.args or [],
                execution_cfg.get("allowed_args"),
                max_arguments=limits.max_arguments,
            )

        # 3. Human approval gate (Section 8.2) — manifest or autonomy policy
        approval_request = None
        if spec["requires_approval"] or approval_required_tool(
            self.engagement, request.tool_id
        ):
            if request.approval_request_id:
                action = approval_services.canonical_tool_action(
                    tool_id=request.tool_id,
                    targets=request.targets,
                    args=request.args,
                    mcp_tool_name=request.mcp_tool_name,
                    mcp_arguments=request.mcp_arguments,
                )
                try:
                    approval_request = approval_services.resolve_approval_for_action(
                        engagement=self.engagement,
                        approval_request_id=request.approval_request_id,
                        action=action,
                    )
                except ApprovalError as exc:
                    raise ToolPolicyViolation(str(exc)) from exc
            elif not request.approved:
                raise ToolPolicyViolation(
                    f"Tool '{request.tool_id}' requires explicit human approval before execution."
                )

        # 4. Deterministic scope and network egress check (Sections 8.1, 8.3)
        if len(request.targets) > limits.max_targets:
            raise ToolPolicyViolation(
                f"Too many targets ({len(request.targets)} > {limits.max_targets})."
            )
        self._validate_scope(request, spec, egress_policy)
        self._validate_egress_configuration(request, spec, egress_policy)

        # 5. Blackout windows are deterministic policy, never model-controlled (#53).
        enforce_blackout(limits)

        # 6. Isolation policy (Section 8.3)
        isolation = execution_cfg.get("isolation", "local")
        if limits.require_isolation and isolation != "docker":
            raise ToolPolicyViolation(
                f"Tool '{request.tool_id}' must run isolated, but declares isolation='{isolation}'."
            )
        if isolation == "docker" and not execution_cfg.get("container_image"):
            raise ToolPolicyViolation(
                f"Tool '{request.tool_id}' declares Docker isolation without a container_image."
            )
        if isolation not in ("local", "docker"):
            raise ToolPolicyViolation(
                f"Tool '{request.tool_id}' declares unsupported isolation '{isolation}'."
            )
        fallback = execution_cfg.get("trusted_local_fallback", False)
        if not isinstance(fallback, bool):
            raise ToolPolicyViolation(
                f"Tool '{request.tool_id}' declares non-boolean trusted_local_fallback."
            )

        return limits, approval_request, egress_policy

    def _validate_mcp_request(
        self, request: ToolInvocationRequest, spec: dict
    ) -> None:
        execution_cfg = spec["execution"]
        allowed_subtools = execution_cfg.get("allowed_mcp_tools", [])
        if not request.mcp_tool_name or request.mcp_tool_name not in allowed_subtools:
            raise ToolPolicyViolation(
                f"MCP sub-tool '{request.mcp_tool_name}' is not allowlisted on '{request.tool_id}'."
            )

        arguments = request.mcp_arguments or {}
        validate_mcp_arguments(arguments, execution_cfg.get("arguments_schema"))

        if spec["requires_scope_check"] and not execution_cfg.get("scope_argument_paths"):
            raise ToolPolicyViolation(
                f"MCP tool '{request.tool_id}' requires scope checks but declares no "
                "scope_argument_paths."
            )

    @staticmethod
    def _unique_values(values) -> list[str]:
        unique: list[str] = []
        for value in values:
            if not isinstance(value, str):
                continue
            clean = value.strip()
            if clean and clean not in unique:
                unique.append(clean)
        return unique

    def _validate_scope(
        self,
        request: ToolInvocationRequest,
        spec: dict,
        egress_policy: EgressPolicy,
    ) -> None:
        kind = spec["kind"]
        scoped_values: list[str] = []

        if kind in ("mcp_stdio", "mcp_http"):
            arguments = request.mcp_arguments or {}
            for path in spec["execution"].get("scope_argument_paths", []):
                scoped_values.extend(extract_scope_values(arguments, path))
            if (
                spec["requires_scope_check"]
                and not scoped_values
                and not request.targets
            ):
                raise ToolPolicyViolation(
                    f"Tool '{request.tool_id}' requires at least one in-scope target or scope argument."
                )

        elif spec["requires_scope_check"] and not request.targets:
            raise ToolPolicyViolation(
                f"Tool '{request.tool_id}' requires at least one target for scope validation."
            )

        egress_values = [*request.targets, *scoped_values]
        if kind == "mcp_http":
            endpoint = spec["execution"].get("url")
            if endpoint:
                egress_values.append(endpoint)
        if not egress_values:
            return
        if not spec["requires_scope_check"] and not request.targets and not scoped_values:
            return

        for target in self._unique_values(egress_values):
            egress_policy.validate_or_raise(target, stage="preflight")

    def _validate_egress_configuration(
        self,
        request: ToolInvocationRequest,
        spec: dict,
        egress_policy: EgressPolicy,
    ) -> None:
        """Enforce optional deployment egress proxy/network fail-closed policy."""
        first_target = next(iter(request.targets or []), "")
        proxy_url, proxy_error = validate_proxy_configuration()
        if proxy_error:
            decision = egress_policy.record_configuration_block(
                reason=proxy_error, target=first_target
            )
            raise EgressBlocked(
                f"Egress configuration blocked: {proxy_error}", decision=decision
            )
        if not egress_proxy_required() or proxy_url:
            return

        execution_cfg = spec["execution"]
        isolation = execution_cfg.get("isolation", "local")
        network = docker_egress_network(
            execution_cfg.get("container_network", "none")
        )
        network_disabled = isolation == "docker" and network == "none"
        if network_disabled:
            return
        reason = (
            "Controlled egress proxy is required for network-capable tools; "
            "configure METIS_EGRESS_PROXY_URL or use a network-none Docker sandbox."
        )
        decision = egress_policy.record_configuration_block(
            reason=reason, target=first_target
        )
        raise EgressBlocked(f"Egress configuration blocked: {reason}", decision=decision)

    def _assert_execution_not_stopped(self) -> None:
        stop = (
            Engagement.objects.filter(pk=self.engagement.pk)
            .values("execution_stopped_at", "execution_stop_reason")
            .first()
        )
        if stop is not None and stop["execution_stopped_at"] is not None:
            reason = (stop.get("execution_stop_reason") or "").strip()
            detail = f" ({reason})" if reason else ""
            raise ToolPolicyViolation(
                f"Engagement '{self.engagement.slug}' execution is stopped{detail}."
            )

    @staticmethod
    def _request_hosts(targets) -> set[str]:
        return request_hosts(targets)

    def _enforce_target_throttle(
        self,
        request: ToolInvocationRequest,
        limits,
        invocation: ToolInvocation | None = None,
    ) -> None:
        enforce_target_throttle(
            self.engagement, request.targets, limits, invocation
        )

    def _admit_target_concurrency(
        self,
        request: ToolInvocationRequest,
        limits,
        invocation: ToolInvocation | None,
    ) -> None:
        admit_target_concurrency(
            self.engagement, request.targets, limits, invocation
        )

    def validate_request(self, request: ToolInvocationRequest) -> LoadedArtifact:
        """Validate a request without executing it (used by planning code/tests)."""
        tool = self._load_tool(request)
        self._validate_request(request, tool)
        return tool

    # ------------------------------------------------------------------- audit

    def _begin_invocation(self, request: ToolInvocationRequest) -> ToolInvocation | None:
        if not self.audit:
            return None
        try:
            return ToolInvocation.objects.create(
                engagement=self.engagement,
                tool_id=request.tool_id,
                targets=list(request.targets),
                arguments={
                    "args": list(request.args or []),
                    "mcp_arguments": request.mcp_arguments or {},
                },
                approved=request.approved,
                task_id=request.task_id,
                finding_id=request.finding_id,
                endpoint_id=request.endpoint_id,
                target_id=request.target_id,
                agent_run_id=request.agent_run_id,
            )
        except Exception:
            logger.exception("Failed to persist tool invocation audit record.")
            return None

    def _persist_egress_audit(
        self, invocation: ToolInvocation | None, egress: EgressAudit | None
    ) -> None:
        if invocation is None or egress is None:
            return
        if not egress.decisions and not invocation.egress_audit:
            return
        invocation.egress_audit = egress.to_dict()
        self._save_invocation(invocation, ["egress_audit"])

    def _record_blocked_egress_event(
        self, invocation: ToolInvocation | None, request: ToolInvocationRequest
    ) -> None:
        if invocation is None:
            return
        try:
            hosts = sorted(
                {
                    extract_target_host(target)
                    for target in request.targets or []
                    if extract_target_host(target)
                }
            )
            record_event(
                engagement=self.engagement,
                event_type="tool.egress.blocked",
                payload={
                    "invocation_id": str(invocation.id),
                    "tool_id": request.tool_id,
                    "transport": invocation.transport,
                    "target_hosts": hosts,
                    "decisions": list(
                        (invocation.egress_audit or {}).get("decisions", [])
                    ),
                    "summary": (
                        f"Blocked network egress for tool '{request.tool_id}'."
                    ),
                },
                correlation_id=str(invocation.correlation_id or "")[:64] or None,
                task_id=invocation.task_id,
                finding_id=invocation.finding_id,
                agent_run_id=invocation.agent_run_id,
            )
        except Exception:
            logger.exception("Failed to record blocked egress audit event.")

    def _record_tool_metadata(
        self,
        invocation: ToolInvocation | None,
        tool: LoadedArtifact,
        request: ToolInvocationRequest,
    ) -> None:
        if invocation is None:
            return
        invocation.tool_version = tool.version
        invocation.catalog_commit_hash = tool.git_commit_hash
        invocation.transport = tool.data["kind"]
        invocation.mcp_tool_name = request.mcp_tool_name or ""
        declared = tool.data["execution"].get("isolation", "local")
        invocation.isolation_mode = (
            ToolInvocation.IsolationMode.DOCKER
            if declared == "docker"
            else ToolInvocation.IsolationMode.LOCAL
        )
        self._save_invocation(
            invocation,
            [
                "tool_version",
                "catalog_commit_hash",
                "transport",
                "mcp_tool_name",
                "isolation_mode",
            ],
        )

    def _resolve_execution_mode(self, tool: LoadedArtifact, limits) -> str:
        """Choose container isolation or the explicitly enabled trusted fallback.

        Fallback requires ALL of: a boolean ``trusted_local_fallback: true``
        on the pinned manifest, the runtime operator's explicit global opt-in,
        and no engagement/global requirement for isolation. Docker remains the
        default whenever the sandbox is available.
        """
        execution_cfg = tool.data["execution"]
        declared = execution_cfg.get("isolation", "local")
        if declared != "docker":
            return ToolInvocation.IsolationMode.LOCAL
        if (
            not limits.require_isolation
            and self.trusted_local_fallback
            and execution_cfg.get("trusted_local_fallback") is True
        ):
            check = getattr(self.docker_sandbox, "is_available", None)
            if callable(check) and not check():
                return ToolInvocation.IsolationMode.LOCAL_TRUSTED_FALLBACK
        return ToolInvocation.IsolationMode.DOCKER

    def _record_execution_mode(
        self, invocation: ToolInvocation | None, mode: str
    ) -> None:
        if invocation is None or invocation.isolation_mode == mode:
            return
        invocation.isolation_mode = mode
        self._save_invocation(invocation, ["isolation_mode"])

    def _validate_fallback_egress(
        self,
        request: ToolInvocationRequest,
        mode: str,
        egress_policy: EgressPolicy,
    ) -> None:
        """A trusted-local fallback is network-capable even if the manifest
        declared a ``network=none`` Docker sandbox, so apply the proxy rule."""
        if mode != ToolInvocation.IsolationMode.LOCAL_TRUSTED_FALLBACK:
            return
        if not egress_proxy_required() or egress_proxy_url():
            return
        first_target = next(iter(request.targets or []), "")
        reason = (
            "Controlled egress proxy is required for network-capable tools; "
            "trusted local fallback cannot use a network-none Docker sandbox."
        )
        decision = egress_policy.record_configuration_block(
            reason=reason, target=first_target
        )
        raise EgressBlocked(f"Egress configuration blocked: {reason}", decision=decision)

    def _capture_evidence(
        self, invocation: ToolInvocation | None, stdout: str, stderr: str
    ) -> None:
        if invocation is None:
            return
        storage = self.evidence_storage or LocalEvidenceStorage()
        try:
            for stream, content in (("stdout", stdout), ("stderr", stderr)):
                if not content:
                    continue
                artifact = create_tool_output_artifact(
                    engagement=self.engagement,
                    invocation=invocation,
                    stream=stream,
                    content=content,
                    task_id=invocation.task_id,
                    finding_id=invocation.finding_id,
                    endpoint_id=invocation.endpoint_id,
                    target_id=invocation.target_id,
                    agent_run_id=invocation.agent_run_id,
                    parser_version=(
                        PARSER_VERSION
                        if invocation.tool_id in SUPPORTED_TOOL_IDS
                        else ""
                    ),
                    storage=storage,
                )
                setattr(invocation, f"{stream}_ref", artifact.storage_ref)
                setattr(invocation, f"{stream}_sha256", artifact.sha256)
                setattr(invocation, f"{stream}_size", artifact.size_bytes)
        except Exception as exc:
            invocation.evidence_error = f"{type(exc).__name__}: {exc}"
            logger.exception("Failed to capture tool invocation evidence.")

    def _finish_invocation(
        self,
        invocation: ToolInvocation | None,
        *,
        status: str,
        error_message: str = "",
        exit_code: int | None = None,
        truncated: bool = False,
    ) -> None:
        if invocation is None:
            return
        invocation.status = status
        invocation.error_message = error_message[:4000]
        invocation.exit_code = exit_code
        invocation.output_truncated = truncated
        invocation.finished_at = timezone.now()
        self._save_invocation(
            invocation,
            [
                "status",
                "error_message",
                "exit_code",
                "output_truncated",
                "finished_at",
                "stdout_ref",
                "stdout_sha256",
                "stdout_size",
                "stderr_ref",
                "stderr_sha256",
                "stderr_size",
                "evidence_error",
            ],
        )
        logger.info(
            "tool_invocation tool=%s status=%s invocation=%s engagement=%s",
            invocation.tool_id,
            status,
            invocation.id,
            self.engagement.slug,
        )

    @staticmethod
    def _save_invocation(invocation: ToolInvocation, fields: list[str]) -> None:
        try:
            invocation.save(update_fields=fields)
        except Exception:
            logger.exception("Failed to update tool invocation audit record.")

    # --------------------------------------------------------------- execution

    def execute(self, request: ToolInvocationRequest) -> ToolExecutionResult:
        invocation = self._begin_invocation(request)
        egress = EgressAudit()
        try:
            tool = self._load_tool(request)
            self._record_tool_metadata(invocation, tool, request)
            limits, approval_request, egress_policy = self._validate_request(
                request, tool, egress=egress
            )
            mode = self._resolve_execution_mode(tool, limits)
            self._record_execution_mode(invocation, mode)
            self._validate_fallback_egress(request, mode, egress_policy)
            # Throttle and concurrency admission share one IMMEDIATE
            # transaction so parallel workers cannot both pass a per-target
            # rate check or consume the same concurrency slot (#53).
            with transaction.atomic():
                self._enforce_target_throttle(request, limits, invocation)
                self._admit_target_concurrency(request, limits, invocation)
            if invocation is not None and approval_request is not None:
                invocation.approval_request = approval_request
                invocation.approved = True
                self._save_invocation(
                    invocation, ["approval_request", "approved"]
                )
            self._assert_execution_not_stopped()
            result = self._run(
                request, tool, limits, invocation, egress_policy, mode
            )
        except ToolPolicyViolation as exc:
            self._persist_egress_audit(invocation, egress)
            if egress.has_blocked():
                self._record_blocked_egress_event(invocation, request)
            self._finish_invocation(invocation, status=ToolInvocation.Status.BLOCKED, error_message=str(exc))
            raise
        except ToolTimeoutError as exc:
            self._persist_egress_audit(invocation, egress)
            self._finish_invocation(invocation, status=ToolInvocation.Status.TIMED_OUT, error_message=str(exc))
            raise
        except ToolExecutionError as exc:
            self._persist_egress_audit(invocation, egress)
            if egress.has_blocked():
                self._record_blocked_egress_event(invocation, request)
            self._finish_invocation(invocation, status=ToolInvocation.Status.FAILED, error_message=str(exc))
            raise
        except Exception as exc:
            self._persist_egress_audit(invocation, egress)
            self._finish_invocation(
                invocation,
                status=ToolInvocation.Status.FAILED,
                error_message=f"{type(exc).__name__}: {exc}",
            )
            raise

        self._persist_egress_audit(invocation, egress)
        status = (
            ToolInvocation.Status.SUCCEEDED
            if result.exit_code == 0
            else ToolInvocation.Status.FAILED
        )
        self._finish_invocation(
            invocation,
            status=status,
            error_message="" if result.exit_code == 0 else f"Exited with code {result.exit_code}.",
            exit_code=result.exit_code,
            truncated=result.truncated,
        )
        return result

    def _should_record_traffic(self, kind: str, mode: str) -> bool:
        if not self.audit:
            return False
        if not bool(getattr(settings, "METIS_TRAFFIC_RECORDING_ENABLED", False)):
            return False
        if kind not in ("cli", "mcp_stdio"):
            return False
        if mode == ToolInvocation.IsolationMode.DOCKER:
            return False
        return not egress_proxy_url()

    def _run(
        self,
        request: ToolInvocationRequest,
        tool: LoadedArtifact,
        limits,
        invocation: ToolInvocation | None,
        egress_policy: EgressPolicy,
        mode: str,
    ) -> ToolExecutionResult:
        spec = tool.data
        execution_cfg = spec["execution"]
        kind = spec["kind"]
        recording_proxy = None
        extra_env: dict[str, str] = {}
        if self._should_record_traffic(kind, mode):
            from .traffic_proxy import RecordingProxyServer

            recording_proxy = RecordingProxyServer(
                self.engagement,
                source="PROXY",
                tool_invocation=invocation,
                tool_id=request.tool_id,
                tool_version=tool.version,
                agent_run_id=request.agent_run_id,
                task_id=request.task_id,
                timeout_seconds=limits.timeout_seconds,
            )
            recording_proxy.start()
            extra_env = recording_proxy.proxy_environment
        env = {
            **self._build_isolated_env(execution_cfg.get("env_allowlist", [])),
            **egress_proxy_environment(),
            **extra_env,
        }

        try:
            if kind == "cli":
                stdout, stderr, exit_code, truncated = self._run_cli(
                    request, execution_cfg, limits, mode, extra_env=extra_env
                )
            elif kind in ("mcp_stdio", "mcp_http"):
                mcp_result = call_mcp_tool(
                    kind=kind,
                    execution_cfg=execution_cfg,
                    tool_name=request.mcp_tool_name or "",
                    arguments=request.mcp_arguments or {},
                    env=env,
                    timeout_seconds=limits.timeout_seconds,
                    max_output_bytes=limits.max_output_bytes,
                    protocol_version=execution_cfg.get("protocol_version"),
                    egress_policy=egress_policy,
                )
                if mcp_result.is_error:
                    stdout, stderr, exit_code = "", mcp_result.text, 1
                else:
                    stdout, stderr, exit_code = mcp_result.text, "", 0
                truncated = mcp_result.truncated
            else:
                raise ToolExecutionError(f"Unsupported transport '{kind}'.")
        finally:
            if recording_proxy is not None:
                recording_proxy.stop()

        self._capture_evidence(invocation, stdout, stderr)
        return ToolExecutionResult(
            tool_id=tool.artifact_id,
            tool_version=tool.version,
            catalog_commit_hash=tool.git_commit_hash,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            truncated=truncated,
            invocation_id=str(invocation.id) if invocation else None,
            stdout_ref=invocation.stdout_ref if invocation else None,
            stderr_ref=invocation.stderr_ref if invocation else None,
            isolation_mode=mode,
        )

    def _run_cli(
        self,
        request: ToolInvocationRequest,
        execution_cfg: dict,
        limits,
        mode: str,
        *,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[str, str, int, bool]:
        target_args: list[str] = []
        target_flag = execution_cfg.get("target_flag")
        if target_flag:
            for target in request.targets:
                target_args.extend([target_flag, target])
        else:
            target_args.extend(request.targets)
        command = [
            *execution_cfg["command"],
            *(request.args or []),
            *target_args,
        ]
        sandbox_spec = SandboxSpec(
            command=command,
            env={
                **self._build_isolated_env(
                    execution_cfg.get("env_allowlist", [])
                ),
                **egress_proxy_environment(),
                **(extra_env or {}),
            },
            timeout_seconds=limits.timeout_seconds,
            max_output_bytes=limits.max_output_bytes,
            memory_mb=min(
                int(execution_cfg.get("container_memory_mb", limits.max_memory_mb)),
                limits.max_memory_mb,
            ),
            cpus=min(
                float(execution_cfg.get("container_cpus", limits.max_cpus)),
                limits.max_cpus,
            ),
            container_image=execution_cfg.get("container_image"),
            container_network=docker_egress_network(
                execution_cfg.get("container_network", "none")
            ),
        )
        sandbox = (
            self.docker_sandbox
            if mode == ToolInvocation.IsolationMode.DOCKER
            else self.local_sandbox
        )
        result = sandbox.run(sandbox_spec)
        return (
            result.stdout.decode("utf-8", errors="replace"),
            result.stderr.decode("utf-8", errors="replace"),
            result.exit_code,
            result.truncated,
        )
