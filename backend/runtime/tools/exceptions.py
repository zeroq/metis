class ToolExecutionError(Exception):
    """Base exception for controlled tool and MCP execution."""

class ToolPolicyViolation(ToolExecutionError):
    """Raised when a tool call violates allowlist, scope, or approval policy."""

class ToolTimeoutError(ToolExecutionError):
    """Raised when a tool exceeds its configured execution timeout."""


class ToolSandboxError(ToolExecutionError):
    """Raised when an isolated execution backend cannot be used safely."""


class McpProtocolError(ToolExecutionError):
    """Raised when an MCP server returns an invalid or failed response."""

