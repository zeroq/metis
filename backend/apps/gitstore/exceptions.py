class GitStoreError(Exception):
    """Base exception for all Git storage operations."""


class PathTraversalError(GitStoreError):
    """Raised when a requested path escapes the repository boundary."""


class GitCommandError(GitStoreError):
    """Raised when a Git subprocess exits with a non-zero status."""

