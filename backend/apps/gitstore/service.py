import fcntl
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings

from .exceptions import GitCommandError, PathTraversalError


@dataclass(frozen=True)
class GitCommitResult:
    commit_hash: str
    relative_path: str


class GitStoreService:
    """Dedicated boundary for all versioned knowledge and artifact operations."""

    def __init__(self, repo_root: Path | None = None) -> None:
        self.repo_root = (repo_root or settings.METIS_GIT_REPO_PATH).resolve()
        self.lock_path = self.repo_root / ".git" / "metis-gitstore.lock"

    def resolve_repo_path(self, relative_path: str) -> Path:
        """Validate and resolve a repository-relative path, preventing traversal."""
        if not relative_path or relative_path.strip() != relative_path:
            raise PathTraversalError("Path must be a non-empty trimmed string.")

        candidate = Path(relative_path)
        if candidate.is_absolute():
            raise PathTraversalError(f"Absolute paths are forbidden: {relative_path}")

        resolved = (self.repo_root / candidate).resolve()

        try:
            rel_to_root = resolved.relative_to(self.repo_root)
        except ValueError as exc:
            raise PathTraversalError(
                f"Path escapes repository root: {relative_path}"
            ) from exc

        if rel_to_root == Path(".") or ".git" in rel_to_root.parts:
            raise PathTraversalError(
                f"Access to repository root or .git internals is forbidden: {relative_path}"
            )

        return resolved

    @contextmanager
    def _write_lock(self) -> Iterator[None]:
        if not (self.repo_root / ".git").exists():
            raise GitCommandError(f"Target path is not a Git repository: {self.repo_root}")

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        with self.lock_path.open("w", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _run_git(self, args: list[str]) -> str:
        """Execute a git command safely without shell interpolation."""
        result = subprocess.run(
            ["git", *args],
            cwd=self.repo_root,
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
        if result.returncode != 0:
            stderr = result.stderr.strip() or result.stdout.strip()
            raise GitCommandError(f"git {' '.join(args)} failed: {stderr}")
        return result.stdout.strip()

    def last_commit_hash(self, relative_path: str) -> str:
        """Return the last commit touching a validated repository path."""
        target = self.resolve_repo_path(relative_path)
        clean_rel_path = target.relative_to(self.repo_root).as_posix()
        result = subprocess.run(
            ["git", "log", "-1", "--format=%H", "--", clean_rel_path],
            cwd=self.repo_root,
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
        if result.returncode != 0:
            return ""
        return result.stdout.strip()

    def read_text(self, relative_path: str) -> str:
        """Read a UTF-8 text artifact from the repository."""
        target = self.resolve_repo_path(relative_path)
        if not target.is_file():
            raise FileNotFoundError(f"Artifact not found: {relative_path}")
        return target.read_text(encoding="utf-8")

    def delete_and_commit(
        self,
        *,
        relative_path: str,
        commit_message: str,
        author_name: str = "METIS System",
        author_email: str = "metis@localhost",
    ) -> GitCommitResult:
        """Delete a validated repository file and commit the removal."""
        target = self.resolve_repo_path(relative_path)
        clean_rel_path = target.relative_to(self.repo_root).as_posix()
        if not target.is_file():
            raise FileNotFoundError(f"Artifact not found: {relative_path}")

        with self._write_lock():
            target.unlink()
            self._run_git(["add", "-A", "--", clean_rel_path])
            diff_check = subprocess.run(
                ["git", "diff", "--cached", "--quiet", "--", clean_rel_path],
                cwd=self.repo_root,
                shell=False,
                check=False,
            )
            if diff_check.returncode == 1:
                self._run_git(
                    [
                        "-c",
                        f"user.name={author_name}",
                        "-c",
                        f"user.email={author_email}",
                        "commit",
                        "--only",
                        "-m",
                        commit_message,
                        "--",
                        clean_rel_path,
                    ]
                )
            commit_hash = self._run_git(["rev-parse", "HEAD"])
        return GitCommitResult(commit_hash=commit_hash, relative_path=clean_rel_path)

    def delete_directory_and_commit(
        self,
        *,
        relative_path: str,
        commit_message: str,
        author_name: str = "METIS System",
        author_email: str = "metis@localhost",
    ) -> GitCommitResult:
        """Delete a validated repository directory and commit all removals."""
        raw_candidate = self.repo_root / Path(relative_path)
        if raw_candidate.is_symlink():
            raise PathTraversalError(
                f"Refusing to delete symlinked repository path: {relative_path}"
            )
        target = self.resolve_repo_path(relative_path)
        clean_rel_path = target.relative_to(self.repo_root).as_posix()
        if not target.exists():
            raise FileNotFoundError(f"Artifact directory not found: {relative_path}")
        if not target.is_dir():
            raise NotADirectoryError(
                f"Artifact path is not a directory: {relative_path}"
            )

        with self._write_lock():
            shutil.rmtree(target)
            self._run_git(["add", "-A", "--", clean_rel_path])
            diff_check = subprocess.run(
                ["git", "diff", "--cached", "--quiet", "--", clean_rel_path],
                cwd=self.repo_root,
                shell=False,
                check=False,
            )
            if diff_check.returncode == 1:
                self._run_git(
                    [
                        "-c",
                        f"user.name={author_name}",
                        "-c",
                        f"user.email={author_email}",
                        "commit",
                        "--only",
                        "-m",
                        commit_message,
                        "--",
                        clean_rel_path,
                    ]
                )
            commit_hash = self._run_git(["rev-parse", "HEAD"])
        return GitCommitResult(commit_hash=commit_hash, relative_path=clean_rel_path)

    def write_and_commit(
        self,
        *,
        relative_path: str,
        content: str,
        commit_message: str,
        author_name: str = "METIS System",
        author_email: str = "metis@localhost",
    ) -> GitCommitResult:
        """Atomically write a file, stage it, and create an attributable commit."""
        target = self.resolve_repo_path(relative_path)
        clean_rel_path = target.relative_to(self.repo_root).as_posix()

        with self._write_lock():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

            self._run_git(["add", "--", clean_rel_path])

            # Only commit if there are staged changes for this path
            diff_check = subprocess.run(
                ["git", "diff", "--cached", "--quiet", "--", clean_rel_path],
                cwd=self.repo_root,
                shell=False,
                check=False,
            )
            if diff_check.returncode == 1:
                self._run_git(
                    [
                        "-c",
                        f"user.name={author_name}",
                        "-c",
                        f"user.email={author_email}",
                        "commit",
                        "--only",
                        "-m",
                        commit_message,
                        "--",
                        clean_rel_path,
                    ]
                )

            commit_hash = self._run_git(["rev-parse", "HEAD"])

        return GitCommitResult(commit_hash=commit_hash, relative_path=clean_rel_path)

    def write_multiple_files_and_commit(
        self,
        *,
        files: list[tuple[str, str]],  # (relative_path, content)
        commit_message: str,
        author_name: str = "METIS System",
        author_email: str = "metis@localhost",
    ) -> GitCommitResult:
        """Atomically write multiple files, stage them, and create one attributable commit.

        All files are written, staged, and committed in a single lock-protected
        operation. The commit contains all staged paths.
        """
        if not files:
            raise ValueError("At least one file must be provided.")

        with self._write_lock():
            # Write all files and collect their resolved clean paths
            clean_paths: list[str] = []
            for relative_path, content in files:
                target = self.resolve_repo_path(relative_path)
                clean_rel_path = target.relative_to(self.repo_root).as_posix()
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                clean_paths.append(clean_rel_path)

            # Stage all files
            for clean_path in clean_paths:
                self._run_git(["add", "--", clean_path])

            # Commit all staged paths with one attributable commit
            commit_args: list[str] = [
                "-c",
                f"user.name={author_name}",
                "-c",
                f"user.email={author_email}",
                "commit",
                "--only",
                "-m",
                commit_message,
                "--",
            ] + clean_paths

            self._run_git(commit_args)

            commit_hash = self._run_git(["rev-parse", "HEAD"])

        return GitCommitResult(commit_hash=commit_hash, relative_path="")

