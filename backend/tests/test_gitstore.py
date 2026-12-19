import subprocess
import pytest

from apps.gitstore.exceptions import PathTraversalError
from apps.gitstore.service import GitStoreService


@pytest.fixture
def temp_git_repo(tmp_path):
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    # Create an initial commit so HEAD exists
    readme = tmp_path / "README.md"
    readme.write_text("# Temp Repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Init", "-c", "user.email=init@local", "commit", "-m", "init"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    return tmp_path


def test_write_and_commit_creates_attributable_commit(temp_git_repo):
    service = GitStoreService(repo_root=temp_git_repo)

    result = service.write_and_commit(
        relative_path="engagements/demo-01/engagement.yaml",
        content="id: demo-01\nname: Demo Assessment\n",
        commit_message="Initialize demo-01 engagement",
        author_name="Alice Operator",
        author_email="alice@example.local",
    )

    assert len(result.commit_hash) == 40
    assert result.relative_path == "engagements/demo-01/engagement.yaml"
    assert service.read_text("engagements/demo-01/engagement.yaml") == "id: demo-01\nname: Demo Assessment\n"

    log = subprocess.run(
        ["git", "log", "-1", "--format=%an <%ae> %s"],
        cwd=temp_git_repo,
        capture_output=True,
        text=True,
        check=True,
    )
    assert log.stdout.strip() == "Alice Operator <alice@example.local> Initialize demo-01 engagement"


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.txt",
        "engagements/../../outside.txt",
        "/etc/passwd",
        ".git/config",
        ".git/hooks/pre-commit",
        "",
        "   ",
    ],
)
def test_path_traversal_is_blocked(temp_git_repo, bad_path):
    service = GitStoreService(repo_root=temp_git_repo)

    with pytest.raises(PathTraversalError):
        service.resolve_repo_path(bad_path)

