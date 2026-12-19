import subprocess

import pytest


@pytest.fixture(autouse=True)
def fast_password_hasher(settings):
    settings.PASSWORD_HASHERS = [
        "django.contrib.auth.hashers.MD5PasswordHasher",
    ]


@pytest.fixture
def temp_git_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    (repo / "README.md").write_text("# Temp Repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Init",
            "-c",
            "user.email=init@local",
            "commit",
            "-m",
            "init",
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    return repo


@pytest.fixture
def metis_repos(temp_git_repo, tmp_path, settings):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    settings.METIS_GIT_REPO_PATH = temp_git_repo
    settings.METIS_EVIDENCE_DIR = evidence_dir
    return {"git": temp_git_repo, "evidence": evidence_dir}
