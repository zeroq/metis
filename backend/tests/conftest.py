import subprocess

import pytest


@pytest.fixture(autouse=True)
def isolated_evidence_dir(settings, tmp_path_factory):
    """Keep evidence writes during tests out of the repository checkout."""
    settings.METIS_EVIDENCE_DIR = tmp_path_factory.mktemp("evidence")
    return settings.METIS_EVIDENCE_DIR


@pytest.fixture(autouse=True)
def stub_dns_resolution(monkeypatch):
    """Keep tests deterministic and offline; tests can override the resolver."""
    monkeypatch.setattr(
        "apps.engagements.recon_scope.resolve_hostname",
        lambda host: ["93.184.216.34"],
    )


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
    import shutil
    from pathlib import Path

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    source_root = Path(__file__).resolve().parents[2]
    if (source_root / "report-templates").is_dir():
        shutil.copytree(
            source_root / "report-templates",
            temp_git_repo / "report-templates",
            dirs_exist_ok=True,
        )
        (temp_git_repo / "schemas").mkdir(exist_ok=True)
        shutil.copy2(
            source_root / "schemas" / "report-template.schema.json",
            temp_git_repo / "schemas" / "report-template.schema.json",
        )
        subprocess.run(
            ["git", "add", "report-templates", "schemas/report-template.schema.json"],
            cwd=temp_git_repo,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Seed",
                "-c",
                "user.email=seed@local",
                "commit",
                "-m",
                "seed report templates",
            ],
            cwd=temp_git_repo,
            check=True,
            capture_output=True,
        )
    settings.METIS_GIT_REPO_PATH = temp_git_repo
    settings.METIS_EVIDENCE_DIR = evidence_dir
    return {"git": temp_git_repo, "evidence": evidence_dir}
