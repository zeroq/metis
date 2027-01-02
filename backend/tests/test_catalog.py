import json
from pathlib import Path

from apps.gitstore.catalog import CatalogRegistry


def test_repo_tools_and_skills_load_and_validate():
    registry = CatalogRegistry()

    tools = registry.load_tools()
    for tool_id in (
        "httpx",
        "mcp.fetch",
        "dns.lookup",
        "subdomain.discover",
        "nmap",
        "nmap.service",
        "tls.inspect",
        "http.surface",
    ):
        assert tool_id in tools
    assert tools["mcp.fetch"].data["kind"] == "mcp_stdio"
    lock = json.loads(
        (Path(__file__).resolve().parents[2] / "tool-adapters" / "recon" / "images.lock.json").read_text()
    )
    for tool_id, image_key in lock["tools"].items():
        image = lock["images"][image_key]
        expected = f"{image['repository']}@{image['digest']}"
        assert expected.startswith("ghcr.io/zeroq/metis/")
        assert "@sha256:" in expected
        execution = tools[tool_id].data["execution"]
        assert execution["isolation"] == "docker"
        assert execution["container_image"] == expected

    # Only pinned in-repo recon adapters opt in to trusted local fallback;
    # third-party/approved tools stay Docker-only.
    for tool_id in ("dns.lookup", "http.surface", "subdomain.discover", "tls.inspect"):
        assert tools[tool_id].data["execution"]["trusted_local_fallback"] is True
    for tool_id in ("nmap", "nmap.service", "httpx"):
        assert not tools[tool_id].data["execution"].get("trusted_local_fallback", False)

    skills = registry.load_skills()
    assert "http-surface-discovery" in skills
    assert set(skills["http-surface-discovery"].data["allowed_tools"]) == {
        "dns.lookup",
        "subdomain.discover",
        "nmap",
        "nmap.service",
        "tls.inspect",
        "httpx",
        "http.surface",
        "mcp.fetch",
    }
    instructions = skills["http-surface-discovery"].data["instructions"]
    assert instructions.index("nmap safe port discovery first") < instructions.index(
        "Run httpx only against"
    )
    assert "confirmed open" in instructions
    validation = registry.load_skills()["vulnerability-validation-active"]
    validation_instructions = validation.data["instructions"]
    assert "IncompleteRead" in validation_instructions
    assert "partial" in validation_instructions

def test_repo_agent_definitions_load_and_validate():
    registry = CatalogRegistry()
    agents = registry.load_agents()

    assert "recon-agent" in agents
    recon = agents["recon-agent"]
    assert recon.data["role"] == "recon"
    assert recon.data["skills"] == ["http-surface-discovery"]
    assert set(recon.data["allowed_tools"]) == {
        "dns.lookup",
        "subdomain.discover",
        "nmap",
        "nmap.service",
        "tls.inspect",
        "httpx",
        "http.surface",
        "mcp.fetch",
    }
    prompt = recon.data["system_prompt"]
    assert "nmap port discovery before httpx" in prompt
    assert "only against ports/services nmap confirmed open" in prompt



def test_docker_tool_manifests_require_digest_pinned_images():
    import copy

    from jsonschema import Draft202012Validator

    schema = json.loads(
        (Path(__file__).resolve().parents[2] / "schemas" / "tool.schema.json").read_text()
    )
    validator = Draft202012Validator(schema)
    tools = CatalogRegistry().load_tools()
    tool = copy.deepcopy(tools["dns.lookup"].data)
    assert validator.is_valid(tool)
    tool["execution"]["container_image"] = "metis/recon-dns:1.0.0"
    assert not validator.is_valid(tool)
    tool["execution"]["container_image"] = "metis/recon-dns@sha256:latest"
    assert not validator.is_valid(tool)
