import pytest

from apps.gitstore.catalog import CatalogRegistry, CatalogValidationError

def test_repo_tools_and_skills_load_and_validate():
    registry = CatalogRegistry()

    tools = registry.load_tools()
    assert "httpx" in tools
    assert "mcp.fetch" in tools
    assert tools["mcp.fetch"].data["kind"] == "mcp_stdio"

    skills = registry.load_skills()
    assert "http-surface-discovery" in skills
    assert skills["http-surface-discovery"].data["allowed_tools"] == ["httpx", "mcp.fetch"]

def test_repo_agent_definitions_load_and_validate():
    registry = CatalogRegistry()
    agents = registry.load_agents()

    assert "recon-agent" in agents
    recon = agents["recon-agent"]
    assert recon.data["role"] == "recon"
    assert recon.data["skills"] == ["http-surface-discovery"]
    assert set(recon.data["allowed_tools"]) == {"httpx", "mcp.fetch"}

