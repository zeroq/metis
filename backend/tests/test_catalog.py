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
    adapter_images = {
        "httpx": "metis/recon-httpx:1.4.0",
        "dns.lookup": "metis/recon-dns:1.0.0",
        "subdomain.discover": "metis/recon-subdomains:1.0.0",
        "nmap": "metis/recon-nmap:1.3.0",
        "nmap.service": "metis/recon-nmap:1.3.0",
        "tls.inspect": "metis/recon-tls:1.0.0",
        "http.surface": "metis/recon-http:1.1.0",
    }
    for tool_id, image in adapter_images.items():
        execution = tools[tool_id].data["execution"]
        assert execution["isolation"] == "docker"
        assert execution["container_image"] == image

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

