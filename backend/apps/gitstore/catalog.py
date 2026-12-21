import json
from dataclasses import dataclass
from typing import Any

import yaml
from jsonschema import Draft202012Validator, ValidationError

from .exceptions import GitStoreError
from .service import GitStoreService


class CatalogValidationError(GitStoreError):
    """Raised when a skill or tool manifest fails schema or cross-reference validation."""


@dataclass(frozen=True)
class LoadedArtifact:
    artifact_id: str
    version: str
    relative_path: str
    git_commit_hash: str
    data: dict[str, Any]


class CatalogRegistry:
    """Loads and validates versioned tools, MCP servers, and skills from Git."""

    def __init__(self, git_store: GitStoreService | None = None) -> None:
        self.git_store = git_store or GitStoreService()
        self._tool_validator = self._load_validator("schemas/tool.schema.json")
        self._skill_validator = self._load_validator("schemas/skill.schema.json")
        self._agent_validator = self._load_validator("schemas/agent.schema.json")

    def _load_validator(self, schema_rel_path: str) -> Draft202012Validator:
        raw_schema = self.git_store.read_text(schema_rel_path)
        schema_data = json.loads(raw_schema)
        Draft202012Validator.check_schema(schema_data)
        return Draft202012Validator(schema_data)

    def _current_head_or_uncommitted(self) -> str:
        try:
            return self.git_store._run_git(["rev-parse", "HEAD"])
        except GitStoreError:
            return "UNCOMMITTED"

    def _load_yaml_files(
        self,
        folder_rel_path: str,
        validator: Draft202012Validator,
    ) -> dict[str, LoadedArtifact]:
        folder_path = self.git_store.resolve_repo_path(folder_rel_path)
        if not folder_path.exists():
            return {}

        commit_hash = self._current_head_or_uncommitted()
        artifacts: dict[str, LoadedArtifact] = {}

        for file_path in sorted(folder_path.rglob("*.yaml")):
            rel_path = file_path.relative_to(self.git_store.repo_root).as_posix()
            raw_yaml = self.git_store.read_text(rel_path)

            try:
                parsed = yaml.safe_load(raw_yaml)
            except yaml.YAMLError as exc:
                raise CatalogValidationError(f"Invalid YAML in {rel_path}: {exc}") from exc

            if not isinstance(parsed, dict):
                raise CatalogValidationError(f"Manifest must be a YAML mapping: {rel_path}")

            try:
                validator.validate(parsed)
            except ValidationError as exc:
                raise CatalogValidationError(
                    f"Schema validation failed for {rel_path}: {exc.message}"
                ) from exc

            artifact_id = parsed["id"]
            if artifact_id in artifacts:
                raise CatalogValidationError(
                    f"Duplicate artifact ID '{artifact_id}' found in {rel_path}"
                )

            artifacts[artifact_id] = LoadedArtifact(
                artifact_id=artifact_id,
                version=parsed["version"],
                relative_path=rel_path,
                git_commit_hash=commit_hash,
                data=parsed,
            )

        return artifacts

    def load_tools(self) -> dict[str, LoadedArtifact]:
        return self._load_yaml_files("tools", self._tool_validator)

    def load_skills(self) -> dict[str, LoadedArtifact]:
        tools = self.load_tools()
        skills = self._load_yaml_files("skills", self._skill_validator)

        for skill in skills.values():
            for tool_id in skill.data.get("allowed_tools", []):
                if tool_id not in tools:
                    raise CatalogValidationError(
                        f"Skill '{skill.artifact_id}' references unknown tool '{tool_id}'."
                    )

        return skills

    def load_agents(self) -> dict[str, LoadedArtifact]:
        tools = self.load_tools()
        skills = self.load_skills()
        agents = self._load_yaml_files("agent-definitions", self._agent_validator)

        for agent in agents.values():
            agent_tools = set(agent.data.get("allowed_tools", []))
            for tool_id in agent_tools:
                if tool_id not in tools:
                    raise CatalogValidationError(
                        f"Agent '{agent.artifact_id}' references unknown tool '{tool_id}'."
                    )

            for skill_id in agent.data.get("skills", []):
                if skill_id not in skills:
                    raise CatalogValidationError(
                        f"Agent '{agent.artifact_id}' references unknown skill '{skill_id}'."
                    )
                skill_tools = set(skills[skill_id].data.get("allowed_tools", []))
                missing_tools = skill_tools - agent_tools
                if missing_tools:
                    raise CatalogValidationError(
                        f"Agent '{agent.artifact_id}' loads skill '{skill_id}' but lacks "
                        f"allowed_tools required by that skill: {sorted(missing_tools)}"
                    )

        return agents

    def load_knowledge(self) -> dict[str, LoadedArtifact]:
        """Load and validate knowledge base YAML files under knowledge-base/.

        Returns a dict mapping entry id -> LoadedArtifact.
        Raises CatalogValidationError on schema violations, duplicate IDs, or missing files.
        """
        knowledge_validator = self._load_validator("schemas/knowledge.schema.json")
        return self._load_yaml_files("knowledge-base", knowledge_validator)
