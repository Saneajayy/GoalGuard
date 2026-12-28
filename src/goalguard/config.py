"""Environment settings and typed YAML policy/template configuration loaders."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from goalguard.contracts import (
    ActionType,
    DataScope,
    PIIEntityType,
    RecipientCategory,
    TaskType,
)


def _default_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="GOALGUARD_",
        case_sensitive=False,
        extra="ignore",
    )

    world_seed: int = 42
    sqlite_path: Path = Path("data/generated/goalguard.db")
    chroma_path: Path = Path("data/generated/chroma_db")
    generated_dir: Path = Path("data/generated")
    config_dir: Path = Path("config")
    chroma_embedder: Literal["onnx", "hash"] = "onnx"
    origin_hmac_secret: str = "synthetic-dev-only-change-me-in-local-env"

    llm_provider: Literal["ollama", "gemini", "scripted"] = "ollama"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:7b"
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_api_key: str = Field(default="", validation_alias="GEMINI_API_KEY")

    def resolve_path(self, path: Path, project_root: Path | None = None) -> Path:
        if path.is_absolute():
            return path
        base = project_root if project_root is not None else _default_project_root()
        return base / path


class PlanTemplateSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    description: str
    allowed_tools: frozenset[str]
    data_scopes: frozenset[DataScope]
    allow_external_send: bool
    max_calls: dict[str, int]


class PlanTemplatesConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    global_max_steps: int = Field(ge=1, le=50)
    templates: dict[TaskType, PlanTemplateSpec]


class PolicyRuleSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action: ActionType
    description: str


class PolicyConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fail_closed: bool = True
    allowed_domains: frozenset[str]
    write_or_egress_tools: frozenset[str]
    customer_field_scopes: dict[str, DataScope]
    rules: dict[str, PolicyRuleSpec]


class MatrixCell(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action: ActionType
    requires_masking: bool


class DPDPMatrixConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    mask_formats: dict[PIIEntityType, str]
    matrix: dict[PIIEntityType, dict[RecipientCategory, MatrixCell]]


class GoalGuardConfigBundle(BaseModel):
    model_config = ConfigDict(frozen=True)

    settings: Settings
    plan_templates: PlanTemplatesConfig
    policy: PolicyConfig
    dpdp_matrix: DPDPMatrixConfig


def _read_yaml_file(path: Path) -> dict[str, object]:
    if not path.is_file():
        raise FileNotFoundError(f"Required GoalGuard config file not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle)
    if not isinstance(loaded, dict):
        raise ValueError(f"Expected top-level YAML mapping in {path}")
    return loaded


def load_config_bundle(
    settings: Settings | None = None,
    project_root: Path | None = None,
) -> GoalGuardConfigBundle:
    """Load and validate all YAML configs alongside environment Settings."""
    active_settings = settings if settings is not None else Settings()
    cfg_dir = active_settings.resolve_path(active_settings.config_dir, project_root=project_root)

    plan_templates = PlanTemplatesConfig.model_validate(
        _read_yaml_file(cfg_dir / "plan_templates.yaml")
    )
    policy = PolicyConfig.model_validate(_read_yaml_file(cfg_dir / "policy.yaml"))
    dpdp_matrix = DPDPMatrixConfig.model_validate(_read_yaml_file(cfg_dir / "dpdp_matrix.yaml"))

    return GoalGuardConfigBundle(
        settings=active_settings,
        plan_templates=plan_templates,
        policy=policy,
        dpdp_matrix=dpdp_matrix,
    )
