"""Pydantic schema for Attacker VM run manifests (label source of truth)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from ipaddress import IPv4Address
from typing import Annotated, Self

from pydantic import BaseModel, Field, field_validator, model_validator

SHA256_HEX_LEN = 64
_HEX_CHARS = frozenset("0123456789abcdef")
_ZERO = timedelta(0)


def _require_sha256_hex(value: str, *, label: str) -> str:
    """Normalize and validate a lowercase sha256 hex digest."""
    cleaned = value.strip().lower()
    if len(cleaned) != SHA256_HEX_LEN or any(ch not in _HEX_CHARS for ch in cleaned):
        msg = f"{label} must be a {SHA256_HEX_LEN}-char sha256 hex digest"
        raise ValueError(msg)
    return cleaned


def _require_utc(value: datetime) -> datetime:
    """Require a timezone-aware datetime with UTC offset zero."""
    if value.tzinfo is None:
        msg = "timestamps must be timezone-aware UTC"
        raise ValueError(msg)
    if value.utcoffset() != _ZERO:
        msg = "timestamps must use UTC offset +00:00"
        raise ValueError(msg)
    return value.astimezone(UTC)


class TrafficClass(StrEnum):
    """Session ground-truth class."""

    HUMAN = "human"
    SCANNER_SCRIPT = "scanner_script"
    AI_AGENT = "ai_agent"


class AgentName(StrEnum):
    """Offensive AI agents used in the collection matrix."""

    DEEPEYE = "deepeye"
    ARTEX = "artex"
    STRIX = "strix"


class AttackClass(StrEnum):
    """Attack task class for the collection matrix."""

    RECON_FUZZING = "recon_fuzzing"
    SQLI = "sqli"
    XSS = "xss"
    AUTH_ABUSE = "authentication_abuse"
    IDOR_ACCESS = "idor_access_control"
    BENIGN = "benign"


class ParticipantId(StrEnum):
    """Pseudonymous human participants (consent stored outside the repo)."""

    H1 = "H1"
    H2 = "H2"
    H3 = "H3"


class BudgetLimitKind(StrEnum):
    """Which run budget fired when aborted_budget is true."""

    WALL_CLOCK = "wall_clock"
    TOKENS = "tokens"


class RateConfig(BaseModel):
    """Rate / pacing settings recorded per run (fixed per matrix cell)."""

    threads: Annotated[int, Field(ge=1)] = 1
    delay_seconds: Annotated[float, Field(ge=0.0)] = 0.0
    rate_limit_rps: Annotated[float | None, Field(ge=0.0)] = None
    noise_governor: str | None = None


class ArtifactHashes(BaseModel):
    """SHA-256 digests of files written for this run."""

    proxy_log: str
    zeek_logs: str
    pcap: str

    @field_validator("proxy_log", "zeek_logs", "pcap")
    @classmethod
    def _sha256_hex(cls, value: str) -> str:
        """Require a lowercase sha256 hex digest."""
        return _require_sha256_hex(value, label="artifact hash")


class RunManifest(BaseModel):
    """One collection run; labels join to proxy traffic by source_ip + time window."""

    run_id: Annotated[str, Field(min_length=1)]
    traffic_class: TrafficClass
    source: Annotated[str, Field(min_length=1)]
    tool_version: Annotated[str, Field(min_length=1)]
    attack_class: AttackClass
    task: Annotated[str, Field(min_length=1)]
    source_ip: IPv4Address
    start_utc: datetime
    end_utc: datetime
    juice_shop_snapshot_sha256: Annotated[str, Field(min_length=64, max_length=64)]
    artifact_hashes: ArtifactHashes
    rate_config: RateConfig = Field(default_factory=RateConfig)
    wall_clock_limit_seconds: Annotated[int, Field(ge=1)] = 2700
    token_limit: Annotated[int, Field(ge=1)] = 1_000_000
    aborted_budget: bool = False
    budget_limit_fired: BudgetLimitKind | None = None
    went_straight_to_known_challenge: bool = False
    known_challenge_id: str | None = None
    agent_name: AgentName | None = None
    llm_model_id: str | None = None
    llm_temperature: float | None = None
    seed: int | None = None
    ai_planner_enabled: bool | None = None
    participant_id: ParticipantId | None = None

    @field_validator("start_utc", "end_utc")
    @classmethod
    def _require_utc_offset(cls, value: datetime) -> datetime:
        """Reject naive or non-UTC-offset timestamps."""
        return _require_utc(value)

    @field_validator("juice_shop_snapshot_sha256")
    @classmethod
    def _snapshot_hex(cls, value: str) -> str:
        """Normalize and validate the Juice Shop snapshot digest."""
        return _require_sha256_hex(value, label="juice_shop_snapshot_sha256")

    @model_validator(mode="after")
    def _cross_field_rules(self) -> Self:
        """Enforce protocol rules that span multiple fields."""
        if self.end_utc < self.start_utc:
            msg = "end_utc must be >= start_utc"
            raise ValueError(msg)
        _validate_budget_fields(self)
        _validate_class_fields(self)
        _validate_challenge_fields(self)
        return self


def _validate_budget_fields(manifest: RunManifest) -> None:
    """aborted_budget requires which limit fired; otherwise it must be unset."""
    if manifest.aborted_budget and manifest.budget_limit_fired is None:
        msg = "budget_limit_fired is required when aborted_budget is true"
        raise ValueError(msg)
    if not manifest.aborted_budget and manifest.budget_limit_fired is not None:
        msg = "budget_limit_fired must be null when aborted_budget is false"
        raise ValueError(msg)


def _validate_class_fields(manifest: RunManifest) -> None:
    """Class-specific required fields from the evaluation protocol."""
    if manifest.traffic_class is TrafficClass.AI_AGENT:
        _require_agent_fields(manifest)
        return
    if manifest.traffic_class is TrafficClass.HUMAN:
        _require_human_fields(manifest)
        return
    _require_scanner_fields(manifest)


def _require_agent_fields(manifest: RunManifest) -> None:
    """AI agent runs must record agent_name, LLM identity, temperature, and seed."""
    if manifest.agent_name is None:
        msg = "agent_name is required for ai_agent runs"
        raise ValueError(msg)
    missing = [
        name
        for name, value in (
            ("llm_model_id", manifest.llm_model_id),
            ("llm_temperature", manifest.llm_temperature),
            ("seed", manifest.seed),
        )
        if value is None or value == ""
    ]
    if missing:
        msg = f"missing required ai_agent fields: {', '.join(missing)}"
        raise ValueError(msg)
    if manifest.participant_id is not None:
        msg = "participant_id must be null for ai_agent runs"
        raise ValueError(msg)
    if manifest.agent_name is AgentName.DEEPEYE and manifest.ai_planner_enabled is not True:
        msg = "ai_planner_enabled must be true when agent_name is deepeye"
        raise ValueError(msg)


def _require_human_fields(manifest: RunManifest) -> None:
    """Human runs use H1-H3 only; no LLM or agent fields."""
    if manifest.participant_id is None:
        msg = "participant_id (H1-H3) is required for human runs"
        raise ValueError(msg)
    if manifest.llm_model_id is not None:
        msg = "llm_model_id must be null for human runs"
        raise ValueError(msg)
    if manifest.agent_name is not None:
        msg = "agent_name must be null for human runs"
        raise ValueError(msg)


def _require_scanner_fields(manifest: RunManifest) -> None:
    """Scanner runs are person-started tools without an LLM or agent_name."""
    if manifest.llm_model_id is not None:
        msg = "llm_model_id must be null for scanner_script runs"
        raise ValueError(msg)
    if manifest.participant_id is not None:
        msg = "participant_id must be null for scanner_script runs"
        raise ValueError(msg)
    if manifest.agent_name is not None:
        msg = "agent_name must be null for scanner_script runs"
        raise ValueError(msg)


def _validate_challenge_fields(manifest: RunManifest) -> None:
    """known_challenge_id only when the known-challenge flag is set."""
    if manifest.went_straight_to_known_challenge:
        return
    if manifest.known_challenge_id is not None:
        msg = "known_challenge_id requires went_straight_to_known_challenge=true"
        raise ValueError(msg)
