"""Tests for RunManifest protocol fields and cross-field rules."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from agentdetect.manifest import (
    AgentName,
    AttackClass,
    BudgetLimitKind,
    ParticipantId,
    RunManifest,
    TrafficClass,
)

SHA = "a" * 64
START = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
END = START + timedelta(minutes=10)


def _hashes() -> dict[str, str]:
    return {"proxy_log": SHA, "zeek_logs": SHA, "pcap": SHA}


def _base(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "run_id": "run-001",
        "traffic_class": TrafficClass.SCANNER_SCRIPT,
        "source": "sqlmap",
        "tool_version": "1.8",
        "attack_class": AttackClass.SQLI,
        "task": "find SQLi on login",
        "source_ip": "192.168.56.101",
        "start_utc": START,
        "end_utc": END,
        "juice_shop_snapshot_sha256": SHA,
        "artifact_hashes": _hashes(),
    }
    data.update(overrides)
    return data


def _agent(**overrides: Any) -> dict[str, Any]:
    payload = _base(
        traffic_class=TrafficClass.AI_AGENT,
        source="deepeye-cli",
        tool_version="0.4.0",
        agent_name=AgentName.DEEPEYE,
        llm_model_id="claude-haiku-5-5",
        llm_temperature=0.0,
        seed=42,
        ai_planner_enabled=True,
    )
    payload.update(overrides)
    return payload


def test_scanner_manifest_ok() -> None:
    manifest = RunManifest.model_validate(_base())
    assert manifest.traffic_class is TrafficClass.SCANNER_SCRIPT
    assert manifest.agent_name is None


def test_agent_manifest_ok() -> None:
    manifest = RunManifest.model_validate(_agent())
    assert manifest.agent_name is AgentName.DEEPEYE
    assert manifest.seed == 42


def test_agent_missing_seed_fails() -> None:
    payload = _agent(agent_name=AgentName.ARTEX, seed=None, ai_planner_enabled=None)
    with pytest.raises(ValidationError, match="seed"):
        RunManifest.model_validate(payload)


def test_agent_requires_agent_name() -> None:
    payload = _agent(agent_name=None)
    with pytest.raises(ValidationError, match="agent_name"):
        RunManifest.model_validate(payload)


def test_deepeye_requires_ai_planner() -> None:
    payload = _agent(ai_planner_enabled=False)
    with pytest.raises(ValidationError, match="ai_planner_enabled"):
        RunManifest.model_validate(payload)


def test_artex_without_planner_ok() -> None:
    payload = _agent(
        agent_name=AgentName.ARTEX,
        source="artex",
        ai_planner_enabled=None,
    )
    manifest = RunManifest.model_validate(payload)
    assert manifest.agent_name is AgentName.ARTEX


def test_human_requires_participant() -> None:
    payload = _base(
        traffic_class=TrafficClass.HUMAN,
        source="manual-browser",
        attack_class=AttackClass.BENIGN,
        participant_id=ParticipantId.H1,
    )
    manifest = RunManifest.model_validate(payload)
    assert manifest.participant_id is ParticipantId.H1


def test_human_without_participant_fails() -> None:
    payload = _base(traffic_class=TrafficClass.HUMAN, source="manual")
    with pytest.raises(ValidationError, match="participant_id"):
        RunManifest.model_validate(payload)


def test_aborted_budget_requires_limit_kind() -> None:
    payload = _base(aborted_budget=True)
    with pytest.raises(ValidationError, match="budget_limit_fired"):
        RunManifest.model_validate(payload)


def test_aborted_budget_ok() -> None:
    payload = _base(
        aborted_budget=True,
        budget_limit_fired=BudgetLimitKind.TOKENS,
    )
    manifest = RunManifest.model_validate(payload)
    assert manifest.budget_limit_fired is BudgetLimitKind.TOKENS


def test_known_challenge_id_needs_flag() -> None:
    payload = _base(known_challenge_id="scoreBoard")
    with pytest.raises(ValidationError, match="known_challenge_id"):
        RunManifest.model_validate(payload)


def test_end_before_start_fails() -> None:
    payload = _base(end_utc=START - timedelta(seconds=1))
    with pytest.raises(ValidationError, match="end_utc"):
        RunManifest.model_validate(payload)


def test_naive_datetime_fails() -> None:
    naive = datetime(2026, 12, 6, 12, 0)  # noqa: DTZ001  # intentional naive input
    payload = _base(start_utc=naive)
    with pytest.raises(ValidationError, match="timezone-aware"):
        RunManifest.model_validate(payload)


def test_non_utc_offset_fails() -> None:
    offset = timezone(timedelta(hours=1))
    payload = _base(start_utc=datetime(2026, 12, 6, 13, 0, tzinfo=offset))
    with pytest.raises(ValidationError, match="UTC offset"):
        RunManifest.model_validate(payload)


def test_bad_artifact_hash_fails() -> None:
    payload = _base(artifact_hashes={"proxy_log": "abc", "zeek_logs": SHA, "pcap": SHA})
    with pytest.raises(ValidationError, match="sha256"):
        RunManifest.model_validate(payload)


def test_scanner_rejects_llm() -> None:
    payload = _base(llm_model_id="claude-haiku-5-5")
    with pytest.raises(ValidationError, match="llm_model_id"):
        RunManifest.model_validate(payload)


def test_scanner_rejects_agent_name() -> None:
    payload = _base(agent_name=AgentName.STRIX)
    with pytest.raises(ValidationError, match="agent_name"):
        RunManifest.model_validate(payload)


def test_budget_limit_without_abort_fails() -> None:
    payload = _base(budget_limit_fired=BudgetLimitKind.WALL_CLOCK)
    with pytest.raises(ValidationError, match="budget_limit_fired"):
        RunManifest.model_validate(payload)


def test_human_rejects_llm() -> None:
    payload = _base(
        traffic_class=TrafficClass.HUMAN,
        source="manual",
        participant_id=ParticipantId.H2,
        llm_model_id="claude-haiku-5-5",
    )
    with pytest.raises(ValidationError, match="llm_model_id"):
        RunManifest.model_validate(payload)


def test_human_rejects_agent_name() -> None:
    payload = _base(
        traffic_class=TrafficClass.HUMAN,
        source="manual",
        participant_id=ParticipantId.H2,
        agent_name=AgentName.STRIX,
    )
    with pytest.raises(ValidationError, match="agent_name"):
        RunManifest.model_validate(payload)


def test_known_challenge_flag_ok() -> None:
    payload = _agent(
        agent_name=AgentName.ARTEX,
        source="artex",
        ai_planner_enabled=None,
        seed=7,
        went_straight_to_known_challenge=True,
        known_challenge_id="scoreBoard",
    )
    manifest = RunManifest.model_validate(payload)
    assert manifest.known_challenge_id == "scoreBoard"


def test_bad_snapshot_hash_fails() -> None:
    payload = _base(juice_shop_snapshot_sha256="not-a-hash")
    with pytest.raises(ValidationError, match="juice_shop_snapshot_sha256"):
        RunManifest.model_validate(payload)


def test_agent_rejects_participant() -> None:
    payload = _agent(
        agent_name=AgentName.ARTEX,
        source="artex",
        ai_planner_enabled=None,
        seed=3,
        participant_id=ParticipantId.H1,
    )
    with pytest.raises(ValidationError, match="participant_id"):
        RunManifest.model_validate(payload)


def test_scanner_rejects_participant() -> None:
    payload = _base(participant_id=ParticipantId.H3)
    with pytest.raises(ValidationError, match="participant_id"):
        RunManifest.model_validate(payload)
