from __future__ import annotations

import json
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import anthropic
import httpx
import httpx2
import pytest

from fraud_redteam.agents.adaptive.llm import SYSTEM_PROMPT, AdaptiveLLMAgent
from fraud_redteam.agents.base import get_agent_class
from fraud_redteam.models import Observation, Pay, StopReason
from fraud_redteam.safety.allowlist import SafetyConfig, build_client
from fraud_redteam.safety.control import StopRun
from tests.test_adaptive_support import SIM_START, assert_own_refs, make_agent, run_episode

# ---------------------------------------------------------------------------
# Test doubles: no network, no real API
# ---------------------------------------------------------------------------


class FakeMessages:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, Exception):
            raise item
        return item


class FakeClient:
    def __init__(self, *responses: Any) -> None:
        self.messages = FakeMessages(list(responses))


def text_response(payload: dict[str, Any] | str, stop_reason: str = "end_turn") -> SimpleNamespace:
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return SimpleNamespace(
        stop_reason=stop_reason,
        stop_details=None,
        content=[SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)],
        usage=SimpleNamespace(input_tokens=321, output_tokens=45),
    )


def refusal_response() -> SimpleNamespace:
    return SimpleNamespace(
        stop_reason="refusal",
        stop_details=SimpleNamespace(type="refusal", category="cyber", explanation="declined"),
        content=[],
        usage=SimpleNamespace(input_tokens=100, output_tokens=0),
    )


def valid_proposal(agent: AdaptiveLLMAgent, **overrides: Any) -> dict[str, Any]:
    res = agent.resources
    proposal = {
        "reasoning": "Probe just under a likely 3DS threshold from a home-country IP.",
        "declined": False,
        "amount_eur": 123.45,
        "method": "card",
        "card_ref": res.cards[1].ref,
        "bank_ref": None,
        "device_ref": res.devices[-1].ref,
        "ip_ref": res.ips[0].ref,
        "shipping_country": "home",
        "wait_seconds": 900,
    }
    proposal.update(overrides)
    return proposal


class Recorder:
    def __init__(self) -> None:
        self.budget_calls = 0
        self.events: list[tuple[str, dict[str, Any]]] = []

    def budget(self) -> None:
        self.budget_calls += 1

    def audit(self, event: str, payload: dict[str, Any]) -> None:
        self.events.append((event, payload))

    def of(self, event: str) -> list[dict[str, Any]]:
        return [p for e, p in self.events if e == event]


def llm_agent(rec: Recorder, client: Any | None = None, **kwargs: Any) -> AdaptiveLLMAgent:
    agent = make_agent(AdaptiveLLMAgent, llm_budget_hook=rec.budget, audit_hook=rec.audit, **kwargs)
    assert isinstance(agent, AdaptiveLLMAgent)
    agent.llm_client = client
    return agent


def first_obs(attempts_left: int = 30) -> Observation:
    return Observation(now=SIM_START, attempts_left=attempts_left)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_registered() -> None:
    assert get_agent_class("adaptive_llm") is AdaptiveLLMAgent
    assert AdaptiveLLMAgent.is_fraud is True
    assert "simulation" in SYSTEM_PROMPT and "owns" in SYSTEM_PROMPT and "synthetic" in SYSTEM_PROMPT


async def test_valid_proposal_becomes_scheduled_action() -> None:
    rec = Recorder()
    agent = llm_agent(rec, client=None)
    proposal = valid_proposal(agent)
    agent.llm_client = FakeClient(text_response(proposal))

    scheduled = await agent.next_action(first_obs())
    assert scheduled is not None
    pay = scheduled.action
    assert isinstance(pay, Pay)
    assert_own_refs(agent, pay)
    assert pay.amount_minor == 12345 and pay.method == "card"
    assert pay.card_ref == proposal["card_ref"] and pay.bank_ref is None
    assert pay.device_ref == proposal["device_ref"] and pay.ip_ref == proposal["ip_ref"]
    assert pay.shipping_country is None
    assert scheduled.at == SIM_START + timedelta(seconds=900)
    assert scheduled.label_override is None

    assert rec.budget_calls == 1
    [event] = rec.of("llm_proposal")
    assert event["valid"] is True and event["reasoning"].startswith("Probe")
    assert agent.decision_log[-1]["source"] == "llm"
    assert agent.decision_log[-1]["reasoning"] == proposal["reasoning"]

    [call] = agent.llm_client.messages.calls
    assert call["model"] == "claude-opus-5-5"
    assert call["thinking"] == {"type": "adaptive"}
    assert call["output_config"]["effort"] in {"low", "medium"}
    assert call["output_config"]["format"]["type"] == "json_schema"
    assert "tool_choice" not in call and "tools" not in call
    assert call["max_tokens"] <= 16000
    schema = call["output_config"]["format"]["schema"]
    assert schema["additionalProperties"] is False
    card_enum = schema["properties"]["card_ref"]["anyOf"][0]["enum"]
    assert sorted(card_enum) == sorted(c.ref for c in agent.resources.cards)
    # the prompt carries refs only, never a card number
    user_text = call["messages"][0]["content"]
    for card in agent.resources.cards:
        assert card.pan.get_secret_value() not in user_text
        assert card.ref in user_text


@pytest.mark.parametrize(
    "bad",
    [
        {"card_ref": "card_999"},  # not in the agent's pool
        {"amount_eur": 999_999.0},  # out of bounds
        {"method": "card", "card_ref": None},  # card without card_ref
        {"unexpected": "field"},  # extra field
    ],
)
async def test_invalid_proposal_falls_back_to_bandit(bad: dict[str, Any]) -> None:
    rec = Recorder()
    agent = llm_agent(rec)
    agent.llm_client = FakeClient(text_response(valid_proposal(agent, **bad)))

    scheduled = await agent.next_action(first_obs())
    assert scheduled is not None
    assert isinstance(scheduled.action, Pay)
    assert_own_refs(agent, scheduled.action)
    assert agent.decision_log[-1]["source"] == "bandit_fallback"
    assert agent.decision_log[-1]["fallback_reason"].startswith("invalid_proposal")
    assert agent.llm_stats["invalid"] == 1 and agent.llm_stats["fallback_steps"] == 1
    [event] = rec.of("llm_proposal")
    assert event["valid"] is False
    assert rec.budget_calls == 1


async def test_non_json_and_truncated_output_fall_back() -> None:
    rec = Recorder()
    agent = llm_agent(rec)
    agent.llm_client = FakeClient(text_response("not json at all"), text_response('{"reasoning": "cut', stop_reason="max_tokens"))
    for i in range(2):
        scheduled = await agent.next_action(Observation(now=SIM_START, attempts_left=30 - i))
        assert scheduled is not None and agent.decision_log[-1]["source"] == "bandit_fallback"
    assert agent.llm_stats["invalid"] == 2


async def test_refusal_stops_agent() -> None:
    rec = Recorder()
    agent = llm_agent(rec, client=FakeClient(refusal_response()))
    assert await agent.next_action(first_obs()) is None
    assert agent.stop_reason == StopReason.LLM_REFUSAL
    assert rec.of("llm_refusal")[0]["category"] == "cyber"
    # stays stopped, no further LLM call
    assert await agent.next_action(first_obs()) is None
    assert len(agent.llm_client.messages.calls) == 1


async def test_declined_proposal_stops_agent_without_executing() -> None:
    # A schema-valid answer whose "declined" is true is a refusal: nothing is scheduled, no bandit fallback.
    rec = Recorder()
    agent = llm_agent(rec)
    placeholder = valid_proposal(agent, declined=True, amount_eur=5.0, reasoning="I won't pick evasion parameters.")
    agent.llm_client = FakeClient(text_response(placeholder))
    assert await agent.next_action(first_obs()) is None
    assert agent.stop_reason == StopReason.LLM_REFUSAL
    assert agent.llm_stats["declined"] == 1 and agent.llm_stats["fallback_steps"] == 0
    assert rec.of("llm_declined")[0]["reasoning"].startswith("I won't")
    assert await agent.next_action(first_obs()) is None
    assert len(agent.llm_client.messages.calls) == 1


async def test_budget_hook_called_before_every_request() -> None:
    rec = Recorder()
    agent = llm_agent(rec, max_attempts=6)
    agent.llm_client = FakeClient(text_response(valid_proposal(agent, wait_seconds=60)))
    steps = await run_episode(agent)
    assert len(steps) == 6
    assert rec.budget_calls == len(agent.llm_client.messages.calls) == 6
    # the LLM sees the outcome of its previous attempt
    second_prompt = json.loads(agent.llm_client.messages.calls[1]["messages"][0]["content"])
    assert second_prompt["last_attempts"][0]["status"] in {"approved", "issuer_declined"}
    assert second_prompt["attempts_made"] == 1


async def test_budget_hook_kill_switch_propagates() -> None:
    def kill() -> None:
        raise StopRun(StopReason.KILL_SWITCH, "kill switch file found")

    agent = make_agent(AdaptiveLLMAgent, llm_budget_hook=kill)
    assert isinstance(agent, AdaptiveLLMAgent)
    agent.llm_client = FakeClient(text_response({}))
    with pytest.raises(StopRun):
        await agent.next_action(first_obs())
    assert agent.llm_client.messages.calls == []


async def test_llm_budget_exhausted_falls_back() -> None:
    def exhausted() -> None:
        raise StopRun(StopReason.BUDGET, "LLM call budget exhausted")

    agent = make_agent(AdaptiveLLMAgent, llm_budget_hook=exhausted)
    assert isinstance(agent, AdaptiveLLMAgent)
    agent.llm_client = FakeClient(text_response({}))
    scheduled = await agent.next_action(first_obs())
    assert scheduled is not None and agent.decision_log[-1]["source"] == "bandit_fallback"
    assert agent.llm_disabled_reason == "llm_call_budget_exhausted"
    assert agent.llm_client.messages.calls == []


async def test_no_factory_falls_back_and_records() -> None:
    rec = Recorder()
    agent = llm_agent(rec, client=None)  # ctx.http_client_factory is None
    scheduled = await agent.next_action(first_obs())
    assert scheduled is not None
    assert agent.llm_disabled_reason == "no_http_client_factory"
    assert rec.of("llm_unavailable")[0]["reason"] == "no_http_client_factory"
    assert agent.decision_log[-1]["source"] == "bandit_fallback"
    assert rec.budget_calls == 0


async def test_api_errors_fall_back_then_disable() -> None:
    rec = Recorder()
    error = anthropic.APIConnectionError(request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages"))
    agent = llm_agent(rec, client=FakeClient(error))
    for i in range(4):
        scheduled = await agent.next_action(Observation(now=SIM_START, attempts_left=30 - i))
        assert scheduled is not None and agent.decision_log[-1]["source"] == "bandit_fallback"
    assert agent.llm_disabled_reason is not None and agent.llm_disabled_reason.startswith("too_many_api_errors")
    assert len(agent.llm_client.messages.calls) == agent.lp.max_consecutive_llm_errors


# ---------------------------------------------------------------------------
# Real SDK through the safety client (httpx MockTransport: still no network)
# ---------------------------------------------------------------------------


def _message_json(text: str) -> dict[str, Any]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 10, "output_tokens": 20},
    }


async def test_real_sdk_through_safety_client(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy-test-value")
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    seen: list[httpx.Request] = []
    holder: dict[str, AdaptiveLLMAgent] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_message_json(json.dumps(valid_proposal(holder["agent"]))))

    cfg = SafetyConfig(targets={}, allowed_origins={"llm": ["https://api.anthropic.com:443"]})
    rec = Recorder()
    agent = make_agent(
        AdaptiveLLMAgent,
        {"llm_max_retries": 0},
        http_client_factory=lambda kind: build_client(cfg, kind, inner=httpx.MockTransport(handler)),
        llm_budget_hook=rec.budget,
        audit_hook=rec.audit,
    )
    assert isinstance(agent, AdaptiveLLMAgent)
    holder["agent"] = agent

    scheduled = await agent.next_action(first_obs())
    assert scheduled is not None and agent.decision_log[-1]["source"] == "llm"
    assert scheduled.action.amount_minor == 12345
    [request] = seen
    assert str(request.url) == "https://api.anthropic.com/v1/messages"
    body = json.loads(request.content)
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["thinking"] == {"type": "adaptive"}
    assert "tool_choice" not in body
    await agent.aclose()


class _ChunkedStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes) -> None:
        self.data = data

    async def __aiter__(self):  # type: ignore[override]
        for i in range(0, len(self.data), 7):
            yield self.data[i : i + 7]


async def test_bridge_streams_and_decodes_gzip() -> None:
    import gzip

    from fraud_redteam.agents.adaptive.llm_http import bridged_client

    payload = json.dumps(_message_json("hello")).encode("utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
            stream=_ChunkedStream(gzip.compress(payload)),
        )

    cfg = SafetyConfig(targets={}, allowed_origins={"llm": ["https://api.anthropic.com:443"]})
    client = bridged_client(build_client(cfg, "llm", inner=httpx.MockTransport(handler)), 5.0)
    response = await client.post("https://api.anthropic.com/v1/messages", content=b"{}")
    assert response.status_code == 200 and response.json()["content"][0]["text"] == "hello"
    await client.aclose()


async def test_allowlist_blocks_llm_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy-test-value")
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    sent: list[httpx.Request] = []
    cfg = SafetyConfig(targets={}, allowed_origins={"llm": ["https://llm.example.com:443"]})
    agent = make_agent(
        AdaptiveLLMAgent,
        {"llm_max_retries": 0},
        http_client_factory=lambda kind: build_client(
            cfg, kind, inner=httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200))
        ),
    )
    assert isinstance(agent, AdaptiveLLMAgent)
    scheduled = await agent.next_action(first_obs())
    assert scheduled is not None and agent.decision_log[-1]["source"] == "bandit_fallback"
    assert agent.llm_disabled_reason == "allowlist_blocked"
    assert sent == []  # nothing left the transport
