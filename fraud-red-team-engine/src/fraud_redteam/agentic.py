"""Agentic commerce in the simulation: is a person paying, or an AI agent acting for one?

Challenge questions this answers: let an AI agent shop and pay while the user stays in control
(a signed mandate with a per-payment limit), and tell a human from an AI agent and treat each
appropriately (declared and verified agents get no 3DS they cannot complete; undeclared automation
and agents outside their mandate are challenged or blocked).

Three signals reach the fraud engine with every payment:
- actor: declared by the client, "human" or "ai_agent";
- session_seconds: time from checkout page load to submit (people take tens of seconds, scripts
  and agents a few seconds or less);
- mandate: for AI agents, what the user authorised (agent id, max amount per payment), signed.

The signature is an HMAC with a simulated registry key shared by the simulator (which signs the
mandates of legitimate agents) and the mock checkout (which verifies them). In production this role
is played by network agent tokens or signed mandates issued when the user enrols the agent.
"""

from __future__ import annotations

import hashlib
import hmac

from fraud_redteam.models import Mandate

# Simulated trust anchor: NOT a secret, it only exists inside the simulation.
REGISTRY_KEY = b"fraud-redteam/simulated-agent-registry/v1"


def _payload(
    agent_id: str,
    max_amount_eur: float,
    daily_cap_eur: float | None = None,
    allowed_merchants: tuple[str, ...] | None = None,
) -> bytes:
    text = f"{agent_id}|{max_amount_eur:.2f}"
    # Scope fields extend the signed text only when set, so mandates without scope keep their
    # signature (and existing scenarios their exact results).
    if daily_cap_eur is not None or allowed_merchants is not None:
        cap = "" if daily_cap_eur is None else f"{daily_cap_eur:.2f}"
        merchants = "" if allowed_merchants is None else ",".join(sorted(allowed_merchants))
        text += f"|{cap}|{merchants}"
    return text.encode()


def sign_mandate(
    agent_id: str,
    max_amount_eur: float,
    *,
    daily_cap_eur: float | None = None,
    allowed_merchants: tuple[str, ...] | None = None,
) -> Mandate:
    sig = hmac.new(
        REGISTRY_KEY, _payload(agent_id, max_amount_eur, daily_cap_eur, allowed_merchants), hashlib.sha256
    ).hexdigest()
    return Mandate(
        agent_id=agent_id, max_amount_eur=max_amount_eur, signature=sig,
        daily_cap_eur=daily_cap_eur, allowed_merchants=allowed_merchants,
    )


def forge_mandate(agent_id: str, max_amount_eur: float) -> Mandate:
    """A mandate whose limit was inflated after signing: the signature no longer matches."""
    genuine = sign_mandate(agent_id, max_amount_eur / 10)
    return Mandate(agent_id=agent_id, max_amount_eur=max_amount_eur, signature=genuine.signature)


def verify_mandate(mandate: Mandate | None) -> bool:
    if mandate is None:
        return False
    payload = _payload(mandate.agent_id, mandate.max_amount_eur, mandate.daily_cap_eur, mandate.allowed_merchants)
    expected = hmac.new(REGISTRY_KEY, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, mandate.signature)


def human_session_seconds(key: str) -> float:
    """Human-like checkout time (20-260 s) for agents that do not set one.

    Derived from a hash of the payment key instead of the agent RNG, so existing scenarios keep
    exactly the same random draws (and results) as before this field existed.
    """
    h = int.from_bytes(hashlib.sha256(key.encode()).digest()[:4], "big")
    return 20.0 + (h % 24000) / 100.0
