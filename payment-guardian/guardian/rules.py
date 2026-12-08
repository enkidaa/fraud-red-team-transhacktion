"""Hard rules the user sets (limits, agent mandate). They run before/alongside the ML score."""
from dataclasses import dataclass, field


@dataclass
class Policy:
    max_per_payment: float = 1000.0       # above -> block
    daily_limit: float = 1500.0           # above -> confirm
    agent_max_per_payment: float = 200.0  # the agent's mandate; above -> confirm
    agent_blocked_categories: frozenset = field(default_factory=lambda: frozenset({"crypto", "gift_cards"}))


def check_rules(payment: dict, spent_today: float, policy: Policy) -> list[tuple[str, str]]:
    """Returns (decision, reason) for every rule the payment breaks."""
    amount = payment["amount"]
    hits = []
    if amount > policy.max_per_payment:
        hits.append(("block", f"Above the {policy.max_per_payment:.0f}€ single-payment limit"))
    if spent_today + amount > policy.daily_limit:
        hits.append(("confirm", f"Over the {policy.daily_limit:.0f}€ daily limit"))
    if payment.get("is_agent"):
        if amount > policy.agent_max_per_payment:
            hits.append(("confirm", f"Above the agent's {policy.agent_max_per_payment:.0f}€ mandate"))
        if payment.get("merchant_category") in policy.agent_blocked_categories:
            hits.append(("confirm", f"Agent is not allowed to buy {payment['merchant_category']}"))
    return hits
