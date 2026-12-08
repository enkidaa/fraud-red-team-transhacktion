"""Big spender: a regular customer who occasionally makes a large purchase (e.g. Christmas gifts)."""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel

from fraud_redteam.agents.base import register_agent
from fraud_redteam.agents.benign.benign_regular import BenignRegularAgent, BenignRegularParams
from fraud_redteam.agents.scripted._common import FloatRange, Share


class BenignBigSpenderParams(BenignRegularParams):
    account_age_days: float = 700.0
    big_purchase_share: Share = 0.2
    big_amount_eur: FloatRange = (300.0, 1500.0)
    bank_transfer_share: Share = 0.2


@register_agent
class BenignBigSpenderAgent(BenignRegularAgent):
    type_name: ClassVar[str] = "benign_big_spender"
    is_fraud: ClassVar[bool] = False
    persona: ClassVar[str] = "long-standing customer making an occasional large purchase"
    strategy: ClassVar[str] = (
        "regular purchases like benign_regular, with a share of large orders (hundreds of euros) "
        "from the usual card, device and IP"
    )
    params_model: ClassVar[type[BaseModel]] = BenignBigSpenderParams

    def amount_minor(self) -> int:
        p: BenignBigSpenderParams = self.params  # type: ignore[assignment]
        if self.rng.random() < p.big_purchase_share:
            return self.eur(*p.big_amount_eur)
        return self.eur(*p.amount_range_eur)
