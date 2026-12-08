"""Resource factory: identities (Faker), cards, devices, documentation IPs, bank accounts.

All randomness comes from per-agent substreams, so changing one agent does not shift another.
IPs and PANs are allocated without replacement across the whole run.
"""

from __future__ import annotations

import hashlib
import ipaddress
import random

from faker import Faker

from fraud_redteam.models import (
    Address,
    AgentResources,
    BankAccount,
    Device,
    Identity,
    MerchantAccount,
    ResourceRequest,
    SimIP,
)
from fraud_redteam.safety.testdata import DOC_NETWORKS
from fraud_redteam.simulation.cards import make_card, sequential_cards
from fraud_redteam.simulation.rng import rng_hex, stable_int, substream

LOCALES = {"IT": "it_IT", "DE": "de_DE", "FR": "fr_FR", "ES": "es_ES", "GB": "en_GB", "US": "en_US", "BR": "pt_BR", "NL": "nl_NL"}
DEFAULT_COUNTRY_MIX = ["IT", "IT", "IT", "DE", "FR", "ES"]


class ResourceExhausted(RuntimeError):
    pass


class ResourceFactory:
    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.fp_key = hashlib.sha256(f"fingerprint:{seed}".encode()).digest()
        all_ips = [str(ip) for net in DOC_NETWORKS for ip in list(net.hosts())]
        random.Random(stable_int(seed, "ips")).shuffle(all_ips)
        self._free_ips = all_ips
        self._used_pans: set[str] = set()

    def _faker(self, country: str, rng: random.Random) -> Faker:
        fake = Faker(LOCALES.get(country, "en_US"))
        fake.seed_instance(rng.getrandbits(32))
        return fake

    def _identity(self, ref: str, country: str, rng: random.Random) -> Identity:
        fake = self._faker(country, rng)
        name = fake.name()
        user = "".join(ch for ch in name.lower() if ch.isascii() and ch.isalnum())[:16] or "user"
        return Identity(
            ref=ref,
            name=name,
            email=f"{user}.{rng_hex(rng, 6)}@example.com",
            country=country,
            address=Address(
                line1=fake.street_address().replace("\n", " "),
                city=fake.city(),
                postal_code=fake.postcode(),
                country=country,
            ),
        )

    def _ip(self, ref: str, country: str) -> SimIP:
        if not self._free_ips:
            raise ResourceExhausted("documentation IP ranges exhausted (768 addresses): reduce agents or IPs")
        ip = self._free_ips.pop()
        assert any(ipaddress.ip_address(ip) in n for n in DOC_NETWORKS)
        return SimIP(ref=ref, ip=ip, country=country)

    def build(self, agent_id: str, req: ResourceRequest) -> AgentResources:
        rng = substream(self.seed, agent_id, "resources")
        countries = req.identity_countries or [rng.choice(DEFAULT_COUNTRY_MIX)]
        identities = [self._identity(f"id_{i:03d}", countries[i % len(countries)], rng) for i in range(req.n_identities)]
        home = identities[0].country if identities else countries[0]

        if req.cards_sequential:
            cards = sequential_cards("card_", rng, self.fp_key, req.n_cards)
        else:
            card_countries = req.card_countries or [i.country for i in identities] or [home]
            cards = []
            for i in range(req.n_cards):
                for _ in range(50):
                    card = make_card(
                        f"card_{i:03d}", rng, self.fp_key,
                        country=card_countries[i % len(card_countries)],
                        live=True if req.cards_live_only else None,
                    )
                    if card.pan.get_secret_value() not in self._used_pans:
                        break
                cards.append(card)
        self._used_pans.update(c.pan.get_secret_value() for c in cards)

        devices = [Device(ref=f"dev_{i:03d}", device_id=f"dev-{rng_hex(rng, 12)}") for i in range(req.n_devices)]
        ip_countries = req.ip_countries or [home]
        ips = [self._ip(f"ip_{i:03d}", ip_countries[i % len(ip_countries)]) for i in range(req.n_ips)]
        banks = [
            BankAccount(
                ref=f"bank_{i:03d}",
                account_number=f"SIM{rng.randrange(10**10):010d}",
                country=identities[i % len(identities)].country if identities else home,
                holder_ref=identities[i % len(identities)].ref if identities else "id_000",
            )
            for i in range(req.n_bank_accounts)
        ]
        accounts = [
            MerchantAccount(ref=f"acct_{i:03d}", identity_ref=identities[i % len(identities)].ref, age_days=age)
            for i, age in enumerate(req.account_ages_days)
        ]
        return AgentResources(identities=identities, cards=cards, devices=devices, ips=ips, bank_accounts=banks, accounts=accounts)
