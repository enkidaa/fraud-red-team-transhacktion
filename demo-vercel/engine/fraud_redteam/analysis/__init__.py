"""Analysis: engine metrics, findings with countermeasures, black-box rule inference."""

from fraud_redteam.analysis.findings import generate_findings, load_countermeasures
from fraud_redteam.analysis.inference import infer_rules
from fraud_redteam.analysis.io import agents_from_records, load_records
from fraud_redteam.analysis.metrics import compute_metrics, undetected_fraud_agents

__all__ = [
    "agents_from_records",
    "compute_metrics",
    "generate_findings",
    "infer_rules",
    "load_countermeasures",
    "load_records",
    "undetected_fraud_agents",
]
