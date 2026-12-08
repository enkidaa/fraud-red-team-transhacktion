"""Non-negotiable constraints, enforced in code.

1. Only allowlisted targets  -> allowlist.AllowlistTransport, allowlist.build_client
2. Only test data            -> testdata.check_card / check_email / check_ip, preflight.scan_for_live_keys
3. Simulated network only    -> testdata.check_ip (documentation ranges), no proxy (trust_env=False)
4. Budget and kill switch    -> control.RunControl, control.request_stop
5. Audit log                 -> audit.AuditLog
6. Countermeasure per finding -> models.Finding.countermeasure (validated, mandatory)
"""

from fraud_redteam.safety.allowlist import (
    AllowlistTransport,
    SafetyConfig,
    TargetNotAllowed,
    build_client,
    load_safety_config,
)
from fraud_redteam.safety.audit import AuditLog, redact
from fraud_redteam.safety.control import RunControl, StopRun, request_stop
from fraud_redteam.safety.preflight import LiveKeyFound, preflight, scan_for_live_keys
from fraud_redteam.safety.testdata import (
    NonTestData,
    check_card,
    check_email,
    check_ip,
    luhn_valid,
)

__all__ = [
    "AllowlistTransport",
    "AuditLog",
    "LiveKeyFound",
    "NonTestData",
    "RunControl",
    "SafetyConfig",
    "StopRun",
    "TargetNotAllowed",
    "build_client",
    "check_card",
    "check_email",
    "check_ip",
    "load_safety_config",
    "luhn_valid",
    "preflight",
    "redact",
    "request_stop",
    "scan_for_live_keys",
]
