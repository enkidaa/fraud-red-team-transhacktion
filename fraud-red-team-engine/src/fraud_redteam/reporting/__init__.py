"""Reporting: Report model assembly, Markdown / JSON / HTML output, run comparison."""

from fraud_redteam.reporting.builder import build_report, check_expectations, false_positive_groups
from fraud_redteam.reporting.compare import compare_reports, comparison_verdict
from fraud_redteam.reporting.render import load_report, write_comparison, write_report

__all__ = [
    "build_report",
    "check_expectations",
    "compare_reports",
    "comparison_verdict",
    "false_positive_groups",
    "load_report",
    "write_comparison",
    "write_report",
]
