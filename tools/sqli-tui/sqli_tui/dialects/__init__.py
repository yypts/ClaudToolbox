"""Database dialect abstraction layer."""

from .adapter import (
    CompatibilityIssue,
    ConversionSuggestion,
    Replacement,
    adapt_text,
    analyze,
    apply_replacements,
    foreign_prefix_suggestions,
    issue_summary,
)
from .base import Dialect, ReferenceDimension
from .registry import all_dialects, canonical_name, get_dialect

__all__ = [
    "CompatibilityIssue",
    "ConversionSuggestion",
    "Dialect",
    "Replacement",
    "ReferenceDimension",
    "adapt_text",
    "all_dialects",
    "analyze",
    "apply_replacements",
    "canonical_name",
    "foreign_prefix_suggestions",
    "get_dialect",
    "issue_summary",
]
