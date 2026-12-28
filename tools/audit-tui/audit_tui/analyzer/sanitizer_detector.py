"""Sanitizer catalogue matching (name/expression based, context assisted)."""
from __future__ import annotations

import re

from ..core.model import CallSite, Sanitizer
from ..core.registry import RuleRegistry, SanitizerRule


class SanitizerDetector:
    def __init__(self, registry: RuleRegistry) -> None:
        self.registry = registry

    def rules_for(self, language: str) -> list[SanitizerRule]:
        return self.registry.sanitizers_for(language)

    def match_call(self, call: CallSite, language: str) -> list[SanitizerRule]:
        matched: list[SanitizerRule] = []
        for rule in self.rules_for(language):
            if any(
                re.search(pattern, call.expression) or re.search(pattern, call.callee_simple)
                for pattern in rule.patterns
            ):
                matched.append(rule)
        return matched

    def names_call(self, call: CallSite, language: str) -> list[str]:
        names: list[str] = []
        for rule in self.match_call(call, language):
            name = call.callee_simple or call.expression or rule.name
            if name and name not in names:
                names.append(name)
        return names

    def names_text(self, text: str, language: str) -> list[str]:
        names: list[str] = []
        for rule in self.rules_for(language):
            for pattern in rule.patterns:
                for match in re.finditer(pattern, text):
                    value = match.group(0).strip()
                    if value and value not in names:
                        names.append(value)
        return names

    def neutralizes(self, names: list[str], language: str) -> list[str]:
        categories: set[str] = set()
        for rule in self.rules_for(language):
            for pattern in rule.patterns:
                if any(re.search(pattern, name) for name in names):
                    categories.update(rule.neutralizes)
                    break
        return sorted(categories)

    @staticmethod
    def definition(registry: RuleRegistry) -> list[Sanitizer]:
        definitions: list[Sanitizer] = []
        for rule in registry.sanitizers:
            language = ",".join(rule.languages)
            if language in {"*", "all"}:
                language = "all"
            definitions.append(
                Sanitizer(
                    id=rule.id,
                    name=rule.name,
                    patterns=list(rule.patterns),
                    neutralizes=list(rule.neutralizes),
                    language=language,
                    confidence=rule.confidence,
                )
            )
        return definitions
