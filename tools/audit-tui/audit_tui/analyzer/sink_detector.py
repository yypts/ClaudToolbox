"""Dangerous-call detection with context constraints and literal downgrades."""
from __future__ import annotations

import re
from typing import Iterable

from ..core.model import CallSite, Sink
from ..core.registry import RuleRegistry, SinkRule
from ..parser.base import FileAnalysis

CONSTANT_WORDS = {"true", "false", "null", "none", "undefined", "nan", "inf", "True", "False", "None"}
OPERATORS = set(" \t\r\n()[]{},.:;?+-*/%&|^<>!~=")


def expression_profile(expression: str) -> tuple[bool, bool, bool]:
    """Return (is_static_constant, is_static_string, saw_value).

    This is deliberately a tiny expression scanner, not an evaluator.  It is
    used only to downgrade/avoid obvious literal sinks (eval("literal"),
    setTimeout("code")).  Strings and numbers are never executed.
    """

    text = (expression or "").strip()
    if not text:
        return False, False, False
    i = 0
    n = len(text)
    string_values = 0
    nonstring_values = 0
    saw_value = False

    def scan_quoted(start: int, quote: str, *, interpolated: bool) -> int:
        nonlocal string_values, saw_value
        j = start + 1
        while j < n:
            ch = text[j]
            if ch == "\\":
                j += 2
                continue
            if ch == quote:
                j += 1
                break
            if interpolated and ch == "{":
                # Conservative: any unescaped brace may interpolate a value.
                return -1
            j += 1
        if interpolated and "${" in text[start + 1 : j - 1]:
            return -1
        string_values += 1
        saw_value = True
        return j

    while i < n:
        ch = text[i]
        if ch in OPERATORS:
            i += 1
            continue
        # Python-style string prefixes (f/r/b/u) immediately before a quote.
        if ch in "rRbBuUfF" and i + 1 < n:
            pref = ""
            quote_at = -1
            if text[i + 1] in "'\"":
                pref = ch
                quote_at = i + 1
            elif i + 2 < n and text[i + 2] in "'\"" and text[i + 1] in "rRbB":
                pref = text[i : i + 2]
                quote_at = i + 2
            if quote_at >= 0:
                interpolated = "f" in pref.lower()
                end = scan_quoted(quote_at, text[quote_at], interpolated=interpolated)
                if end < 0:
                    return False, False, saw_value
                i = end
                continue
        if ch in "'\"`":
            interpolated = ch == "`"
            end = scan_quoted(i, ch, interpolated=interpolated)
            if end < 0:
                return False, False, saw_value
            # For JS template literals `${...}` was checked above by scanner.
            if ch == "`" and "${" in text[i + 1 : max(i + 1, end - 1)]:
                return False, False, saw_value
            i = end
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in ".xXabcdefABCDEF_"):
                j += 1
            nonstring_values += 1
            saw_value = True
            i = j
            continue
        if ch.isalpha() or ch in "_$":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            word = text[i:j]
            if word in CONSTANT_WORDS:
                nonstring_values += 1
                saw_value = True
                i = j
                continue
            # An identifier/member/call means the expression can depend on
            # runtime state.  Property names after a constant object are not
            # modelled, intentionally conservative.
            return False, False, saw_value
        return False, False, saw_value

    is_constant = saw_value and (
        string_values + nonstring_values > 0
    ) or saw_value == False and not text
    # The empty expression was handled above.  An identifier-free operator
    # sequence (e.g. "()") is constant but has no value; treat it as dynamic
    # for sink-downgrade purposes.
    return (True, nonstring_values == 0 and string_values > 0, saw_value) if saw_value else (False, False, False)


def _literal_string(expression: str) -> bool:
    is_constant, is_string, saw_value = expression_profile(expression)
    return is_constant and is_string and saw_value


def _looks_function_like(expression: str) -> bool:
    stripped = expression.strip()
    return (
        "=>" in stripped
        or stripped.startswith(("function", "async function", "class", "def ", "lambda "))
        or stripped.startswith(("lambda ", "(lambda"))
    )


class SinkDetector:
    def __init__(
        self,
        registry: RuleRegistry,
        analyses: dict[str, FileAnalysis],
        texts: dict[str, str] | None = None,
    ) -> None:
        self.registry = registry
        self.analyses = analyses
        self.texts = texts or {}

    def detect(self) -> list[Sink]:
        sinks: list[Sink] = []
        for file, analysis in self.analyses.items():
            language = analysis.file.language
            rules = self.registry.sinks_for(language)
            if not rules:
                continue
            for call in analysis.calls:
                for rule in rules:
                    sink = self._match_rule(rule, call, language)
                    if sink is not None:
                        sinks.append(sink)
            text = self.texts.get(file)
            if text is not None:
                sinks.extend(self._statement_sinks(analysis, text, language))
        # One category per call: keep the highest severity if two rules agree.
        by_key: dict[tuple[str, str], Sink] = {}
        for sink in sinks:
            key = (sink.call_id or f"{sink.file}:{sink.line}:{sink.name}", sink.category)
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = sink
            else:
                order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
                if order.get(sink.severity, 0) > order.get(existing.severity, 0):
                    by_key[key] = sink
        unique = sorted(
            by_key.values(),
            key=lambda sink: (sink.file, sink.line, sink.category, sink.name, sink.id),
        )
        for index, sink in enumerate(unique, start=1):
            sink.id = f"sink-{index:04d}"
        return unique

    # -------------------------------------------------------------- matching
    def _match_rule(
        self, rule: SinkRule, call: CallSite, language: str
    ) -> Sink | None:
        simple = call.callee_simple or call.expression.rsplit(".", 1)[-1]
        expression = call.expression or simple
        if rule.names and not any(re.search(pattern, simple) for pattern in rule.names):
            return None
        if rule.expressions and not any(re.search(pattern, expression) for pattern in rule.expressions):
            return None
        if not rule.names and not rule.expressions:
            return None
        if rule.modules and not self._modules_match(rule, call):
            return None
        if rule.receivers and not self._receiver_matches(rule, call):
            return None
        args = list(call.args)
        if rule.skip_if_first_arg_function and args and _looks_function_like(args[0]):
            return None
        if rule.first_arg_must_be_string:
            if not args or not _literal_string(args[0]):
                return None
        if rule.arg_patterns:
            joined = ", ".join(args)
            if not any(re.search(pattern, joined) for pattern in rule.arg_patterns):
                return None
        if rule.nonliteral_arg:
            if not args:
                return None
            is_constant, _is_string, _saw = expression_profile(args[0])
            if is_constant:
                return None
        severity = rule.severity
        if rule.literal_severity and args and all(
            expression_profile(arg)[0] for arg in args
        ):
            severity = rule.literal_severity
        notes = rule.notes
        if severity != rule.severity:
            notes = (notes + "；" if notes else "") + "参数字面量，严重度降级"
        if rule.origin != "builtin":
            notes = (notes + "；" if notes else "") + f"来自 {rule.origin} 规则"
        return Sink(
            id="",
            name=simple,
            category=rule.category,
            severity=severity,
            function=call.caller,
            file=call.file,
            line=call.line,
            call_expr=(call.expression + "(" + ", ".join(args) + ")")[:500],
            language=language,
            notes=notes,
            call_id=call.id,
        )

    def _modules_match(self, rule: SinkRule, call: CallSite) -> bool:
        candidates = self._module_candidates(call)
        return any(
            re.search(pattern, candidate)
            for pattern in rule.modules
            for candidate in candidates
        )

    @staticmethod
    def _module_candidates(call: CallSite) -> list[str]:
        candidates: list[str] = []
        if call.module_hint:
            candidates.append(call.module_hint)
        expression = call.expression or ""
        if call.receiver:
            candidates.append(call.receiver.lstrip("$"))
        for separator in ("->", "::", "."):
            if separator in expression:
                prefix = expression.rsplit(separator, 1)[0]
                candidates.append(prefix)
        # Unique non-empty candidates, longest first for anchored patterns.
        unique: list[str] = []
        for candidate in candidates:
            candidate = candidate.strip()
            if candidate and candidate not in unique:
                unique.append(candidate)
        return priority_sort(unique)

    @staticmethod
    def _receiver_matches(rule: SinkRule, call: CallSite) -> bool:
        candidates = [call.receiver.lstrip("$")] if call.receiver else []
        expression = call.expression or ""
        for separator in ("->", "::", "."):
            if separator in expression:
                candidates.append(expression.rsplit(separator, 1)[0])
        return any(
            re.search(pattern, candidate)
            for pattern in rule.receivers
            for candidate in candidates
        )


    # ----------------------------------------------------- non-call sinks
    def _statement_sinks(
        self, analysis: FileAnalysis, text: str, language: str
    ) -> list[Sink]:
        """DOM/output assignment sinks that are not represented by CallSite.

        These are intentionally line-oriented; alias/object-field type
        inference is out of scope, so the path builder treats the RHS as the
        sink argument and records the same false-positive caveats.
        """

        if language not in {"js", "ts", "php"}:
            return []
        owners = analysis.line_owner_map(analysis.file.lines)
        results: list[Sink] = []
        lines = text.splitlines()
        for line_no, line in enumerate(lines, start=1):
            owner = owners.get(line_no)
            if not owner:
                continue
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "/*", "*", "#")):
                continue
            if language in {"js", "ts"}:
                match = re.search(
                    r"\b(?P<name>innerHTML|outerHTML)\s*=(?!=)\s*(?P<expr>.+)$",
                    line,
                )
                kind = "xss"
                if match:
                    name = match.group("name")
                else:
                    match = re.search(
                        r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?P<expr>[^}]+)",
                        line,
                    )
                    if match:
                        name = "dangerouslySetInnerHTML"
                    else:
                        # Vue's v-html directive when it appears inside a
                        # JS/TS string/template (Vue SFC files themselves are
                        # not scanned; see README's coverage table).
                        match = re.search(
                            r"\bv-html\s*=\s*[\"'](?P<expr>[^\"']+)", line
                        )
                        if not match:
                            continue
                        name = "v-html"
                expression = match.group("expr").strip().rstrip(";").strip()
                if not expression:
                    continue
                results.append(
                    Sink(
                        id="",
                        name=name,
                        category=kind,
                        severity="high",
                        function=owner,
                        file=analysis.file.path,
                        line=line_no,
                        call_expr=stripped[:500],
                        language=analysis.file.language,
                        notes="DOM/JSX 属性赋值 sink（非函数调用）",
                        call_id="",
                        argument=expression[:1000],
                    )
                )
            else:  # PHP echo/print output sink
                match = re.match(r"^(?P<name>echo|print)\b(?P<expr>.*)$", stripped)
                if not match:
                    continue
                expression = match.group("expr").strip().rstrip(";").strip()
                if not expression:
                    continue
                if not re.search(r"\$[A-Za-z_]|->", expression):
                    continue
                results.append(
                    Sink(
                        id="",
                        name=match.group("name"),
                        category="xss",
                        severity="medium",
                        function=owner,
                        file=analysis.file.path,
                        line=line_no,
                        call_expr=stripped[:500],
                        language=analysis.file.language,
                        notes="PHP echo/print 输出 sink（非函数调用）",
                        call_id="",
                        argument=expression[:1000],
                    )
                )
        return results


def priority_sort(values: Iterable[str]) -> list[str]:
    return sorted(values, key=lambda item: (-len(item), item))
