"""Cross-dialect syntax detection and adaptation.

Detection is driven by the SQL signature regexes stored on each Dialect
module.  The UI never needs to know that ``WAITFOR DELAY`` belongs to MSSQL or
that ``pg_sleep`` belongs to PostgreSQL.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import re

from ..function_presets import FunctionPreset
from ..placeholders import PLACEHOLDER_RE
from ..preset_store import repository
from .base import Dialect
from .registry import all_dialects

FEATURE_LABELS: dict[str, str] = {
    "version": "版本查询",
    "time_delay": "延时函数",
    "error_based": "报错注入",
}

_SIMPLE_FUNCTION_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class Replacement:
    start: int
    end: int
    text: str


@dataclass(frozen=True)
class CompatibilityIssue:
    feature: str
    feature_label: str
    source_dialect: str
    source_display: str
    matched: str
    message: str
    suggestion: str | None
    start: int
    end: int
    replacement: Replacement | None = None
    source_function: str | None = None

    def replacements(self) -> Replacement | None:
        return self.replacement


@dataclass(frozen=True)
class ConversionSuggestion:
    """A completion candidate derived from a foreign function prefix."""

    label: str
    insert: str
    detail: str
    source_dialect: str
    source_function: str


@lru_cache(maxsize=512)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


def _current_function_names(current: Dialect) -> set[str]:
    """Canonical names supported by the current dialect.

    Aliases are completion conveniences, not proof that the SQL function name
    is supported: PostgreSQL's STRING_AGG has a ``group_concat`` alias in the
    preset data, but typing ``GROUP_CONCAT(...)`` is still invalid there.
    """

    return {preset.name.casefold() for preset in current.functions()}


def _find_preset(current: Dialect, name: str) -> FunctionPreset | None:
    folded = name.strip().casefold()
    if not folded:
        return None
    for preset in current.functions():
        if folded in {item.casefold() for item in preset.match_names()}:
            return preset
    return None


def _current_supports(current: Dialect, feature: str, matched: str) -> bool:
    if any(
        _compiled(pattern).search(matched)
        for pattern in current.syntax_patterns(feature)
    ):
        return True
    # CAST/CONVERT are ordinary conversion functions in every dialect.  A
    # CAST(... AS int) that also happens to be usable for error-based
    # injection must not be rewritten just because the current dialect uses a
    # different dedicated error primitive.
    if feature == "error_based":
        leading = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", matched)
        if leading and leading.group(1).casefold() in _current_function_names(current):
            return True
    return False


def _extract_delay_seconds(matched: str) -> str:
    patterns = (
        r"SLEEP\s*\(\s*(\d+(?:\.\d+)?)",
        r"pg_sleep\s*\(\s*(\d+(?:\.\d+)?)",
        r"WAITFOR\s+DELAY\s+'0:0:(\d+(?:\.\d+)?)'",
        r"RECEIVE_MESSAGE\s*\(\s*'[^']*'\s*,\s*(\d+(?:\.\d+)?)",
        r"DBMS_LOCK\.SLEEP\s*\(\s*(\d+(?:\.\d+)?)",
    )
    for pattern in patterns:
        found = re.search(pattern, matched, re.IGNORECASE)
        if found:
            return found.group(1)
    # SQLite has no sleep; its heavy-query delay is calibrated so that
    # 50,000,000 blob bytes corresponds to the 5 second reference point.
    found = re.search(r"randomblob\s*\(\s*(\d+)\s*\)", matched, re.IGNORECASE)
    if found:
        seconds = int(found.group(1)) / 10_000_000
        text = f"{seconds:.3f}".rstrip("0").rstrip(".")
        return text or "5"
    # BENCHMARK's argument is an iteration count, not seconds.  A 5 second
    # replacement is a useful safe starting point for the user.
    return "5"


def _strip_outer_parentheses(value: str) -> str:
    value = value.strip()
    while value.startswith("(") and value.endswith(")"):
        depth = 0
        balanced = True
        for index, char in enumerate(value):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(value) - 1:
                    balanced = False
                    break
        if not balanced or depth != 0:
            break
        value = value[1:-1].strip()
    return value


def _version_replacement_text(current: Dialect, sql: str, start: int) -> str:
    """Oracle's version query is a SELECT fragment, not a scalar expression.

    In a select list ``banner FROM v$version`` is the natural replacement.
    Inside a function or comparison it must instead be a scalar subquery.
    """

    if current.name != "oracle":
        return current.version_expr()
    before = sql[:start]
    if re.search(r"\bSELECT\s*$", before, re.IGNORECASE):
        return current.version_expr()
    return f"(SELECT {current.version_expr()})"


def _build_feature_replacement(
    feature: str,
    current: Dialect,
    match: re.Match[str],
    sql: str,
) -> Replacement | None:
    matched = match.group(0)
    if feature == "version":
        return Replacement(
            match.start(),
            match.end(),
            _version_replacement_text(current, sql, match.start()),
        )
    if feature == "time_delay":
        seconds = _extract_delay_seconds(matched)
        return Replacement(match.start(), match.end(), current.time_delay(seconds))
    if feature == "error_based":
        payload = match.group(1) if match.lastindex else None
        if payload is None:
            return None
        payload = _strip_outer_parentheses(payload)
        if not payload:
            return None
        # The payload may itself contain foreign syntax, e.g. @@version in an
        # EXTRACTVALUE call.  Adapt it first so the rewritten wrapper remains
        # valid for the current dialect.
        nested_source = sql[match.start(1) : match.end(1)] if match.lastindex else payload
        nested = analyze(nested_source, current)
        adapted_payload = apply_replacements(nested_source, nested)
        adapted_payload = _strip_outer_parentheses(adapted_payload)
        if not adapted_payload:
            adapted_payload = payload
        return Replacement(
            match.start(),
            match.end(),
            current.error_expr(adapted_payload),
        )
    return None


def _feature_issue(
    *,
    feature: str,
    source: Dialect,
    current: Dialect,
    match: re.Match[str],
    replacement: Replacement | None,
) -> CompatibilityIssue:
    label = FEATURE_LABELS.get(feature, feature)
    matched = match.group(0)
    display_matched = matched
    if feature == "time_delay" and display_matched.rstrip().endswith("("):
        # The user is still typing the call; don't show a dangling "(" in the
        # human-readable explanation.
        display_matched = display_matched.rstrip()[:-1].rstrip()
    if replacement is not None:
        suggestion = replacement.text
        message = (
            f"当前方言 {current.display_name} 不支持 {source.display_name} 的{label}"
            f" {display_matched}；建议改用 {suggestion}"
        )
    else:
        suggestion = _suggest_for_feature(feature, current)
        message = (
            f"当前方言 {current.display_name} 不支持 {source.display_name} 的{label}"
            f" {display_matched}；建议改用 {suggestion}"
        )
    return CompatibilityIssue(
        feature=feature,
        feature_label=label,
        source_dialect=source.name,
        source_display=source.display_name,
        matched=matched,
        message=message,
        suggestion=suggestion,
        start=match.start(),
        end=match.end(),
        replacement=replacement,
    )


def _suggest_for_feature(feature: str, current: Dialect) -> str:
    if feature == "version":
        return current.version_expr()
    if feature == "time_delay":
        return current.time_delay(5)
    if feature == "error_based":
        return current.error_expr("{expr}")
    return "当前方言没有内置的等价写法"


def _is_quoted_literal(value: str) -> bool:
    value = value.strip()
    return len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"')


def _template_regex(template: str) -> tuple[re.Pattern[str], list[str]]:
    """Compile a preset template into a capture regex.

    Placeholders capture non-greedily; whitespace and commas in the template
    tolerate the usual SQL spacing variations.
    """

    parts: list[str] = ["^"]
    names: list[str] = []
    index = 0
    while index < len(template):
        match = PLACEHOLDER_RE.match(template, index)
        if match:
            parts.append(f"(?P<p{len(names)}>.*?)")
            names.append(match.group(1))
            index = match.end()
            continue
        char = template[index]
        if char.isspace():
            while index < len(template) and template[index].isspace():
                index += 1
            parts.append(r"\s*")
            continue
        if char == ",":
            parts.append(r"\s*,\s*")
            index += 1
            continue
        parts.append(re.escape(char))
        index += 1
    parts.append(r"\s*$")
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL), names


def _split_top_level(text: str) -> list[str]:
    """Split SQL argument text on top-level commas, respecting literals."""

    parts: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            if quote == "'":
                if char == "'":
                    if index + 1 < len(text) and text[index + 1] == "'":
                        index += 2
                        continue
                    quote = None
            else:
                if char == "\\" and quote == '"':
                    index += 2
                    continue
                if char == quote:
                    if index + 1 < len(text) and text[index + 1] == quote:
                        index += 2
                        continue
                    quote = None
        else:
            if char in ("'", '"', "`"):
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth = max(0, depth - 1)
            elif char == "," and depth == 0:
                parts.append(text[start:index].strip())
                start = index + 1
        index += 1
    tail = text[start:].strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _find_matching_paren(text: str, open_index: int) -> int | None:
    depth = 0
    quote: str | None = None
    index = open_index
    while index < len(text):
        char = text[index]
        if quote is not None:
            if quote == "'":
                if char == "'":
                    if index + 1 < len(text) and text[index + 1] == "'":
                        index += 2
                        continue
                    quote = None
            else:
                if char == "\\" and quote == '"':
                    index += 2
                    continue
                if char == quote:
                    if index + 1 < len(text) and text[index + 1] == quote:
                        index += 2
                        continue
                    quote = None
        else:
            if char in ("'", '"', "`"):
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return index
        index += 1
    return None


def _template_inner_arguments(template: str) -> str | None:
    """Return the contents of a function-call template's outer parentheses."""

    open_index = template.find("(")
    if open_index <= 0 or template[:open_index].strip() == "":
        return None
    close_index = _find_matching_paren(template, open_index)
    if close_index is None:
        return None
    return template[open_index + 1 : close_index]


def _extract_call_values(
    preset: FunctionPreset,
    call_text: str,
) -> dict[str, str] | None:
    """Extract placeholder values from a function call.

    Top-level arguments are split with a quote- and parenthesis-aware parser
    before each template argument is matched.  This is what keeps commas
    inside literals (``','``) from splitting an argument in half.
    """

    template_inner = _template_inner_arguments(preset.template)
    open_index = call_text.find("(")
    if template_inner is not None and open_index != -1:
        close_index = _find_matching_paren(call_text, open_index)
        if close_index is not None:
            call_inner = call_text[open_index + 1 : close_index]
            template_args = _split_top_level(template_inner)
            call_args = _split_top_level(call_inner)
            if template_inner.strip() == "" and call_inner.strip() == "":
                return {}
            if len(template_args) == len(call_args):
                values: dict[str, str] = {}
                for template_arg, call_arg in zip(template_args, call_args):
                    if not PLACEHOLDER_RE.search(template_arg):
                        continue
                    regex, names = _template_regex(template_arg)
                    found = regex.match(call_arg.strip())
                    if found is None:
                        break
                    values.update(
                        {
                            name: found.group(f"p{index}").strip()
                            for index, name in enumerate(names)
                        }
                    )
                else:
                    return values

    regex, names = _template_regex(preset.template)
    found = regex.match(call_text)
    if not found or not names:
        return None
    return {
        name: found.group(f"p{index}").strip()
        for index, name in enumerate(names)
    }


def _render_target_template(
    target: FunctionPreset,
    values: dict[str, str],
) -> str | None:
    target_names = [match.group(1) for match in PLACEHOLDER_RE.finditer(target.template)]
    target_name_set = set(target_names)
    # Every source placeholder must be consumed by the target.  Otherwise the
    # rewrite would silently drop or reinterpret an argument (for example
    # MySQL IF(a,b,c) -> Oracle DECODE needs extra EXPR/MATCH slots that IF
    # does not carry).  Extra target fields, such as LISTAGG's ORDER BY
    # placeholder when adapting GROUP_CONCAT, are left for the user to fill.
    if not set(values) <= target_name_set:
        return None
    if target_names and not values:
        return None
    filled = dict(values)
    for name in target_names:
        if name not in filled:
            continue
        value = filled[name]
        # A template such as STRING_AGG({expr}, '{sep}') owns the quotes.  If
        # the source argument already is a quoted literal, do not double them.
        if (
            f"'{chr(123)}{name}{chr(125)}'" in target.template
            and len(value) >= 2
            and value[0] == "'"
            and value[-1] == "'"
        ):
            filled[name] = value[1:-1]
    return PLACEHOLDER_RE.sub(
        lambda match: filled.get(match.group(1), match.group(0)),
        target.template,
    )


def _find_call_span(
    sql: str,
    match: re.Match[str],
) -> tuple[int, int] | None:
    """Return (start, end) spanning the whole function call."""

    open_index = sql.find("(", match.start(), match.end())
    if open_index == -1:
        return None
    depth = 0
    quote: str | None = None
    index = open_index
    while index < len(sql):
        char = sql[index]
        if quote is not None:
            if quote == "'":
                if char == "'":
                    if index + 1 < len(sql) and sql[index + 1] == "'":
                        index += 2
                        continue
                    quote = None
            else:  # double quote or backtick identifier
                if char == "\\" and quote == '"':
                    index += 2
                    continue
                if char == quote:
                    if index + 1 < len(sql) and sql[index + 1] == quote:
                        index += 2
                        continue
                    quote = None
        else:
            if char in ("'", '"', "`"):
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return match.start(), index + 1
        index += 1
    return None


def _adapt_call(
    sql: str,
    current: Dialect,
    source_preset: FunctionPreset,
    target_preset: FunctionPreset,
    match: re.Match[str],
) -> Replacement | None:
    """Rewrite a complete function call using both preset templates."""

    span = _find_call_span(sql, match)
    if span is None:
        return None
    call_text = sql[span[0] : span[1]]
    values = _extract_call_values(source_preset, call_text)
    if values is None:
        return None
    # Adapt nested expressions in argument positions as well.
    for name, value in list(values.items()):
        if _is_quoted_literal(value):
            continue
        nested = analyze(value, current)
        if nested:
            values[name] = apply_replacements(value, nested)
    rendered = _render_target_template(target_preset, values)
    if rendered is None:
        return None
    return Replacement(span[0], span[1], rendered)


def _function_issue(
    *,
    sql: str,
    source: Dialect,
    current: Dialect,
    preset: FunctionPreset,
    match: re.Match[str],
    target: str | None,
    target_preset: FunctionPreset | None,
) -> CompatibilityIssue:
    label = "函数"
    suggestion = target
    if target:
        message = (
            f"当前方言 {current.display_name} 不支持 {source.display_name} 函数"
            f" {preset.name}；建议改用 {target}"
        )
    else:
        message = (
            f"当前方言 {current.display_name} 未内置 {source.display_name} 函数"
            f" {preset.name} 的等价写法；请确认该函数是否受支持"
        )

    replacement: Replacement | None = None
    if target and target_preset is not None:
        replacement = _adapt_call(sql, current, preset, target_preset, match)
        if replacement is None:
            # Only a zero-argument bare-keyword target is safe without a full
            # template match, e.g. USER() -> CURRENT_USER.
            if (
                "(" not in target
                and "{" not in target_preset.template
                and re.fullmatch(
                    rf"{re.escape(preset.name)}\s*\(\s*\)",
                    match.group(0),
                    re.IGNORECASE,
                )
            ):
                replacement = Replacement(match.start(), match.end(), target)

    return CompatibilityIssue(
        feature="function",
        feature_label=label,
        source_dialect=source.name,
        source_display=source.display_name,
        matched=match.group(0),
        message=message,
        suggestion=suggestion,
        start=match.start(),
        end=match.end(),
        replacement=replacement,
        source_function=preset.name,
    )


def _overlaps(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < old_end and old_start < end for old_start, old_end in spans)


def analyze(sql: str, current: Dialect) -> list[CompatibilityIssue]:
    """Return compatibility issues in ``sql`` for the current dialect.

    The returned list is sorted by source position.  Issues with a
    ``replacement`` can be applied by :func:`apply_replacements`.
    """

    if not sql:
        return []

    repo = repository()

    # 1. Signature-driven differences.  Collect candidates first so a larger
    #    expression (e.g. an error-based wrapper containing a version query)
    #    wins over a smaller nested match.
    feature_candidates: list[CompatibilityIssue] = []
    seen_spans: set[tuple[int, int, str]] = set()
    for source in all_dialects():
        if source.name == current.name:
            continue
        for feature, patterns in source.SIGNATURES.items():
            for pattern in patterns:
                for match in _compiled(pattern).finditer(sql):
                    if match.start() == match.end():
                        continue
                    span_key = (match.start(), match.end(), feature)
                    if span_key in seen_spans:
                        continue
                    if _current_supports(current, feature, match.group(0)):
                        continue
                    replacement = _build_feature_replacement(
                        feature, current, match, sql
                    )
                    issue = _feature_issue(
                        feature=feature,
                        source=source,
                        current=current,
                        match=match,
                        replacement=replacement,
                    )
                    feature_candidates.append(issue)
                    seen_spans.add(span_key)

    issues: list[CompatibilityIssue] = []
    occupied: list[tuple[int, int]] = []
    for issue in sorted(
        feature_candidates,
        key=lambda item: (-(item.end - item.start), item.start, item.end),
    ):
        if _overlaps(issue.start, issue.end, occupied):
            continue
        issues.append(issue)
        occupied.append((issue.start, issue.end))

    # 2. Function-name differences, e.g. GROUP_CONCAT -> STRING_AGG.
    current_names = _current_function_names(current)
    candidates: list[tuple[CompatibilityIssue, tuple[int, int]]] = []
    seen_function_spans: set[tuple[int, int, str]] = set()
    for source in all_dialects():
        if source.name == current.name:
            continue
        for preset in repo.functions_for(source.name):
            if not _SIMPLE_FUNCTION_NAME.match(preset.name):
                continue
            call_pattern = re.compile(
                rf"\b{re.escape(preset.name)}\s*\(", re.IGNORECASE
            )
            for match in call_pattern.finditer(sql):
                if _overlaps(match.start(), match.end(), occupied):
                    continue
                if preset.name.casefold() in current_names:
                    continue
                span_key = (match.start(), match.end(), preset.name.casefold())
                if span_key in seen_function_spans:
                    continue
                target = preset.equivalent.get(current.name)
                if target is None:
                    target = current.equivalent_function(preset.name)
                target_preset = _find_preset(current, target) if target else None
                issue = _function_issue(
                    sql=sql,
                    source=source,
                    current=current,
                    preset=preset,
                    match=match,
                    target=target,
                    target_preset=target_preset,
                )
                cover = (
                    (issue.replacement.start, issue.replacement.end)
                    if issue.replacement is not None
                    else (issue.start, issue.end)
                )
                candidates.append((issue, cover))
                seen_function_spans.add(span_key)

    selected_function_spans: list[tuple[int, int]] = []
    for issue, cover in sorted(
        candidates,
        key=lambda pair: (-(pair[1][1] - pair[1][0]), pair[1][0], pair[1][1]),
    ):
        if _overlaps(cover[0], cover[1], occupied):
            continue
        if _overlaps(cover[0], cover[1], selected_function_spans):
            continue
        issues.append(issue)
        selected_function_spans.append(cover)

    issues.sort(key=lambda issue: (issue.start, issue.end))
    return issues


def apply_replacements(sql: str, issues: list[CompatibilityIssue]) -> str:
    """Apply every available issue replacement to ``sql``."""

    replacements: list[Replacement] = []
    for issue in issues:
        if issue.replacement is not None:
            replacements.append(issue.replacement)
    if not replacements:
        return sql
    # Keep the first replacement when spans overlap, then apply right-to-left.
    replacements.sort(key=lambda item: (item.start, item.end))
    chosen: list[Replacement] = []
    last_end = -1
    for replacement in replacements:
        if replacement.start < last_end:
            continue
        chosen.append(replacement)
        last_end = replacement.end
    result = sql
    for replacement in sorted(chosen, key=lambda item: item.start, reverse=True):
        result = result[: replacement.start] + replacement.text + result[replacement.end :]
    return result


def adapt_text(sql: str, current: Dialect) -> tuple[str, list[CompatibilityIssue]]:
    issues = analyze(sql, current)
    adapted = apply_replacements(sql, issues)
    return adapted, issues


def foreign_prefix_suggestions(
    prefix: str,
    current: Dialect,
) -> list[ConversionSuggestion]:
    """Suggest current-dialect equivalents for a typed foreign function prefix.

    These are completion candidates only when the current dialect does not
    itself have a matching function.  The inserted text is always valid
    current-dialect syntax from ``Dialect`` or a current ``FunctionPreset``.
    """

    token = prefix.strip()
    if len(token) < 2:
        return []
    folded = token.casefold()
    current_names = _current_function_names(current)
    suggestions: list[ConversionSuggestion] = []
    seen: set[str] = set()

    for source in all_dialects():
        if source.name == current.name:
            continue
        for preset in repository().functions_for(source.name):
            canonical = preset.name.casefold()
            if not canonical.startswith(folded):
                continue
            # Error-based helper names such as CONVERT_INT would otherwise
            # appear while typing an ordinary CONVERT.  Only offer those when
            # the full helper name has been typed.
            if preset.category == "error" and canonical != folded:
                continue
            if canonical in current_names:
                continue

            insert: str | None = None
            label: str | None = None
            detail: str | None = None

            if preset.category == "delay":
                insert = current.time_delay(5)
                label = insert
                detail = f"{source.display_name} {preset.name} 的 {current.display_name} 延时等价写法"
            elif preset.category == "error":
                target = preset.equivalent.get(current.name)
                target_preset = _find_preset(current, target) if target else None
                if target_preset is not None:
                    insert = target_preset.template
                    label = target_preset.name
                    detail = (
                        f"{source.display_name} {preset.name} → {current.display_name} "
                        f"{target_preset.name}（报错写法）"
                    )
            else:
                target = preset.equivalent.get(current.name)
                if target is None:
                    target = current.equivalent_function(preset.name)
                target_preset = _find_preset(current, target) if target else None
                if target_preset is not None:
                    insert = target_preset.template
                    label = target_preset.name
                    detail = (
                        f"{source.display_name} {preset.name} → {current.display_name} "
                        f"{target_preset.name}"
                    )

            if not insert or not label or not detail:
                continue
            key = f"{label}\x00{insert}"
            if key in seen:
                continue
            seen.add(key)
            suggestions.append(
                ConversionSuggestion(
                    label=label,
                    insert=insert,
                    detail=detail,
                    source_dialect=source.name,
                    source_function=preset.name,
                )
            )
            if len(suggestions) >= 4:
                return suggestions
    return suggestions


def issue_summary(issues: list[CompatibilityIssue]) -> str:
    """A compact status-bar summary."""

    if not issues:
        return "未检测到跨方言语法"
    if len(issues) == 1:
        return issues[0].message
    return f"检测到 {len(issues)} 处跨方言语法，按 Ctrl+R 一键适配"
