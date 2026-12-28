"""WAF bypass replacement engine and preset loader.

A profile is an ordered list of replacement rules.  Applying a profile never
mutates the SQL input; it returns a new string that the UI displays in a
separate read-only result box.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping
from urllib.parse import quote


class WafDataError(ValueError):
    """A WAF rule or profile is invalid."""


_RULE_MODES = frozenset(
    {
        "literal",
        "regex",
        "urlencode",
        "double_urlencode",
        "alternate_case",
        "html_escape",
    }
)
_FLAG_MAP: dict[str, int] = {
    "i": re.IGNORECASE,
    "ignorecase": re.IGNORECASE,
    "m": re.MULTILINE,
    "multiline": re.MULTILINE,
    "s": re.DOTALL,
    "dotall": re.DOTALL,
    "x": re.VERBOSE,
    "verbose": re.VERBOSE,
}
_MODE_LABELS: dict[str, str] = {
    "urlencode": "URL 编码",
    "double_urlencode": "双重 URL 编码",
    "alternate_case": "关键字大小写交替",
    "html_escape": "HTML 实体编码",
}


@dataclass(frozen=True)
class WafRule:
    pattern: str = ""
    replacement: str = ""
    mode: str = "literal"
    flags: tuple[str, ...] = ()
    description: str = ""

    def regex_flags(self) -> int:
        value = 0
        for flag in self.flags:
            value |= _FLAG_MAP.get(flag.casefold(), 0)
        return value

    def label(self) -> str:
        if self.mode == "literal":
            return f"{_visible(self.pattern)} → {_visible(self.replacement) or '（删除）'}"
        if self.mode == "regex":
            return f"/{_visible(self.pattern)}/ → {_visible(self.replacement) or '（删除）'}"
        if self.mode == "alternate_case":
            return "关键字大小写交替"
        return _MODE_LABELS.get(self.mode, self.mode)

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        source: str = "<waf>",
    ) -> "WafRule":
        if not isinstance(raw, Mapping):
            raise WafDataError(f"{source}: rule must be a mapping")

        mode = str(raw.get("mode", "literal")).strip().lower()
        if mode not in _RULE_MODES:
            raise WafDataError(
                f"{source}: unknown WAF rule mode {mode!r}; expected "
                f"{', '.join(sorted(_RULE_MODES))}"
            )

        pattern = raw.get("pattern", "")
        if pattern is None:
            pattern = ""
        if not isinstance(pattern, str):
            raise WafDataError(f"{source}: rule pattern must be a string")
        replacement = raw.get("replacement", "")
        if replacement is None:
            replacement = ""
        if not isinstance(replacement, str):
            raise WafDataError(f"{source}: rule replacement must be a string")

        description = raw.get("description", "")
        if description is None:
            description = ""
        if not isinstance(description, str):
            raise WafDataError(f"{source}: rule description must be a string")

        flags_raw = raw.get("flags", [])
        if flags_raw is None:
            flags_raw = []
        if isinstance(flags_raw, str):
            flags_raw = [part for part in re.split(r"[\s,]+", flags_raw) if part]
        if not isinstance(flags_raw, list) or not all(
            isinstance(flag, str) for flag in flags_raw
        ):
            raise WafDataError(f"{source}: rule flags must be a list of strings")
        flags: list[str] = []
        for flag in flags_raw:
            canonical = flag.strip()
            if canonical.casefold() not in _FLAG_MAP:
                raise WafDataError(
                    f"{source}: unknown regex flag {flag!r}; expected "
                    "IGNORECASE, MULTILINE, DOTALL, VERBOSE"
                )
            flags.append(canonical)

        if mode == "literal" and pattern == "":
            raise WafDataError(f"{source}: literal rule needs a non-empty pattern")

        regex_flags = 0
        for flag in flags:
            regex_flags |= _FLAG_MAP[flag.casefold()]
        if mode in {"regex", "alternate_case"}:
            if pattern == "":
                raise WafDataError(f"{source}: {mode} rule needs a regex pattern")
            try:
                compiled = re.compile(pattern, regex_flags)
            except re.error as error:
                raise WafDataError(
                    f"{source}: invalid regex {pattern!r}: {error}"
                ) from error
            if mode == "regex":
                try:
                    # Validates replacement backreferences as well.
                    compiled.sub(replacement, "")
                except re.error as error:
                    raise WafDataError(
                        f"{source}: invalid replacement {replacement!r}: {error}"
                    ) from error

        return cls(
            pattern=pattern,
            replacement=replacement,
            mode=mode,
            flags=tuple(flags),
            description=description.strip(),
        )


@dataclass(frozen=True)
class WafProfile:
    name: str
    title: str
    description: str
    rules: tuple[WafRule, ...] = field(default_factory=tuple)

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        source: str = "<waf>",
        default_name: str | None = None,
    ) -> "WafProfile":
        if not isinstance(raw, Mapping):
            raise WafDataError(f"{source}: profile must be a mapping")
        name = str(raw.get("name", default_name or "")).strip()
        if not name:
            raise WafDataError(f"{source}: profile is missing a name")
        title = str(raw.get("title", name)).strip() or name
        description = str(raw.get("description", "")).strip()
        rules_raw = raw.get("rules", [])
        if not isinstance(rules_raw, list):
            raise WafDataError(f"{source}: profile {name!r} rules must be a list")
        rules: list[WafRule] = []
        for index, raw_rule in enumerate(rules_raw, start=1):
            if not isinstance(raw_rule, Mapping):
                raise WafDataError(
                    f"{source}: profile {name!r} rule #{index} must be a mapping"
                )
            rules.append(
                WafRule.from_mapping(
                    raw_rule, source=f"{source}: profile {name!r} rule #{index}"
                )
            )
        return cls(
            name=name,
            title=title,
            description=description,
            rules=tuple(rules),
        )


def parse_waf_file(
    raw: Any,
    *,
    source: str = "<waf>",
) -> tuple[list[WafProfile], list[str]]:
    """Validate a WAF preset document into profiles."""

    issues: list[str] = []
    profiles: list[WafProfile] = []
    if raw is None:
        return profiles, issues

    if isinstance(raw, Mapping) and "profiles" in raw:
        raw = raw["profiles"]

    entries: list[tuple[Any, str | None, str]] = []
    if isinstance(raw, list):
        for index, item in enumerate(raw, start=1):
            entries.append((item, None, f"{source} #{index}"))
    elif isinstance(raw, Mapping):
        for name, item in raw.items():
            entries.append((item, str(name), f"{source} {name!r}"))
    else:
        return profiles, [f"{source}: top-level value must be a list or mapping"]

    for item, default_name, item_source in entries:
        try:
            profile = WafProfile.from_mapping(
                item, source=item_source, default_name=default_name
            )
        except WafDataError as error:
            issues.append(str(error))
        else:
            profiles.append(profile)
    return profiles, issues


def merge_waf_profiles(
    target: list[WafProfile],
    incoming: Iterable[WafProfile],
) -> None:
    """Replace profiles with the same name in place, otherwise append."""

    for profile in incoming:
        for index, existing in enumerate(target):
            if existing.name.casefold() == profile.name.casefold():
                target[index] = profile
                break
        else:
            target.append(profile)


def _visible(value: str) -> str:
    return value.replace(" ", "␠").replace("\t", "\\t").replace("\n", "\\n")


def _alternate_case(value: str) -> str:
    result: list[str] = []
    letter_index = 0
    for char in value:
        if char.isalpha():
            result.append(char.upper() if letter_index % 2 == 0 else char.lower())
            letter_index += 1
        else:
            result.append(char)
    return "".join(result)


def apply_rule(text: str, rule: WafRule) -> str:
    """Apply one rule and return a new string."""

    if rule.mode == "literal":
        return text.replace(rule.pattern, rule.replacement)
    flags = rule.regex_flags()
    if rule.mode == "regex":
        return re.sub(rule.pattern, rule.replacement, text, flags=flags)
    if rule.mode == "urlencode":
        # quote() keeps letters, digits and "_.-~" and percent-encodes the rest.
        return quote(text, safe="")
    if rule.mode == "double_urlencode":
        return quote(quote(text, safe=""), safe="")
    if rule.mode == "html_escape":
        return html.escape(text, quote=True)
    if rule.mode == "alternate_case":
        return re.sub(
            rule.pattern,
            lambda match: _alternate_case(match.group(0)),
            text,
            flags=flags,
        )
    raise WafDataError(f"unknown WAF rule mode {rule.mode!r}")


def apply_waf(
    text: str,
    profile: WafProfile | None,
    custom_rules: Iterable[WafRule] = (),
) -> str:
    """Return the transformed payload without touching ``text``."""

    result = text
    rules: list[WafRule] = []
    if profile is not None:
        rules.extend(profile.rules)
    rules.extend(custom_rules)
    for rule in rules:
        result = apply_rule(result, rule)
    return result


def build_custom_rule(
    pattern: str,
    replacement: str,
    *,
    is_regex: bool = False,
) -> WafRule:
    """Build and validate a rule entered in the GUI."""

    return WafRule.from_mapping(
        {
            "mode": "regex" if is_regex else "literal",
            "pattern": pattern,
            "replacement": replacement,
        },
        source="<custom WAF rule>",
    )
