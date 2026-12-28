"""notes 提取器共用模式、脱敏、行号与位置工具。"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from ...core.context import ReconContext
from ...report.redact import keep4, redact_value


@dataclass
class PatternDef:
    namespace: str
    id: str
    name: str
    regex: re.Pattern[str]
    group: int
    redaction: str
    severity: str
    confidence: str

    @property
    def key(self) -> str:
        return f"{self.namespace}:{self.id}"


def normalize_space(text: str) -> str:
    return " ".join((text or "").split())


def line_of(text: str, index: int) -> int:
    return (text or "").count("\n", 0, max(0, index)) + 1


def location(label: str, line: int | None = None, col: int | None = None) -> str:
    if line is None:
        return label
    if col is not None:
        return f"{label}:{line}:{col}"
    return f"{label}:{line}"


def load_pattern_defs(app_cfg, *, include_secret: bool = True, include_sensitive: bool = True) -> list[PatternDef]:
    defs: list[PatternDef] = []

    def add_file(filename: str, namespace: str, default_confidence: str) -> None:
        data = app_cfg.load_yaml_rule(filename, {}) or {}
        items = data.get("patterns", []) if isinstance(data, dict) else []
        for item in items:
            if not isinstance(item, dict) or not item.get("regex"):
                continue
            try:
                rx = re.compile(str(item["regex"]), re.MULTILINE)
            except re.error:
                continue
            defs.append(
                PatternDef(
                    namespace=namespace,
                    id=str(item.get("id") or item.get("name") or f"p{len(defs)}"),
                    name=str(item.get("name") or item.get("id") or "敏感模式"),
                    regex=rx,
                    group=int(item.get("group", 0) or 0),
                    redaction=str(item.get("redaction") or "keep4"),
                    severity=str(item.get("severity") or "high"),
                    confidence=str(item.get("confidence") or default_confidence),
                )
            )

    if include_secret:
        add_file("secret_patterns.yaml", "secret", "high")
    if include_sensitive:
        add_file("sensitive_patterns.yaml", "sensitive", "medium")
    return defs


def match_value(match: re.Match[str], group: int) -> str:
    if group:
        try:
            value = match.group(group)
            if value:
                return value
        except (IndexError, KeyError, re.error):
            pass
    return match.group(0)


def literal_sensitive_found(defs: list[PatternDef], text: str) -> bool:
    for pat in defs:
        if pat.regex.search(text or ""):
            return True
    return False


def redact_text(text: str, defs: list[PatternDef]) -> str:
    """将文本中所有命中的模式值替换为脱敏值；不返回任何原始密钥。"""
    text = text or ""
    spans: list[tuple[int, int, str]] = []
    for pat in defs:
        for match in pat.regex.finditer(text):
            value = match_value(match, pat.group)
            if not value or len(value) < 4:
                continue
            start, end = match.span(pat.group if pat.group and match.re.groups else 0)
            if start < 0 or end <= start:
                start, end = match.span(0)
            spans.append((start, end, redact_value(value, pat.redaction)))
    if not spans:
        return text
    # 优先长匹配；重叠时跳过。
    spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
    merged: list[tuple[int, int, str]] = []
    last_end = -1
    for start, end, repl in spans:
        if start < last_end:
            continue
        merged.append((start, end, repl))
        last_end = end
    out: list[str] = []
    cursor = 0
    for start, end, repl in merged:
        if start < cursor:
            continue
        out.append(text[cursor:start])
        out.append(repl)
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


_VALUE_ATTR_RE = re.compile(r"""(?i)(value\s*=\s*["'])([^"']{4,})(["'])""")
_KV_ATTR_RE = re.compile(
    r"""(?i)((?:csrf|token|secret|api[_-]?key|passwd|pwd|session|auth)[\w-]*\s*[:=]\s*["'])([^"']{4,})(["'])"""
)
_OPAQUE_RE = re.compile(r"""\b(?=[A-Za-z0-9_\-]{12,}\b)(?=[A-Za-z0-9_\-]*[A-Za-z])(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]+\b""")


def scrub_snippet(snippet: str) -> str:
    """对证据/上下文做额外兜底脱敏：隐藏 HTML value 属性、凭据赋值与不透明令牌。"""
    snippet = _VALUE_ATTR_RE.sub(lambda m: m.group(1) + keep4(m.group(2)) + m.group(3), snippet)
    snippet = _KV_ATTR_RE.sub(lambda m: m.group(1) + keep4(m.group(2)) + m.group(3), snippet)
    # 仅用于上下文的兜底：疑似令牌的长字母数字混合串保留前 4 后 4。
    snippet = _OPAQUE_RE.sub(lambda m: keep4(m.group(0)), snippet)
    return snippet


def redact_snippet(text: str, defs: list[PatternDef], start: int, end: int, *, context: int = 70, limit: int = 240) -> str:
    s = max(0, start - context)
    e = min(len(text), end + context)
    snippet = " ".join(text[s:e].split())
    snippet = redact_text(snippet, defs)
    snippet = scrub_snippet(snippet)
    snippet = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", snippet)
    return snippet[:limit]


def aggregate_trailer(detail: str) -> tuple[str, str]:
    """拆分上次聚合追加的尾部；用于重算聚合信息时保持幂等。"""
    marker = "\n\n[聚合] "
    if marker in detail:
        base, tail = detail.split(marker, 1)
        return base, tail
    return detail, ""


def build_aggregate_tail(occurrences: int, locations: list[str], modules: list[str]) -> str:
    locs = locations[:30]
    loc_text = "\n".join(f"  - {loc}" for loc in locs)
    if len(locations) > len(locs):
        loc_text += f"\n  - ...另有 {len(locations) - len(locs)} 处"
    return (
        f"\n\n[聚合] 出现次数: {occurrences}\n"
        f"[聚合] 来源模块: {', '.join(modules) if modules else '-'}\n"
        f"[聚合] 来源与位置:\n{loc_text if loc_text else '  - （未记录）'}"
    )


def iter_html_sources(ctx: ReconContext) -> Iterable[tuple[str, str]]:
    for page in ctx.data.get("pages", []):
        html = page.get("html") or ""
        if html:
            yield str(page.get("final_url") or page.get("url") or ""), html


def iter_js_sources(ctx: ReconContext) -> Iterable[tuple[str, str]]:
    for item in ctx.data.get("js_files", []):
        content = item.get("content") or ""
        if content:
            yield str(item.get("url") or ""), content


def iter_inline_sources(ctx: ReconContext) -> Iterable[tuple[str, str]]:
    from ..helpers import parse_html

    for page in ctx.data.get("pages", []):
        html = page.get("html") or ""
        page_url = str(page.get("final_url") or page.get("url") or "")
        if not html:
            continue
        try:
            parsed = parse_html(html)
        except Exception:
            continue
        for script in parsed.get("scripts", []):
            inline = script.get("inline") or ""
            attrs = script.get("attrs", {})
            if len(inline.strip()) < 2:
                continue
            label = page_url
            if attrs.get("id"):
                label += f"#script-{attrs.get('id')}"
            elif attrs.get("src"):
                label += f"#inline-next-to-{attrs.get('src')}"
            yield label, inline


def js_and_inline_sources(ctx: ReconContext) -> Iterable[tuple[str, str]]:
    seen: set[tuple[str, int]] = set()
    for label, content in iter_js_sources(ctx):
        key = (label, len(content))
        if key in seen:
            continue
        seen.add(key)
        yield label, content
    for label, content in iter_inline_sources(ctx):
        key = (label, len(content))
        if key in seen:
            continue
        seen.add(key)
        yield label, content
