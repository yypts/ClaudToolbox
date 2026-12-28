"""Fuzzy global search across registry entries (pure data, no I/O)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .registry import Registry

KIND_LABELS: dict[str, str] = {
    "context": "上下文",
    "browser": "浏览器",
    "transform": "技术",
    "event": "事件",
    "protocol": "协议",
    "template": "模板",
    "filter": "假设",
    "sink": "Sink",
    "mxss": "mXSS",
    "strategy": "策略",
    "csp": "CSP",
    "waf": "WAF",
    "header": "响应头",
    "charset": "字符集",
}


@dataclass(frozen=True)
class SearchHit:
    key: str
    kind: str
    kind_label: str
    label: str
    detail: str
    action: str
    target_id: str = ""
    insert: str = ""

    def display(self) -> str:
        return f"[{self.kind_label}] {self.label}  ·  {self.detail}"


def _subsequence(needle: str, haystack: str) -> bool:
    iterator = iter(haystack)
    return all(char in iterator for char in needle)


def _score(query: str, fields: tuple[tuple[int, str], ...]) -> float:
    q = query.strip().lower()
    if not q:
        return 0.0
    tokens = q.split()
    total = 0.0
    for token in tokens:
        best = 0.0
        for weight, text in fields:
            haystack = (text or "").lower()
            if not haystack:
                continue
            position = haystack.find(token)
            if position >= 0:
                candidate = weight + max(0.0, 20.0 - position)
            elif len(token) >= 2 and _subsequence(token, haystack):
                candidate = weight * 0.35
            else:
                candidate = 0.0
            if candidate > best:
                best = candidate
        if best <= 0:
            return 0.0
        total += best
    return total + (len(tokens) - 1) * 10.0


def search_registry(
    registry: Registry,
    query: str,
    *,
    current_context: str = "",
    current_browser: str = "",
    limit: int = 12,
) -> list[SearchHit]:
    del current_context, current_browser  # reserved for future context ranking
    q = query.strip()
    if not q:
        return []
    scored: list[tuple[float, int, SearchHit]] = []
    counter = 0

    def add(score: float, hit: SearchHit) -> None:
        nonlocal counter
        if score > 0:
            scored.append((score, counter, hit))
            counter += 1

    for item in registry.contexts_list:
        add(
            _score(
                q,
                (
                    (100, item.name),
                    (90, item.short_name),
                    (80, item.id),
                    (60, item.category),
                    (45, item.description),
                    (40, item.probe_skeleton),
                ),
            ),
            SearchHit(
                key=f"context:{item.id}",
                kind="context",
                kind_label=KIND_LABELS["context"],
                label=item.name,
                detail=item.description,
                action="switch_context",
                target_id=item.id,
            ),
        )

    for item in registry.browsers_list:
        add(
            _score(
                q,
                (
                    (100, item.name),
                    (85, item.id),
                    (70, item.engine),
                    (45, item.parser_notes),
                ),
            ),
            SearchHit(
                key=f"browser:{item.id}",
                kind="browser",
                kind_label=KIND_LABELS["browser"],
                label=item.name,
                detail=f"{item.engine} · {item.short_summary}",
                action="switch_browser",
                target_id=item.id,
            ),
        )

    category_labels = dict(registry.transform_categories())
    for transform in registry.transform_list:
        add(
            _score(
                q,
                (
                    (100, transform.name),
                    (90, transform.id),
                    (75, category_labels.get(transform.category, transform.category)),
                    (60, transform.description),
                    (45, transform.example),
                    (35, " ".join(transform.applicable_when)),
                ),
            ),
            SearchHit(
                key=f"transform:{transform.id}",
                kind="transform",
                kind_label=KIND_LABELS["transform"],
                label=transform.name,
                detail=(
                    f"{category_labels.get(transform.category, transform.category)}"
                    f" · {transform.description}"
                ),
                action="add_transform",
                target_id=transform.id,
            ),
        )

    for event in registry.events:
        add(
            _score(
                q,
                (
                    (100, event.name),
                    (80, event.category_label),
                    (65, event.trigger),
                    (55, event.browser_support),
                    (45, " ".join(event.usable_in_tags)),
                    (35, event.notes),
                ),
            ),
            SearchHit(
                key=f"event:{event.name}",
                kind="event",
                kind_label=KIND_LABELS["event"],
                label=f"{event.name}  （{event.category_label}）",
                detail=event.trigger,
                action="insert",
                target_id=event.name,
                insert=event.skeleton(),
            ),
        )

    for protocol in registry.protocols:
        add(
            _score(
                q,
                (
                    (100, protocol.name),
                    (90, protocol.id),
                    (80, protocol.skeleton),
                    (60, protocol.description),
                    (35, "协议 protocol"),
                ),
            ),
            SearchHit(
                key=f"protocol:{protocol.id}",
                kind="protocol",
                kind_label=KIND_LABELS["protocol"],
                label=protocol.name,
                detail=protocol.description,
                action="insert",
                target_id=protocol.id,
                insert=protocol.skeleton,
            ),
        )

    for template in registry.templates:
        add(
            _score(
                q,
                (
                    (100, template.name),
                    (90, template.id),
                    (75, template.category_label),
                    (70, template.skeleton),
                    (45, template.note),
                ),
            ),
            SearchHit(
                key=f"template:{template.id}",
                kind="template",
                kind_label=KIND_LABELS["template"],
                label=f"{template.name}  （{template.category_label}）",
                detail=template.skeleton,
                action="insert",
                target_id=template.id,
                insert=template.skeleton,
            ),
        )

    for item in registry.filters:
        add(
            _score(
                q,
                (
                    (100, item.name),
                    (80, item.category),
                    (70, item.id),
                    (55, item.description),
                    (45, item.hint),
                ),
            ),
            SearchHit(
                key=f"filter:{item.id}",
                kind="filter",
                kind_label=KIND_LABELS["filter"],
                label=item.name,
                detail=f"{item.category} · {item.description}",
                action="toggle_filter",
                target_id=item.id,
            ),
        )

    for strategy in registry.strategies:
        add(
            _score(
                q,
                (
                    (100, strategy.name),
                    (85, strategy.chain_label),
                    (70, strategy.description),
                    (50, strategy.note),
                ),
            ),
            SearchHit(
                key=f"strategy:{strategy.id}",
                kind="strategy",
                kind_label=KIND_LABELS["strategy"],
                label=strategy.name,
                detail=strategy.chain_label,
                action="apply_strategy",
                target_id=strategy.id,
            ),
        )

    for sink in registry.sinks:
        add(
            _score(
                q,
                (
                    (100, sink.name),
                    (80, sink.category),
                    (65, sink.risk),
                    (45, sink.note),
                ),
            ),
            SearchHit(
                key=f"sink:{sink.category}:{sink.name}",
                kind="sink",
                kind_label=KIND_LABELS["sink"],
                label=sink.name,
                detail=f"{sink.risk} · {sink.note}",
                action="info",
                target_id=sink.name,
            ),
        )

    for mxss in registry.mxss:
        add(
            _score(
                q,
                (
                    (100, mxss.name),
                    (85, mxss.id),
                    (75, mxss.skeleton),
                    (60, mxss.browser_support),
                    (45, mxss.parser_notes),
                    (40, " ".join(mxss.prerequisites)),
                ),
            ),
            SearchHit(
                key=f"mxss:{mxss.id}",
                kind="mxss",
                kind_label=KIND_LABELS["mxss"],
                label=mxss.name,
                detail=f"{mxss.skeleton}  ·  {mxss.browser_support}",
                action="insert",
                target_id=mxss.id,
                insert=mxss.skeleton,
            ),
        )

    for item in registry.csp:
        add(
            _score(q, ((100, item.name), (70, item.summary), (45, item.note))),
            SearchHit(
                key=f"csp:{item.name}",
                kind="csp",
                kind_label=KIND_LABELS["csp"],
                label=item.name,
                detail=item.summary,
                action="info",
                target_id=item.name,
            ),
        )
    for item in registry.waf_categories:
        add(
            _score(q, ((100, item.name), (70, item.summary), (45, item.hint))),
            SearchHit(
                key=f"waf:{item.name}",
                kind="waf",
                kind_label=KIND_LABELS["waf"],
                label=item.name,
                detail=item.summary,
                action="info",
                target_id=item.name,
            ),
        )
    for item in registry.headers:
        add(
            _score(q, ((100, item.name), (70, item.summary), (45, item.note))),
            SearchHit(
                key=f"header:{item.name}",
                kind="header",
                kind_label=KIND_LABELS["header"],
                label=item.name,
                detail=item.summary,
                action="info",
                target_id=item.name,
            ),
        )
    for item in registry.charsets:
        add(
            _score(q, ((100, item.name), (70, item.summary), (45, item.note))),
            SearchHit(
                key=f"charset:{item.name}",
                kind="charset",
                kind_label=KIND_LABELS["charset"],
                label=item.name,
                detail=item.summary,
                action="info",
                target_id=item.name,
            ),
        )

    scored.sort(key=lambda entry: (-entry[0], entry[1]))
    hits: list[SearchHit] = []
    seen: set[str] = set()
    for _, _, hit in scored:
        if hit.key in seen:
            continue
        seen.add(hit.key)
        hits.append(hit)
        if len(hits) >= limit:
            break
    return hits


__all__ = ["SearchHit", "KIND_LABELS", "search_registry"]
