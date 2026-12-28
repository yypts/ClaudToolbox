"""Context adaptation and preview construction (no rendering or execution)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .browsers.base import BrowserProfile
from .contexts.base import ContextIssue, ContextProfile
from .params import ParamMode, apply_param_mode, get_param_mode
from .pipeline import PipelineResult, PipelineStep, run_pipeline
from .transforms.base import Transform


@dataclass(frozen=True)
class PayloadAdaptation:
    raw: str
    adapted: str
    issue: ContextIssue | None
    is_native: bool
    context_id: str
    context_name: str
    label: str


@dataclass(frozen=True)
class BuildResult:
    raw: str
    adapted: str
    issue: ContextIssue | None
    is_native: bool
    pipeline: PipelineResult
    preview: str
    param_mode: ParamMode
    param_name: str
    context: ContextProfile
    browser: BrowserProfile
    adapted_base: str

    @property
    def chain_names(self) -> list[str]:
        return self.pipeline.chain_names()

    def context_meta(self) -> str:
        prefix = f"上下文：{self.context.name}"
        if not self.raw:
            return (
                f"{prefix} · 探测骨架：{self.context.probe_skeleton}"
                + (f"  /  旧 IE: {self.context.probe_alt}" if self.context.probe_alt else "")
            )
        suffix = (
            self.context.escape_label
            if self.is_native
            else "已按上下文适配"
        )
        parts = [
            f"{prefix} · {suffix}",
            f"适配后 {len(self.adapted)} 字符",
            f"最终 {len(self.preview)} 字符",
        ]
        if self.param_mode.id != "raw":
            parts.append(f"参数形态：{self.param_mode.name}")
        if self.chain_names:
            parts.append("技术链：" + " → ".join(self.chain_names))
        else:
            parts.append("未叠加变形")
        return " · ".join(parts)


def adapt_payload(context: ContextProfile, raw: str) -> PayloadAdaptation:
    if not raw:
        return PayloadAdaptation(
            raw=raw,
            adapted="",
            issue=None,
            is_native=False,
            context_id=context.id,
            context_name=context.name,
            label=context.escape_label,
        )
    issue = context.compatibility_issue(raw)
    adapted = context.adapt(raw)
    is_native = context.is_native(raw)
    return PayloadAdaptation(
        raw=raw,
        adapted=adapted,
        issue=issue,
        is_native=is_native,
        context_id=context.id,
        context_name=context.name,
        label=context.escape_label,
    )


def build_result(
    *,
    context: ContextProfile,
    browser: BrowserProfile,
    raw: str,
    transforms: Sequence[Transform],
    param_mode_id: str = "raw",
    param_name: str = "q",
) -> BuildResult:
    param_mode = get_param_mode(param_mode_id)
    if not raw:
        pending_steps = tuple(
            PipelineStep(
                index=index,
                transform_id=transform.id,
                name=transform.name,
                category=transform.category,
                before="",
                after="",
            )
            for index, transform in enumerate(transforms)
        )
        empty_pipeline = PipelineResult(
            original="", final="", steps=pending_steps, errors=()
        )
        return BuildResult(
            raw=raw,
            adapted="",
            issue=None,
            is_native=False,
            pipeline=empty_pipeline,
            preview="",
            param_mode=param_mode,
            param_name=param_name,
            context=context,
            browser=browser,
            adapted_base="",
        )

    adaptation = adapt_payload(context, raw)
    pipeline = run_pipeline(adaptation.adapted, transforms)
    preview = apply_param_mode(param_mode.id, param_name, pipeline.final)
    return BuildResult(
        raw=raw,
        adapted=adaptation.adapted,
        issue=adaptation.issue,
        is_native=adaptation.is_native,
        pipeline=pipeline,
        preview=preview,
        param_mode=param_mode,
        param_name=param_name,
        context=context,
        browser=browser,
        adapted_base=adaptation.adapted,
    )


def browser_brief(browser: BrowserProfile, baseline: BrowserProfile | None) -> str:
    return browser.brief_difference(baseline)


__all__ = [
    "PayloadAdaptation",
    "BuildResult",
    "adapt_payload",
    "build_result",
    "browser_brief",
]
