"""Deformation pipeline: ordered, transparent and recomputable."""

from __future__ import annotations

from .engines import TemplateEngine
from .models import PipelineResult, PipelineStep
from .registry import Registry


class Pipeline:
    """Apply registered transforms in the user's chosen order.

    Each step works on the previous step's output, and every intermediate
    result is retained for display.  Removing a step simply removes its id;
    the next ``run`` recomputes from the original input through that point.
    """

    def __init__(self, registry: Registry, transform_ids: tuple[str, ...] | list[str] = ()) -> None:
        self.registry = registry
        self.transform_ids: list[str] = []
        for transform_id in transform_ids:
            self.add(transform_id)

    def add(self, transform_id: str) -> bool:
        if transform_id in self.transform_ids:
            return False
        self.transform_ids.append(transform_id)
        return True

    def insert(self, index: int, transform_id: str) -> bool:
        if transform_id in self.transform_ids:
            return False
        self.transform_ids.insert(index, transform_id)
        return True

    def remove_at(self, index: int) -> str | None:
        if 0 <= index < len(self.transform_ids):
            return self.transform_ids.pop(index)
        return None

    def remove(self, transform_id: str) -> bool:
        if transform_id not in self.transform_ids:
            return False
        self.transform_ids.remove(transform_id)
        return True

    def set_chain(self, transform_ids: tuple[str, ...] | list[str]) -> None:
        self.transform_ids = []
        for transform_id in transform_ids:
            self.add(transform_id)

    def clear(self) -> None:
        self.transform_ids.clear()

    def copy(self) -> "Pipeline":
        return Pipeline(self.registry, tuple(self.transform_ids))

    def run(self, input_text: str, engine: TemplateEngine) -> PipelineResult:
        current = input_text
        steps: list[PipelineStep] = []
        warnings: list[str] = []
        for index, transform_id in enumerate(self.transform_ids):
            transform = self.registry.get_transform(transform_id)
            if transform is None:
                warnings.append(f"第 {index + 1} 步技术 '{transform_id}' 不存在，已跳过。")
                steps.append(
                    PipelineStep(
                        index=index,
                        transform_id=transform_id,
                        name="（未知技术）",
                        before=current,
                        after=current,
                        changed=False,
                        note="注册表中不存在该技术，可能来自已移除的自定义预设。",
                    )
                )
                continue
            after = transform.apply(current)
            changed = after != current
            note = "" if changed else "未发现该技术可处理的结构，内容保持不变。"
            if not changed and transform.example:
                note += f" 技术示例：{transform.example}"
            if not transform.matches_engine(engine):
                scope = "、".join(transform.engine_scope)
                extra = f"当前引擎 {engine.name} 不在声明范围（{scope}）内，语义可能不成立。"
                note = (note + " " + extra).strip()
            steps.append(
                PipelineStep(
                    index=index,
                    transform_id=transform.id,
                    name=transform.name,
                    before=current,
                    after=after,
                    changed=changed,
                    note=note,
                )
            )
            current = after
        return PipelineResult(input_text=input_text, final_text=current, steps=tuple(steps), warnings=tuple(warnings))


__all__ = ["Pipeline"]
