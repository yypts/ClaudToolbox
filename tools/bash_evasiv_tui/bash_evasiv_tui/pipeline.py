"""Sequential transformation pipeline with per-step trace preservation."""

from __future__ import annotations

from dataclasses import dataclass

from .obfuscators.base import ObfuscationError
from .registry import Registry


@dataclass(frozen=True)
class StepResult:
    index: int
    technique_id: str
    name: str
    before: str
    after: str
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass(frozen=True)
class PipelineResult:
    source: str
    chain: tuple[str, ...]
    steps: tuple[StepResult, ...]
    final: str
    error: str | None = None
    failed_index: int | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


class Pipeline:
    """Apply registered obfuscators in chain order.

    The pipeline never calls the generated command. It only stores strings.
    """

    def run(self, command: str, chain: list[str] | tuple[str, ...], registry: Registry) -> PipelineResult:
        source = command
        current = command
        steps: list[StepResult] = []
        error: str | None = None
        failed_index: int | None = None

        for index, technique_id in enumerate(chain):
            instance = registry.get(technique_id)
            if instance is None:
                error = f"第 {index + 1} 步失败：未知技术 {technique_id!r}。"
                failed_index = index
                steps.append(
                    StepResult(index, technique_id, technique_id, current, current, error)
                )
                break
            before = current
            try:
                after = instance.obfuscate(current)
            except ObfuscationError as exc:
                error = f"第 {index + 1} 步「{instance.name}」无法应用：{exc}"
                failed_index = index
                steps.append(StepResult(index, technique_id, instance.name, before, before, str(exc)))
                break
            except Exception as exc:  # defensive: a broken third-party technique must not kill the UI
                error = f"第 {index + 1} 步「{instance.name}」内部错误：{exc}"
                failed_index = index
                steps.append(StepResult(index, technique_id, instance.name, before, before, error))
                break
            steps.append(StepResult(index, technique_id, instance.name, before, after))
            current = after

        return PipelineResult(
            source=source,
            chain=tuple(chain),
            steps=tuple(steps),
            final=current,
            error=error,
            failed_index=failed_index,
        )

    def remove_step(self, result: PipelineResult, remove_index: int, registry: Registry) -> PipelineResult:
        """Remove a step and recompute only the suffix from that point onward."""
        if remove_index < 0 or remove_index >= len(result.chain):
            raise IndexError("要移除的技术步骤不存在")
        new_chain = result.chain[:remove_index] + result.chain[remove_index + 1 :]
        # If the prefix itself already failed, recompute the full chain to keep
        # the result consistent. Otherwise reuse the cached prefix verbatim.
        prefix = list(result.steps[:remove_index])
        if any(not step.ok for step in prefix):
            return self.run(result.source, new_chain, registry)
        current = prefix[-1].after if prefix else result.source
        steps: list[StepResult] = list(prefix)
        error: str | None = None
        failed_index: int | None = None
        for index, technique_id in enumerate(new_chain[remove_index:], start=remove_index):
            instance = registry.get(technique_id)
            if instance is None:
                error = f"第 {index + 1} 步失败：未知技术 {technique_id!r}。"
                failed_index = index
                steps.append(StepResult(index, technique_id, technique_id, current, current, error))
                break
            before = current
            try:
                after = instance.obfuscate(current)
            except ObfuscationError as exc:
                error = f"第 {index + 1} 步「{instance.name}」无法应用：{exc}"
                failed_index = index
                steps.append(StepResult(index, technique_id, instance.name, before, before, str(exc)))
                break
            except Exception as exc:
                error = f"第 {index + 1} 步「{instance.name}」内部错误：{exc}"
                failed_index = index
                steps.append(StepResult(index, technique_id, instance.name, before, before, error))
                break
            steps.append(StepResult(index, technique_id, instance.name, before, after))
            current = after
        return PipelineResult(
            source=result.source,
            chain=tuple(new_chain),
            steps=tuple(steps),
            final=current,
            error=error,
            failed_index=failed_index,
        )
