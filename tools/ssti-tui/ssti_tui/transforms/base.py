"""Transform plugin interface and factory.

A transform is a pure, local string-to-string rewrite.  It must never
evaluate, render or transmit its input.  All techniques are registered data
objects built from :class:`Transform` subclasses.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable, Iterable

from ..syntax import context_scope_matches, scope_matches


EncodingFunc = Callable[[str], str]


def _as_tuple(value: Iterable[str] | str | None) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value)


class Transform(ABC):
    """Base class for every deformation technique."""

    id: str = ""
    name: str = ""
    category: str = ""
    description: str = ""
    applicable_when: str = ""
    engine_scope: tuple[str, ...] = ("*",)
    context_scope: tuple[str, ...] = ("*",)
    requires: tuple[str, ...] = ()
    risk_note: str = ""
    example: str = ""
    source: str = "builtin"
    tags: tuple[str, ...] = ()

    @abstractmethod
    def apply(self, input: str) -> str:
        """Return the deformed variant of *input* without side effects."""

    def matches_engine(self, engine: Any) -> bool:
        return scope_matches(self.engine_scope, engine)

    def matches_context(self, context_id: str) -> bool:
        return context_scope_matches(self.context_scope, context_id)


def make_transform_class(
    class_name: str,
    *,
    tech_id: str,
    name: str,
    category: str,
    description: str,
    func: EncodingFunc,
    applicable_when: str = "输入包含该技术可识别的语法结构",
    engine_scope: Iterable[str] | str = ("*",),
    context_scope: Iterable[str] | str = ("*",),
    requires: Iterable[str] | str = (),
    risk_note: str = "变形后请在授权环境中核对引擎语义；不同解析器对转义与空白的容忍度不同。",
    example: str = "",
    tags: Iterable[str] | str = (),
    source: str = "builtin",
) -> type[Transform]:
    """Create a dedicated Transform subclass for one technique."""

    transitions = _as_tuple(engine_scope)
    contexts = _as_tuple(context_scope)
    reqs = _as_tuple(requires)
    tag_list = _as_tuple(tags)
    if not class_name or not class_name.isidentifier():
        class_name = "GeneratedTransform"
    if not tech_id:
        raise ValueError("transform id is required")

    def apply(self: Transform, input: str) -> str:  # noqa: A002 - interface name
        return func(input)

    namespace: dict[str, Any] = {
        "id": tech_id,
        "name": name,
        "category": category,
        "description": description,
        "applicable_when": applicable_when,
        "engine_scope": transitions,
        "context_scope": contexts,
        "requires": reqs,
        "risk_note": risk_note,
        "example": example,
        "tags": tag_list,
        "source": source,
        "__doc__": description,
        "apply": apply,
    }
    return type(class_name, (Transform,), namespace)


def tech(class_name: str, **kwargs: Any) -> Transform:
    """Instantiate a factory-made transform class."""

    return make_transform_class(class_name, **kwargs)()


__all__ = ["Transform", "make_transform_class", "tech"]
