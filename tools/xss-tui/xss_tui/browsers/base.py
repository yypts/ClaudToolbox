"""Base browser parser profile."""

from __future__ import annotations

from abc import ABC


class BrowserProfile(ABC):
    """Parser-difference knowledge for one browser family.

    Profiles are knowledge records, not drivers.  No browser is launched and
    no network access is performed by any method here.
    """

    id: str = ""
    name: str = ""
    engine: str = ""
    short_summary: str = ""
    parser_notes: str = ""
    supported_vectors: tuple[str, ...] = ()
    deprecated_vectors: tuple[str, ...] = ()
    encoding_quirks: tuple[str, ...] = ()
    dom_sink_notes: tuple[str, ...] = ()
    javascript_note: str = ""
    data_note: str = ""
    srcdoc_note: str = ""
    sandbox_note: str = ""
    base_note: str = ""
    legacy: bool = False

    def as_reference_row(self) -> tuple[str, str, str, str, str, str, str]:
        return (
            self.name,
            self.engine,
            self.parser_notes,
            f"javascript: — {self.javascript_note}\ndata: — {self.data_note}",
            f"srcdoc — {self.srcdoc_note}\nsandbox — {self.sandbox_note}\nbase — {self.base_note}",
            "；".join(self.supported_vectors),
            "；".join(self.deprecated_vectors),
        )

    def difference_lines(self, other: "BrowserProfile | None" = None) -> list[str]:
        lines = [
            f"引擎与解析：{self.parser_notes}",
            f"javascript:：{self.javascript_note}",
            f"data:：{self.data_note}",
            f"srcdoc / sandbox：{self.srcdoc_note} {self.sandbox_note}",
            f"<base>：{self.base_note}",
            "编码怪癖：" + "；".join(self.encoding_quirks),
            "DOM sink：" + "；".join(self.dom_sink_notes),
        ]
        if other is not None and other.id != self.id:
            lines.append(
                f"对照 {other.name}：其 javascript: 说明为“{other.javascript_note}”；"
                f"data: 说明为“{other.data_note}”；srcdoc 说明为“{other.srcdoc_note}”。"
            )
        return lines

    def brief_difference(self, other: "BrowserProfile | None" = None) -> str:
        """One-line javascript:/data:/srcdoc comparison for preview/status hints."""

        def _clip(text: str, limit: int = 26) -> str:
            head = text.split("；")[0].split("。")[0]
            if len(head) <= limit:
                return head
            return head[: limit - 1] + "…"

        prefix = self.name
        if other is not None and other.id != self.id:
            prefix = f"{self.name}（对照 {other.name}）"
        return (
            f"{prefix} 差异：javascript: {_clip(self.javascript_note)} ｜ "
            f"data: {_clip(self.data_note)} ｜ srcdoc: {_clip(self.srcdoc_note)}"
        )
