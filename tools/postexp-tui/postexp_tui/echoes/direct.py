"""Direct and no-echo presets."""
from ..factories import echo
from ..models import EchoPreset


def get_echoes() -> list[EchoPreset]:
    return [
        echo(
            "echo-direct", "直接回显", "direct", "{CMD}",
            category="回显骨架 · 直接回显",
            description="直接在响应中观察命令输出；依赖服务/应用本身具备回显能力。",
            injection_use="最直接的回显方式；不追加额外包络。",
            prerequisites=["服务或应用能将输出回显到用户可观察的响应"],
            version_notes="取决于服务与上层应用，无统一版本条件。",
            risk_note="仅骨架；不发送命令。",
            applicable_when=["egress-limited", "dns-limited", "http-callback-limited"],
            priority=1.0,
        ),
        echo(
            "echo-none", "无回显", "none", "",
            category="回显骨架 · 无回显",
            description="不追加任何回显层骨架；用于仅构造技术链或目标不回显的场景。",
            injection_use="关闭回显层追加。",
            prerequisites=[],
            version_notes="不适用。",
            risk_note="仅模式选择；不提供回显。",
            note_only=True,
            priority=0.2,
        ),
    ]
