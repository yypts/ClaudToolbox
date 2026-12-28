"""Time-based blind echo preset."""
from ..factories import echo
from ..models import EchoPreset


def get_echoes() -> list[EchoPreset]:
    return [
        echo(
            "echo-sleep", "时间盲注占位", "blind", "sleep {SECONDS}\nping -c {N} 127.0.0.1",
            category="回显骨架 · 时间盲注",
            description="通过 sleep / ping 观察响应时间差异的占位骨架；{SECONDS}、{N} 由用户替换。仅骨架，不发送。",
            injection_use="无直接回显、无带外通道时的时间盲注占位。",
            prerequisites=["可观察响应时间差异", "目标具备 sleep 或 ping（或可替换为等价命令）", "网络抖动可控"],
            version_notes="取决于目标系统与可用命令。",
            risk_note="仅骨架；时间盲注受网络抖动影响；不发送请求。",
            placeholder_names=["SECONDS", "N"],
            applicable_when=["egress-limited", "dns-limited", "http-callback-limited"],
            priority=1.0,
        ),
    ]
