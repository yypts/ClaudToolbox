"""File-based echo preset."""
from ..factories import echo
from ..models import EchoPreset


def get_echoes() -> list[EchoPreset]:
    return [
        echo(
            "echo-write-file", "写文件回显", "write_file", "{CMD} > {FILE_PATH}",
            category="回显骨架 · 写文件回显",
            description="把命令输出重定向到 {FILE_PATH}，再由用户通过授权环境中的其它通道读取；不发送命令。",
            injection_use="无直接回显或出站受限时，先把输出写入可读文件。",
            prerequisites=["{FILE_PATH} 所在目录可写", "用户拥有读取该文件的授权通道"],
            version_notes="取决于目标 shell 与可写路径；无统一版本条件。",
            risk_note="仅骨架；不提供文件路径或命令内容。",
            placeholder_names=["FILE_PATH"],
            applicable_when=["egress-limited", "dns-limited", "http-callback-limited"],
            priority=1.2,
        ),
    ]
