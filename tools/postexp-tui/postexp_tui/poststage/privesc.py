"""Privilege-escalation knowledge hints (not payloads)."""
from ..factories import poststage
from ..models import PostStagePreset


def get_poststage() -> list[PostStagePreset]:
    return [
        poststage(
            "privesc-suid", "SUID 枚举提示", "privesc", "",
            description="知识提示：SUID 枚举可参考骨架 find / -perm -4000 -type f；发现 SUID 程序不等同于提权成功，仍需结合版本、配置与具体程序分析。本工具只展示提示，不执行命令、不提供提权载荷。",
            prerequisites=["已有命令执行上下文", "授权环境允许进行本机枚举"],
            version_notes="取决于目标系统与程序版本；仅知识提示。",
            risk_note="仅知识提示；不执行枚举、不提供 exploit。", tags=["knowledge"],
        ),
        poststage(
            "privesc-sudo", "sudo 配置提示", "privesc", "",
            description="知识提示：sudo 配置枚举可参考 sudo -l 骨架；可用的 sudo 规则与 NOPASSWD 条目取决于 /etc/sudoers 与版本，本工具不提供提权载荷。",
            prerequisites=["当前用户可执行 sudo -l（视配置可能需密码）"],
            version_notes="取决于 sudo 版本与 sudoers 配置；仅知识提示。",
            risk_note="仅知识提示；不提供 sudo 利用。", tags=["knowledge"],
        ),
        poststage(
            "privesc-capabilities", "Linux capabilities 提示", "privesc", "",
            description="知识提示：capabilities 枚举可参考 getcap -r / 骨架；具备 capabilities 的程序不一定可直接提权，需结合具体能力与版本分析。",
            prerequisites=["已有命令执行上下文", "授权环境允许本机枚举"],
            version_notes="取决于内核、libcap 与程序配置；仅知识提示。",
            risk_note="仅知识提示；不提供提权载荷。", tags=["knowledge"],
        ),
        poststage(
            "privesc-kernel", "内核版本提示", "privesc", "",
            description="知识提示：内核版本枚举可参考 uname -a 骨架；内核版本本身不足以判断是否存在提权漏洞，本工具不提供内核 exploit 或版本匹配。",
            prerequisites=["已有命令执行上下文"],
            version_notes="取决于内核版本、补丁与发行版；仅知识提示。",
            risk_note="仅知识提示；不提供 exploit。", tags=["knowledge"],
        ),
    ]
