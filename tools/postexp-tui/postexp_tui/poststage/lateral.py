"""Lateral-movement knowledge hints (not tooling)."""
from ..factories import poststage
from ..models import PostStagePreset


def get_poststage() -> list[PostStagePreset]:
    return [
        poststage(
            "lateral-ssh", "SSH 横向提示", "lateral", "",
            description="知识提示：SSH 横向连接可参考 ssh {USER}@{HOST} 骨架；凭据、跳板与授权范围必须由用户自行确认，本工具不发起连接、不提供凭据。",
            prerequisites=["已获授权访问目标主机", "凭据由用户提供"],
            version_notes="取决于目标 SSH 服务配置；仅知识提示。",
            risk_note="仅知识提示；不发起连接。", tags=["knowledge"],
        ),
        poststage(
            "lateral-rdp", "RDP 横向提示", "lateral", "",
            description="知识提示：RDP 常见目标端口 {HOST}:3389 仅作占位说明；本工具不探测端口、不发起 RDP 连接、不提供凭据或利用载荷。",
            prerequisites=["已获授权访问目标主机", "凭据/认证条件由用户确认"],
            version_notes="Windows RDP 配置与 NLA 等会影响连接；仅知识提示。",
            risk_note="仅知识提示；不扫描、不连接。", tags=["knowledge"],
        ),
        poststage(
            "lateral-smb", "SMB 横向提示", "lateral", "",
            description="知识提示：SMB 常见目标端口 {HOST}:445 仅作占位说明；本工具不探测端口、不进行 SMB 认证、不提供凭据或利用载荷。",
            prerequisites=["已获授权访问目标主机", "凭据与共享权限由用户确认"],
            version_notes="SMB 协议版本与签名要求随目标配置变化；仅知识提示。",
            risk_note="仅知识提示；不扫描、不连接。", tags=["knowledge"],
        ),
        poststage(
            "lateral-wmi", "WMI 横向提示", "lateral", "",
            description="知识提示：WMI/WinRM 横向移动属于 Windows 域环境中的管理通道；仅作知识索引，本工具不提供查询语句、凭据或远程执行载荷。",
            prerequisites=["已获授权访问目标主机", "域/本地凭据与权限由用户确认"],
            version_notes="取决于 Windows 版本、WinRM/WMI 配置与防火墙；仅知识提示。",
            risk_note="仅知识提示；不连接、不执行。", tags=["knowledge"],
        ),
    ]
