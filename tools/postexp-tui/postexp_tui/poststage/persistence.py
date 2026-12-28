"""Persistence post-stage skeletons (placeholders only)."""
from ..factories import poststage
from ..models import PostStagePreset


def get_poststage() -> list[PostStagePreset]:
    return [
        poststage(
            "persist-cron", "cron 持久化骨架", "persistence", "{CRON_LINE} >> {CRON_FILE}",
            description="把占位 cron 行追加到占位 cron 文件；{CRON_LINE} 与 {CRON_FILE} 必须由用户在授权环境中替换，本工具不提供真实 cron 行。",
            injection_use="已有写入能力后，用最小重定向骨架表达计划任务持久化。",
            prerequisites=["对 {CRON_FILE} 有写权限", "cron 服务会加载该文件/格式正确（由用户确认）"],
            version_notes="取决于目标系统 cron 实现；仅骨架。",
            risk_note="仅骨架；不提供 cron 行、真实路径或计划任务内容。",
            placeholder_names=["CRON_LINE", "CRON_FILE"], priority=1.6,
        ),
        poststage(
            "persist-ssh-key", "SSH 公钥持久化骨架", "persistence", 'echo "{PUBKEY}" >> {SSH_DIR}/authorized_keys',
            description="把占位公钥追加到占位 SSH 目录下的 authorized_keys；{PUBKEY}、{SSH_DIR} 由用户替换。",
            injection_use="已有命令执行后，表达公钥持久化的最小骨架。",
            prerequisites=["对 {SSH_DIR}/authorized_keys 有写权限", "文件权限与 sshd 配置允许该位置"],
            version_notes="OpenSSH 对 authorized_keys 权限/属主有要求；仅骨架。",
            risk_note="仅骨架；不提供可用公钥。",
            placeholder_names=["PUBKEY", "SSH_DIR"], priority=1.4,
        ),
        poststage(
            "persist-webshell", "webshell 持久化骨架", "persistence", 'echo "{WEBSHELL_CONTENT}" > {WEB_ROOT}/{WEBSHELL}',
            description="把占位内容写入占位 Web 目录下的占位文件；{WEBSHELL_CONTENT}、{WEB_ROOT}、{WEBSHELL} 由用户替换。",
            injection_use="已有命令执行后，表达 Web 文件持久化的最小骨架。",
            prerequisites=["对 {WEB_ROOT} 有写权限", "Web 服务器可访问该文件"],
            version_notes="取决于 Web 服务器与脚本解释配置；仅骨架。",
            risk_note="仅骨架；不提供 webshell 内容或完整利用链。",
            placeholder_names=["WEBSHELL_CONTENT", "WEB_ROOT", "WEBSHELL"], priority=1.2,
        ),
        poststage(
            "persist-systemd", "systemd unit 持久化骨架", "persistence", 'echo "{UNIT_CONTENT}" > /etc/systemd/system/{NAME}.service',
            description="把占位 unit 内容写入系统 systemd unit 目录；{UNIT_CONTENT}、{NAME} 由用户替换。",
            injection_use="已有 root 权限时，表达 systemd 服务持久化的最小骨架。",
            prerequisites=["root 权限/可写 /etc/systemd/system", "需用户自行执行 daemon-reload 与 enable（本工具不提供）"],
            version_notes="取决于 systemd 版本与发行版；仅骨架。",
            risk_note="仅骨架；不提供 unit 内容或加载命令。",
            placeholder_names=["UNIT_CONTENT", "NAME"], priority=1.0,
        ),
        poststage(
            "persist-rc-local", "rc.local 持久化骨架", "persistence", 'echo "{RC_CONTENT}" >> /etc/rc.local',
            description="把占位启动内容追加到 /etc/rc.local 的骨架；{RC_CONTENT} 由用户替换。",
            injection_use="传统 SysV 启动脚本场景的持久化骨架。",
            prerequisites=["/etc/rc.local 存在且可写", "系统启动流程会执行 rc.local（发行版/配置相关）"],
            version_notes="现代 systemd 发行版可能默认不执行 rc.local；仅骨架。",
            risk_note="仅骨架；不提供启动内容。",
            placeholder_names=["RC_CONTENT"], priority=0.9,
        ),
        poststage(
            "persist-bashrc", "bashrc 持久化骨架", "persistence", 'echo "{BASH_CONTENT}" >> ~/.bashrc',
            description="把占位内容追加到用户 bashrc 的骨架；{BASH_CONTENT} 由用户替换。",
            injection_use="用户级 shell 启动持久化骨架。",
            prerequisites=["目标用户对 ~/.bashrc 有写权限", "登录/交互式 shell 会加载该文件（场景相关）"],
            version_notes="取决于 shell 与启动方式；仅骨架。",
            risk_note="仅骨架；不提供启动内容。",
            placeholder_names=["BASH_CONTENT"], priority=0.8,
        ),
        poststage(
            "persist-ssh-rc", "SSH rc 持久化骨架", "persistence", 'echo "{SSH_RC_CONTENT}" > ~/.ssh/rc',
            description="写入用户 SSH rc 文件的骨架；{SSH_RC_CONTENT} 由用户替换。",
            injection_use="SSH 登录时触发脚本的持久化骨架。",
            prerequisites=["目标用户对 ~/.ssh/rc 有写权限", "sshd 允许执行用户 rc 文件（配置相关）"],
            version_notes="OpenSSH 对 ~/.ssh/rc 的执行受配置与权限影响；仅骨架。",
            risk_note="仅骨架；不提供 rc 内容。",
            placeholder_names=["SSH_RC_CONTENT"], priority=0.7,
        ),
        poststage(
            "persist-profile", "profile.d 持久化骨架", "persistence", 'echo "{PROFILE_CONTENT}" > /etc/profile.d/{NAME}.sh',
            description="写入系统 profile.d 脚本的骨架；{PROFILE_CONTENT}、{NAME} 由用户替换。",
            injection_use="系统级登录 shell 启动持久化骨架。",
            prerequisites=["root 权限/可写 /etc/profile.d", "登录 shell 会加载 /etc/profile.d（发行版相关）"],
            version_notes="取决于登录 shell 与发行版 profile 配置；仅骨架。",
            risk_note="仅骨架；不提供启动内容。",
            placeholder_names=["PROFILE_CONTENT", "NAME"], priority=0.7,
        ),
    ]
