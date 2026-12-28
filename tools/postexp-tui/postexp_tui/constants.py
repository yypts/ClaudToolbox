"""Shared constants for postexp-tui.

Only labels, ordering and key names live here.  Service syntax, skeletons,
version notes and knowledge hints are supplied by the plugin/preset layer.
"""
from __future__ import annotations

APP_NAME = "postexp-tui"
APP_VERSION = "1.0.0"
APP_TAGLINE = "授权测试 · 后渗透命令骨架构造与中间件知识速查"

# Ordered stage identifiers used by vectors, templates, post-stage presets.
STAGES: dict[str, str] = {
    "probe": "探测",
    "command": "命令执行",
    "write": "写文件",
    "replication": "主从复制",
    "persistence": "持久化",
    "echo": "回显",
    "privesc": "提权",
    "lateral": "横向",
}
STAGE_ORDER: tuple[str, ...] = tuple(STAGES)

# Echo modes used by the top selector and the echo layer builder.
ECHO_MODES: dict[str, str] = {
    "direct": "直接回显",
    "write_file": "写文件回显",
    "oob": "带外回显占位",
    "blind": "时间盲注占位",
    "none": "无回显",
}
ECHO_MODE_ORDER: tuple[str, ...] = tuple(ECHO_MODES)

AUTH_NONE = "无认证"
AUTH_WEAK = "弱口令"
AUTH_CRED = "凭据占位"

STAGE_CATEGORIES: dict[str, str] = {
    "probe": "探测与信息收集",
    "command": "命令执行骨架",
    "write": "写文件骨架",
    "replication": "主从复制与模块加载",
    "persistence": "持久化骨架",
    "echo": "回显骨架",
    "privesc": "提权提示",
    "lateral": "横向提示",
}

# Conventional placeholder names recognised for navigation/completion.  The
# list is a convenience only; the parser also accepts any {UPPER_CASE} token.
KNOWN_PLACEHOLDERS: tuple[str, ...] = (
    "CMD", "FILE_PATH", "WEB_ROOT", "WEBSHELL", "WEBSHELL_CONTENT",
    "CRON_DIR", "CRON_FILE", "CRON_CONTENT", "CRON_LINE", "SSH_DIR",
    "PUBKEY", "HOST", "PORT", "USER", "PASSWORD", "KEY", "VALUE",
    "KEY1", "VALUE1", "KEY2", "VALUE2", "HOST_TARGET", "PORT_TARGET",
    "CALLBACK", "SECONDS", "N", "MODULE_PATH", "LUA_CODE", "LUA_EXPR",
    "SHA1", "NUMKEYS", "KEYS", "ARGS", "GROOVY_CODE", "SCRIPT",
    "SCRIPT_ID", "IMAGE", "MOUNT", "NS", "POD", "CONTAINER", "JOB",
    "CORE", "QUERY", "DB", "DOC", "NAME", "FIELD", "SESSION_DIR",
    "SESSION_ID", "SESSION_CONTENT", "USER_SSH_DIR", "DIR", "FILENAME",
    "PARAM", "SECTION", "PATTERN", "PASSWORD", "RESULT", "JS_CODE",
    "COLL", "MAP", "REDUCE", "OUT", "INDEX", "INI_KEY", "INI_VALUE",
    "SLAB", "LIMIT", "FLAGS", "EXPTIME", "BYTES", "VALUE_B64",
    "KEY_B64", "VHOST", "ROUTING_KEY", "PAYLOAD", "PROP", "SOURCE_URL",
    "TARGET_URL", "UNIT_CONTENT", "RC_CONTENT", "BASH_CONTENT",
    "SSH_RC_CONTENT", "PROFILE_CONTENT", "UNIT_DIR", "RC_LOCAL_PATH",
    "BASHRC_PATH", "SSH_RC_PATH", "PROFILE_DIR", "HOST_PATH", "PORT",
    "INSTANCE_ID", "EXCHANGE", "QUEUE", "DESTINATION", "VHOST_NAME",
)

# Short stage tags used on compact buttons.
STAGE_SHORT: dict[str, str] = {
    "probe": "探测",
    "command": "执行",
    "write": "写文件",
    "replication": "主从",
    "persistence": "持久化",
    "echo": "回显",
    "privesc": "提权",
    "lateral": "横向",
}

HELP_TEXT = """postexp-tui — 授权测试用后渗透命令骨架构造器（不连接任何目标）

界面
  左栏：服务/阶段/回显选择、搜索、向量、后阶段与回显、模板与策略
  中栏：主输入区、已应用技术链、只读骨架预览
  右栏：过滤器假设、推荐骨架、差异与版本速查、编码/格式辅助

键位
  Tab / Shift+Tab   跳到下一个 / 上一个 {占位符}（补全打开时 Tab 接受候选）
  Ctrl+Space        打开命令/向量/模板/占位符补全
  Ctrl+F            聚焦搜索框（服务、阶段、类别、说明、ID）
  Ctrl+C            将当前预览复制到剪贴板（同时保留在只读预览区）
  F1                打开本帮助
  Ctrl+Q            退出

快捷命令（中栏上方输入框）
  /service <id>     切换服务（redis、mongodb、elasticsearch、fastcgi…）
  /stage <id>       切换阶段（probe、command、write、replication…）
  /echo <mode>      切换回显方式（direct、write_file、oob、blind、none）
  /apply <id>       应用向量 / 回显 / 后阶段 / 模板 ID
  /search <text>    把关键字填入搜索框
  /copy             复制当前预览
  /clear            清空输入、技术链与辅助输出
  /help             显示本帮助
  /quit             退出

安全边界
  所有骨架、探测器与编码结果均为本地字符串，不发送请求、不解析域名、
  不建立连接、不调用外部工具。占位符必须由用户在授权环境中自行替换。
"""
