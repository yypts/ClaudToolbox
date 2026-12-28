"""FastCGI service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class FastCGIService(ListedService):
    id = "fastcgi"
    name = "FastCGI"
    default_port = 9000
    auth_modes = [
        "无认证（FastCGI 端口暴露且未做网络 ACL）",
        "网络 ACL / Unix socket 文件权限（上下文限制）",
        "应用层鉴权（不是 FastCGI 协议自带）",
    ]
    summary = "PHP-FPM 等 FastCGI 进程管理器；以参数骨架为主，传输层（gopher 等）需用户自行在授权环境构造。"
    probe_list = ["PHP_VALUE: {INI_KEY}={INI_VALUE}", "PHP_ADMIN_VALUE: {INI_KEY}={INI_VALUE}"]
    exec_list = ["fcgi-php-value", "fcgi-php-admin-value", "fcgi-auto-prepend", "fcgi-auto-append"]
    write_list = []
    persistence_list = []
    version_text = (
        "PHP_VALUE / PHP_ADMIN_VALUE 的支持与可设置项随 PHP-FPM 版本和 pool 配置变化；"
        "auto_prepend_file 使用远程 URL 需要 allow_url_include 开启（默认关闭）；"
        "本地文件路径则取决于文件存在性与可读权限。"
    )
    prerequisites_list = [
        "目标 FastCGI 端口/socket 可达，且请求参数可被外部影响（例如通过 Web 服务器转发或直接访问）。",
        "PHP-FPM pool 允许相应 PHP_VALUE / PHP_ADMIN_VALUE 设置。",
        "auto_prepend_file/auto_append_file 的生效取决于 allow_url_include、文件存在性与路径解析。",
    ]
    limitations_text = (
        "仅给出 FastCGI 参数骨架，不构造 gopher 封装、不发送报文、不生成 PHP 文件内容或完整利用链。"
        "利用是否可行取决于 Web 服务器映射、FPM 配置与文件条件。"
    )
    sandbox_text = (
        "PHP-FPM 的 clear_env、security.limit_extensions、open_basedir、disable_functions 等配置会影响可用性；"
        "allow_url_include 默认关闭；FastCGI 协议本身没有认证，安全边界通常是端口暴露与网络 ACL。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "fastcgi", "PHP_VALUE / PHP_ADMIN_VALUE", "PHP-FPM 5.x/7.x/8.x 存在差异",
            ("FPM 接受参数注入", "pool 未禁止对应 INI 项"),
            "仅参数骨架；不保证任意 INI 项都能生效。",
        ),
        VersionNote(
            "fastcgi", "auto_prepend_file / auto_append_file", "取决于 allow_url_include 与路径条件",
            ("PHP_VALUE 可注入", "远程 URL 需 allow_url_include=On（默认关闭）", "本地文件需实际存在且可读"),
            "不提供文件内容或完整利用链。",
        ),
        VersionNote(
            "fastcgi", "gopher 传输层封装", "不适用（属于传输方式）",
            ("端口暴露/可转发",),
            "本工具只生成参数骨架，不构造完整 gopher 利用链。",
        ),
        VersionNote(
            "fastcgi", "FPM 安全限制", "随 pool 配置变化",
            ("open_basedir、disable_functions、clear_env 等可能限制"),
            "仅知识提示；以授权环境配置为准。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:GET|POST)\s+/",
            "HTTP 请求行语法",
            "PHP_VALUE: {INI_KEY}={INI_VALUE}",
            "当前服务为 FastCGI；FastCGI 使用参数名/值对骨架，而不是 HTTP 方法+路径。",
        ),
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG)\b",
            "Redis 命令语法",
            "PHP_ADMIN_VALUE: {INI_KEY}={INI_VALUE}",
            "当前服务为 FastCGI；该服务不使用 Redis 命令，改用 PHP_VALUE / PHP_ADMIN_VALUE 参数骨架。",
        ),
    ]


SERVICE = FastCGIService()
