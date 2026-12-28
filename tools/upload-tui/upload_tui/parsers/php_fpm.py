"""PHP CGI / FPM parser-difference notes."""

from __future__ import annotations

from .base import ParserNote, ParserProfile

PROFILE = ParserProfile(
    id="php_fpm",
    label="PHP-FPM / FastCGI",
    summary="关注 cgi.fix_pathinfo、security.limit_extensions、user_ini 与 SCRIPT_FILENAME 的传递。",
)

NOTES = [
    ParserNote(
        id="php_cgi_fix_pathinfo",
        title="PHP cgi.fix_pathinfo 与 PATH_INFO",
        parser_scope=["php", "php_fpm"],
        related_assumptions=["php_fpm_strict", "waf_regex_php"],
        summary="cgi.fix_pathinfo=1 时，PHP 会在请求脚本路径不存在时尝试截取路径前缀并设置 PATH_INFO；这会影响扩展名检查与脚本选择。",
        mechanism="典型讨论是把不存在的 .php 路径与 PATH_INFO 组合传给 FastCGI。PHP-FPM 通过 security.limit_extensions 与前端 Nginx 配置共同限制可执行扩展名；cgi.fix_pathinfo 本身并非唯一决定因素。",
        verification="在授权环境检查 php.ini 的 cgi.fix_pathinfo、FPM pool 的 security.limit_extensions、Nginx 的 SCRIPT_FILENAME 与 try_files。",
        limitation="不同 SAPI/版本行为不同；本工具不探测 php.ini，也不构造实际请求。",
        skeleton="cgi.fix_pathinfo=1\n; 对比 SCRIPT_FILENAME 与 PATH_INFO 的解析结果",
    ),
    ParserNote(
        id="php_fpm_security_limit_extensions",
        title="PHP-FPM security.limit_extensions",
        parser_scope=["php_fpm"],
        related_assumptions=["php_fpm_strict", "waf_regex_php"],
        summary="security.limit_extensions 默认限制 FPM 可执行的扩展名（常见默认 .php .phar）；把别名扩展名交给 FPM 时会被拒绝。",
        mechanism="该指令在 FPM 接收请求时检查 SCRIPT_FILENAME 扩展名。即使 Web 服务器把 .jpg 或替代扩展名映射到 FastCGI，FPM 也可能返回 'Access denied'。",
        verification="查看授权环境的 php-fpm.conf / pool 配置中 security.limit_extensions 与 user_ini.filename。",
        limitation="默认值因发行版和版本而变；未配置不等于宽松，需以目标配置为准。",
        skeleton="security.limit_extensions = .php .phar",
    ),
]
