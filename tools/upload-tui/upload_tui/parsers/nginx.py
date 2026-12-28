"""Nginx parser-difference notes."""

from __future__ import annotations

from .base import ParserNote, ParserProfile

PROFILE = ParserProfile(
    id="nginx",
    label="Nginx",
    summary="关注 location 匹配优先级、fastcgi_split_path_info、PATH_INFO 与 try_files；Nginx 不读取上传的 .htaccess。",
)

NOTES = [
    ParserNote(
        id="nginx_fastcgi_split_path_info",
        title="Nginx fastcgi_split_path_info",
        parser_scope=["nginx"],
        related_assumptions=["nginx_only", "upload_path_controlled"],
        summary="fastcgi_split_path_info 用正则把请求 URI 拆成 SCRIPT_FILENAME 与 PATH_INFO；拆分不匹配时会改变传给 PHP-FPM 的脚本路径。",
        mechanism="典型写法 fastcgi_split_path_info ^(.+?\\.php)(/.*)$; 第一个捕获组作为 SCRIPT_FILENAME，第二个作为 PATH_INFO。若 URI 不是以 .php 结尾或正则设计过宽，PATH_INFO 可能把额外路径带入脚本路径解析。",
        verification="查看授权目标的 nginx.conf：location 正则、fastcgi_split_path_info、fastcgi_param SCRIPT_FILENAME 与 try_files 的组合。",
        limitation="没有看到目标配置就只能给假设；Nginx 的配置不在上传目录内，本工具也不探测配置。",
        skeleton="fastcgi_split_path_info ^(.+?\\.php)(/.*)$;\n# 对比请求路径与 SCRIPT_FILENAME/PATH_INFO 的实际取值",
    ),
    ParserNote(
        id="nginx_location_match",
        title="Nginx location 匹配顺序",
        parser_scope=["nginx"],
        related_assumptions=["nginx_only"],
        summary="精确匹配（=）、优先前缀（^~）、正则（~ / ~*）与普通前缀的优先级决定请求是否进入 PHP location。",
        mechanism="Nginx 先找最长普通前缀，再按顺序检查正则；^~ 会阻止后续正则匹配。location ~ \\.php$ 只匹配以 .php 结尾的 URI，带 PATH_INFO 或非 .php 扩展名的请求可能落到静态文件 location。",
        verification="查看授权环境的 location 块、root/alias、try_files 与嵌套 location；不要仅凭扩展名推断。",
        limitation="location 文本示例可能因 root/alias 与 rewrite 规则完全改变含义；本工具不发送试探请求。",
        skeleton="location ~ \\.php$ { ... }\nlocation ~* \\.(jpg|png|gif)$ { ... }",
    ),
]
