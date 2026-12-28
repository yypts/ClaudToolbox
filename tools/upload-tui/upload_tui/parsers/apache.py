"""Apache HTTP Server parser-difference notes."""

from __future__ import annotations

from .base import ParserNote, ParserProfile

PROFILE = ParserProfile(
    id="apache",
    label="Apache HTTP Server",
    summary="关注 mod_mime、AddType/AddHandler/SetHandler 与 AllowOverride；.htaccess 是否生效取决于目录策略。",
)

NOTES = [
    ParserNote(
        id="apache_multi_extension",
        title="Apache 多扩展名解析",
        parser_scope=["apache"],
        related_assumptions=["apache_only", "ext_blacklist_php", "ext_whitelist_image"],
        summary="shell.php.jpg、shell.jpg.php 等名称会携带多个扩展名映射；常见经验称从右向左取扩展名，但实际由 mod_mime 合并与处理器配置决定。",
        mechanism="mod_mime 会为每个扩展名收集类型/处理器元数据。若 .php 被 AddHandler/SetHandler 映射为 PHP，而 .jpg 只映射 MIME 类型，最终处理器可能仍是 PHP；若 .jpg 也映射处理器，结果取决于配置与版本。",
        verification="在授权环境查看虚拟主机/目录的 AddHandler、AddType、SetHandler、FilesMatch 配置，并用独立测试文件核对响应头与执行结果。",
        limitation="不能把“取最后一个扩展名”当成通用规则；很多现代配置只把 .php 作为 PHP 处理器且禁用 .htaccess。",
        skeleton="AddHandler application/x-httpd-php .php\n# 观察 shell.php.jpg / shell.jpg.php 的实际处理器",
    ),
    ParserNote(
        id="apache_mod_mime",
        title="Apache mod_mime 映射优先级",
        parser_scope=["apache"],
        related_assumptions=["apache_only", "magic_and_ext_check"],
        summary="AddType 设置 MIME 类型，AddHandler/SetHandler 设置处理器；同一文件可命中多个扩展名映射。",
        mechanism="handler 与 content-type 由不同指令影响。SetHandler 直接覆盖处理器，AddHandler 为指定扩展名添加处理器；FilesMatch 可以对路径正则再做一次覆盖。",
        verification="逐条核对目标目录上下文中的 AddType/AddHandler/SetHandler 与 mod_mime 是否启用，注意配置继承顺序。",
        limitation="没有目标配置信息就无法判定优先级；本工具只给出差异模型。",
        skeleton="AddType application/x-httpd-php .jpg\nAddHandler application/x-httpd-php .jpg",
    ),
    ParserNote(
        id="apache_allowoverride",
        title="Apache AllowOverride 与 .htaccess",
        parser_scope=["apache"],
        related_assumptions=["apache_only", "htaccess_allowed"],
        summary="上传目录中的 .htaccess 只有在 AllowOverride 允许对应指令类别时才会生效，且需要服务器允许在该目录读取 .htaccess。",
        mechanism="AllowOverride None 会让 .htaccess 完全忽略；FileInfo 允许 AddType/SetHandler 等，Options 等类别需要各自授权。AllowOverrideList 只允许白名单指令。",
        verification="在授权环境检查 httpd.conf/虚拟主机配置的 AllowOverride；查看错误日志是否提示 .htaccess 被禁止。",
        limitation="生产站点常设置 AllowOverride None，或把上传目录排除在配置继承之外；不要在未授权环境投递配置。",
        skeleton="<Directory /upload>\n  AllowOverride FileInfo\n</Directory>",
    ),
]
