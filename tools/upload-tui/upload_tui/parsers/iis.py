"""IIS / Windows parser-difference notes."""

from __future__ import annotations

from .base import ParserNote, ParserProfile

PROFILE = ParserProfile(
    id="iis",
    label="IIS / Windows",
    summary="关注分号截断、NTFS 数据流、web.config handlers 与 Windows 文件名规范化。",
)

NOTES = [
    ParserNote(
        id="iis_semicolon_truncation",
        title="IIS 分号截断（shell.asp;.jpg）",
        parser_scope=["iis"],
        related_assumptions=["iis_only", "ext_blacklist_php"],
        summary="历史 IIS 版本/配置中，分号后的内容可能被当作参数或路径附加信息，扩展名检查与脚本映射对 ;.jpg 的处理不一致。",
        mechanism="Web 服务器旧行为可能仅消费分号前的扩展名，而文件系统或白名单检查看到完整文件名；现代 IIS 与常见上传组件通常已阻止此类名称。",
        verification="在授权环境核对 IIS 版本、处理程序映射、请求筛选（requestFiltering）与文件系统实际保存名。",
        limitation="这是历史差异，不是现代 IIS 的通用行为；不得据此假定可绕过。",
        skeleton="shell.asp;.jpg\nshell.php;.jpg",
    ),
    ParserNote(
        id="iis_ntfs_data_stream",
        title="IIS 与 NTFS 数据流（::$DATA）",
        parser_scope=["iis"],
        related_assumptions=["iis_only", "filename_sanitized"],
        summary="Windows NTFS 支持备用数据流语法。历史上在文件名后附加 ::$DATA 可能影响扩展名判断，但 IIS 与文件系统会做规范化。",
        mechanism="::$DATA 指向默认数据流。旧解析器可能把冒号后的内容当流名去掉，而上传过滤只看原始字符串；现代 IIS 请求筛选通常会拒绝包含冒号/数据流的名称。",
        verification="在授权的 Windows 测试环境核对文件落盘名、请求筛选规则、IIS 版本与错误日志。",
        limitation="仅 Windows/IIS 场景有意义；这不是跨平台技术，也不保证成功。",
        skeleton="shell.php::$DATA\nshell.php::$DATA.jpg",
    ),
]
