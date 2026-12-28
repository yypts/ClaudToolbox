"""Category C: scheme and protocol transforms."""

from __future__ import annotations

from urllib.parse import quote

from ..url_utils import parse_url, with_scheme
from .base import Transform


class SchemeGopher(Transform):
    id = "scheme_gopher"
    name = "gopher:// 协议"
    category = "scheme"
    description = "把 http/https 协议替换为 gopher://，保留主机、端口与路径。"
    applicable_when = []
    protocol_scope = ["http", "https"]
    output_protocols = ["gopher"]
    risk_note = "gopher:// 能承载任意 TCP 文本，但现代 HTTP 客户端大多已移除支持；本工具只生成字符串，不构造具体服务利用载荷。"
    example = "gopher://127.0.0.1:6379/_INFO"

    def apply(self, target: str) -> str:
        return with_scheme(target, "gopher")


class SchemeDict(Transform):
    id = "scheme_dict"
    name = "dict:// 协议"
    category = "scheme"
    description = "把协议替换为 dict://，用于需要 gopher 之外文本协议载体的场景。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["dict"]
    risk_note = "dict 协议支持有限，是否可用取决于服务端客户端实现；不会自动发送任何数据。"
    example = "dict://127.0.0.1:6379/info"

    def apply(self, target: str) -> str:
        return with_scheme(target, "dict")


class SchemeFile(Transform):
    id = "scheme_file"
    name = "file:// 协议"
    category = "scheme"
    description = "去掉主机与端口，把路径改写为 file:///path，测试本地文件读取场景。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["file"]
    risk_note = "仅当目标客户端允许 file 协议且进程对相应路径有权限时才有意义；不会读取本地文件。"
    blocked_by = ["dot_filtered"]
    example = "file:///etc/passwd"

    def apply(self, target: str) -> str:
        parsed = parse_url(target)
        if not parsed.has_authority and not parsed.scheme:
            return target
        rest = parsed.rest or "/"
        if not rest.startswith("/"):
            rest = "/" + rest
        return f"file://{rest}"


class SchemeFTP(Transform):
    id = "scheme_ftp"
    name = "ftp:// 协议"
    category = "scheme"
    description = "把协议替换为 ftp://，保留主机、端口与路径。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["ftp"]
    risk_note = "依赖客户端启用 FTP 支持；仅用于协议白名单/黑名单差异探测。"
    example = "ftp://127.0.0.1/"

    def apply(self, target: str) -> str:
        return with_scheme(target, "ftp")


class SchemeLDAP(Transform):
    id = "scheme_ldap"
    name = "ldap:// 协议"
    category = "scheme"
    description = "把协议替换为 ldap://，用于 LDAP 相关协议探测。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["ldap"]
    risk_note = "仅生成协议前缀；LDAP 查询语法、认证与端口需按授权范围手工补充。"
    example = "ldap://127.0.0.1:389/"

    def apply(self, target: str) -> str:
        return with_scheme(target, "ldap")


class SchemeTFTP(Transform):
    id = "scheme_tftp"
    name = "tftp:// 协议"
    category = "scheme"
    description = "把协议替换为 tftp://。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["tftp"]
    risk_note = "TFTP 基于 UDP，许多只处理 HTTP 的客户端不会支持；仅作协议字符串变体。"
    example = "tftp://127.0.0.1/"

    def apply(self, target: str) -> str:
        return with_scheme(target, "tftp")


class SchemeSFTP(Transform):
    id = "scheme_sftp"
    name = "sftp:// 协议"
    category = "scheme"
    description = "把协议替换为 sftp://。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["sftp"]
    risk_note = "SFTP 需要 SSH 会话，与普通 HTTP 客户端差异较大；仅作协议前缀探针。"
    example = "sftp://127.0.0.1/"

    def apply(self, target: str) -> str:
        return with_scheme(target, "sftp")


class SchemeHTTPUnix(Transform):
    id = "scheme_http_unix"
    name = "http+unix:// 协议"
    category = "scheme"
    description = "把目标改写为通过 Unix 域套接字的 http+unix 形式，Unix 路径使用百分号编码。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["http+unix"]
    risk_note = "需要客户端库显式支持 http+unix；默认 Unix 路径 /var/run/docker.sock 仅为占位示例，可按授权环境修改。"
    blocked_by = ["scheme_whitelist_http"]
    example = "http+unix://%2Fvar%2Frun%2Fdocker.sock/containers/json"

    def apply(self, target: str) -> str:
        parsed = parse_url(target)
        if not parsed.has_authority or not parsed.host:
            return target
        unix_path = quote("/var/run/docker.sock", safe="")
        rest = parsed.rest or "/"
        if not rest.startswith("/"):
            rest = "/" + rest
        return f"http+unix://{unix_path}{rest}"


class SchemeJar(Transform):
    id = "scheme_jar"
    name = "jar: 包装协议"
    category = "scheme"
    description = "在 HTTP URL 前加 jar: 前缀，测试 Java URL 处理链路中的包装协议差异。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["jar"]
    risk_note = "仅与特定 Java 版本/库相关；jar: 后的 URL 仍需由目标引擎解析。"
    example = "jar:http://127.0.0.1/"

    def apply(self, target: str) -> str:
        lowered = target.lower()
        if lowered.startswith("jar:"):
            return target
        parsed = parse_url(target)
        if parsed.scheme.lower() in ("http", "https") and parsed.has_authority:
            return f"jar:{target}"
        if parsed.has_authority and parsed.host and not parsed.scheme:
            return f"jar:http://{parsed.authority}{parsed.rest}"
        return target


class SchemeNetdoc(Transform):
    id = "scheme_netdoc"
    name = "netdoc:// 协议"
    category = "scheme"
    description = "把协议替换为 netdoc://，用于 Java 网络文档 URL 处理器相关的解析差异测试。"
    applicable_when = ["scheme_blacklist_gopher"]
    output_protocols = ["netdoc"]
    risk_note = "仅与特定 Java URL handler 相关，现代环境通常不可用。"
    example = "netdoc://127.0.0.1/"

    def apply(self, target: str) -> str:
        return with_scheme(target, "netdoc")


class SchemeMailto(Transform):
    id = "scheme_mailto"
    name = "mailto: 协议混淆"
    category = "scheme"
    description = "生成 mailto:test@host 形式，其中 host 被放在邮件地址的域名位置。"
    applicable_when = []
    output_protocols = ["mailto"]
    risk_note = "不属于可抓取 URL；仅用于观察错误解析、日志记录或 URL 校验缺失。"
    example = "mailto:test@127.0.0.1"

    def apply(self, target: str) -> str:
        parsed = parse_url(target)
        if not parsed.has_authority or not parsed.host:
            return target
        return f"mailto:test@{parsed.host}"


class SchemeCaseVariant(Transform):
    id = "scheme_case_variant"
    name = "协议首字母大小写"
    category = "scheme"
    description = "把协议首字母大写、其余小写，例如 http 变为 Http、gopher 变为 Gopher。"
    applicable_when = ["scheme_whitelist_http", "case_sensitive"]
    output_protocols = ["preserve"]
    risk_note = "RFC 3986 规定 scheme 大小写不敏感；对大小写敏感的过滤器可能产生漏判。"
    example = "Gopher://127.0.0.1/"

    def apply(self, target: str) -> str:
        parsed = parse_url(target)
        if not parsed.scheme or not parsed.has_authority:
            return target
        new_scheme = parsed.scheme[:1].upper() + parsed.scheme[1:].lower()
        new_prefix = new_scheme + parsed.prefix[len(parsed.scheme) :]
        return parsed.render(prefix=new_prefix)


class SchemeDoubleWrite(Transform):
    id = "scheme_double_write"
    name = "协议双写嵌套"
    category = "scheme"
    description = "将 http(s):// 改写为 hthttp://tp:// 或 hthttps://tp:// 的形式。"
    applicable_when = []
    output_protocols = ["hthttp"]
    risk_note = "针对质量不佳的协议前缀剥离/正则过滤；只有把畸形文本再次归一化回 http(s) 的解析器才可能访问目标。"
    example = "hthttp://tp://127.0.0.1/"

    def apply(self, target: str) -> str:
        parsed = parse_url(target)
        if not parsed.has_authority or not parsed.host:
            return target
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return target
        extra = "s" if scheme == "https" else ""
        return f"hthttp{extra}://tp://{parsed.authority}{parsed.rest}"


class SchemeEncodedProtocol(Transform):
    id = "scheme_encoded_protocol"
    name = "协议分隔符编码"
    category = "scheme"
    description = "只对协议与 :// 做百分号编码，例如 http:// 变为 http%3A%2F%2F，主机与路径保持可读。"
    applicable_when = ["scheme_whitelist_http", "scheme_blacklist_gopher"]
    output_protocols = ["obfuscated"]
    risk_note = "需要调用方在协议识别前先做一次 URL 解码；若解析器按字面量找 ://，可能无法识别该 URL。"
    example = "http%3A%2F%2F127.0.0.1/"

    def apply(self, target: str) -> str:
        parsed = parse_url(target)
        if not parsed.has_authority or not parsed.host:
            return target
        if parsed.scheme:
            encoded_prefix = quote(f"{parsed.scheme}://", safe="")
        elif parsed.prefix == "//":
            encoded_prefix = quote("//", safe="")
        else:
            return target
        return f"{encoded_prefix}{parsed.authority}{parsed.rest}"


TRANSFORMS = [
    SchemeGopher,
    SchemeDict,
    SchemeFile,
    SchemeFTP,
    SchemeLDAP,
    SchemeTFTP,
    SchemeSFTP,
    SchemeHTTPUnix,
    SchemeJar,
    SchemeNetdoc,
    SchemeMailto,
    SchemeCaseVariant,
    SchemeDoubleWrite,
    SchemeEncodedProtocol,
]
