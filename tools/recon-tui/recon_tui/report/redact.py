"""统一脱敏逻辑（报告、备注与 UI 共用）。"""
from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import urlsplit, urlunsplit

_EMAIL_RE = re.compile(r"^([^@]+)@(.+)$")
_DB_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@]+)@(.+)$")


def keep4(value: str, prefix: int = 4, suffix: int = 4, mask: str = "****") -> str:
    value = value or ""
    if len(value) <= prefix + suffix:
        if len(value) <= 4:
            return mask
        return value[: max(1, prefix // 2)] + mask + value[-max(1, suffix // 2) :]
    return value[:prefix] + mask + value[-suffix:]


def redact_email(value: str) -> str:
    match = _EMAIL_RE.match(value or "")
    if not match:
        return keep4(value)
    local, domain = match.group(1), match.group(2)
    return f"{local[:2]}****@{domain}"


def redact_jwt(value: str) -> str:
    alg = "unknown"
    try:
        head = value.split(".", 1)[0]
        padded = head + "=" * (-len(head) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        if isinstance(data, dict) and data.get("alg"):
            alg = str(data["alg"])[:32]
    except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError):
        alg = "unknown"
    return f"JWT(alg={alg}).****.****"


def redact_db_url(value: str) -> str:
    match = _DB_RE.match(value or "")
    if not match:
        return value
    scheme, _userinfo, hostpart = match.groups()
    # 保留 schema 与主机/路径，替换所有凭据部分。
    return f"{scheme}****:****@{hostpart}"


def redact_private_key(value: str) -> str:
    return "[私钥块内容已省略]"


def redact_phone(value: str) -> str:
    return value[:3] + "****" + value[-4:] if len(value) >= 11 else "****"


def redact_cn_id(value: str) -> str:
    return value[:6] + "********" + value[-4:] if len(value) > 14 else "****"


def redact_value(value: str, kind: str = "keep4") -> str:
    """按规则脱敏。未知规则回退到前 4 后 4。"""
    kind = (kind or "keep4").lower()
    value = value or ""
    if kind in {"keep4", "cloud", "token", "keep4_n"}:
        return keep4(value)
    if kind in {"email"}:
        return redact_email(value)
    if kind in {"jwt"}:
        return redact_jwt(value)
    if kind in {"db", "db_url"}:
        return redact_db_url(value)
    if kind in {"private_key", "private_key_block"}:
        return redact_private_key(value)
    if kind in {"phone", "cn_mobile"}:
        return redact_phone(value)
    if kind in {"cn_id"}:
        return redact_cn_id(value)
    if kind in {"keep", "none", "plain"}:
        return value
    if kind in {"prefix"}:
        return value[:8] + "****"
    return keep4(value)


def redact_url_for_report(url: str) -> str:
    """Report 中屏蔽 URL 内嵌凭据。"""
    if not url:
        return url
    try:
        sp = urlsplit(url)
        if sp.username or sp.password:
            host = sp.hostname or ""
            if sp.port:
                host += f":{sp.port}"
            return urlunsplit((sp.scheme, "****:****@" + host, sp.path, sp.query, sp.fragment))
    except ValueError:
        return url
    return url


def redact_snippet(text: str, max_len: int = 300) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= max_len else text[: max_len - 1] + "…"
