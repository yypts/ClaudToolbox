"""模块公用的小工具：HTML 解析、同源判断、模式加载。"""
from __future__ import annotations

import html as html_module
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..core.config import AppConfig
from ..core.model import Finding, Target


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.in_title = False
        self.meta: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []
        self.scripts: list[dict[str, Any]] = []
        self.forms: list[dict[str, str]] = []
        self.inputs: list[dict[str, str]] = []
        self.data_attrs: list[dict[str, str]] = []
        self.base_href = ""
        self.h1_parts: list[str] = []
        self.in_h1 = False
        self.html_tag_attrs: list[dict[str, str]] = []
        self._in_script = False
        self._script_attrs: dict[str, str] = {}
        self._script_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        amap = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if tag == "meta":
            self.meta.append(amap)
        elif tag == "link":
            self.links.append(amap)
        elif tag == "script":
            self._in_script = True
            self._script_attrs = amap
            self._script_parts = []
        elif tag == "form":
            self.forms.append(amap)
        elif tag == "input":
            self.inputs.append(amap)
        elif tag == "base":
            self.base_href = amap.get("href", "")
        elif tag == "title":
            self.in_title = True
        elif tag == "h1":
            self.in_h1 = True
        elif tag in {"html", "body", "div", "main", "section", "form", "input", "button", "a"}:
            self.html_tag_attrs.append({"tag": tag, **amap})
        for key, value in amap.items():
            if key.startswith("data-") or key.startswith("aria-"):
                self.data_attrs.append({"tag": tag, "attr": key, "value": value})

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() == "script":
            self._finish_script()

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self.in_title = False
        elif tag == "h1":
            self.in_h1 = False
        elif tag == "script" and self._in_script:
            self._finish_script()

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self.in_h1:
            self.h1_parts.append(data)
        if self._in_script:
            self._script_parts.append(data)

    def _finish_script(self) -> None:
        self.scripts.append({"attrs": dict(self._script_attrs), "inline": "".join(self._script_parts)})
        self._in_script = False
        self._script_attrs = {}
        self._script_parts = []


def parse_html(html_text: str) -> dict[str, Any]:
    parser = _Collector()
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass
    if parser._in_script:  # 未闭合脚本
        parser._finish_script()
    title = " ".join("".join(parser.title_parts).split())
    h1 = " ".join("".join(parser.h1_parts).split())
    return {
        "title": title,
        "h1": h1,
        "meta": parser.meta,
        "links": parser.links,
        "scripts": parser.scripts,
        "forms": parser.forms,
        "inputs": parser.inputs,
        "data_attrs": parser.data_attrs,
        "base_href": parser.base_href,
        "element_attrs": parser.html_tag_attrs,
    }


def extract_title(html_text: str) -> str:
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html_text or "")
    if not m:
        return ""
    return " ".join(html_module.unescape(re.sub(r"<[^>]+>", " ", m.group(1))).split())[:300]


def origin_of(url: str) -> str:
    sp = urlsplit(url)
    return f"{sp.scheme}://{sp.netloc}"


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def same_origin(a: str, b: str) -> bool:
    try:
        sa, sb = urlsplit(a), urlsplit(b)
        return (sa.scheme, sa.hostname, sa.port) == (sb.scheme, sb.hostname, sb.port)
    except ValueError:
        return False


def normalize_netloc(url: str) -> str:
    return urlsplit(url).netloc.lower()


def truncate_mid(text: str, limit: int = 16000) -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[: limit // 2] + "\n...[已截断]...\n" + text[-limit // 2 :]


def regexes(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return []


def load_patterns(app_cfg: AppConfig) -> list[str]:
    return list(app_cfg.rule_file("secret_patterns.yaml").read_text(encoding="utf-8").splitlines())


def base_urls_from_target(target: Target, scope, max_items: int = 300) -> list[str]:
    """生成待探测的基础 URL：显式 URL + 主域 http/https（范围过滤后）。"""
    urls: list[str] = []

    def add(u: str) -> None:
        u = (u or "").strip()
        if not u:
            return
        if u not in urls:
            urls.append(u)

    for u in target.urls:
        add(u)
    domain = (target.primary_domain or "").strip().lower().rstrip(".")
    if domain:
        add(f"https://{domain}/")
        add(f"http://{domain}/")
    allowed: list[str] = []
    for u in urls:
        if not urlsplit(u).scheme:
            u = "https://" + u
        if scope.check(u, record=False).allowed:
            if u not in allowed:
                allowed.append(u)
        if len(allowed) >= max_items:
            break
    return allowed


def relative_path(url: str) -> str:
    sp = urlsplit(url)
    path = sp.path or "/"
    if sp.query:
        path += "?" + sp.query
    return path


def header_map(headers: list[tuple[str, str]], *, cookie_names_only: bool = False) -> dict[str, str]:
    """将响应头转为小写键；重复头用分号连接。Set-Cookie 默认只保留属性/名称，不保留值。"""
    result: dict[str, str] = {}
    for key, value in headers or []:
        lk = str(key).lower()
        if lk == "set-cookie":
            if cookie_names_only:
                name = str(value).split(";", 1)[0].split("=", 1)[0].strip()
                value = name
            else:
                # 保留属性结构，值替换，避免指纹匹配读取 cookie 值。
                parts = [p.strip() for p in str(value).split(";") if p.strip()]
                if parts:
                    name = parts[0].split("=", 1)[0].strip()
                    attrs = "; ".join(parts[1:])
                    value = f"{name}=<redacted>" + (f"; {attrs}" if attrs else "")
        if lk in result and value not in result[lk].split("; "):
            result[lk] = result[lk] + "; " + value
        else:
            result.setdefault(lk, value)
    return result


def cookie_names(headers: list[tuple[str, str]]) -> list[str]:
    names: list[str] = []
    for key, value in headers or []:
        if str(key).lower() != "set-cookie":
            continue
        first = str(value).split(";", 1)[0]
        name = first.split("=", 1)[0].strip()
        if name and name not in names:
            names.append(name)
    return names


def header_cookie_names(headers: list[tuple[str, str]]) -> list[str]:
    return cookie_names(headers)


def count_wordlist(path) -> int:
    try:
        return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip() and not line.lstrip().startswith("#"))
    except OSError:
        return 0
