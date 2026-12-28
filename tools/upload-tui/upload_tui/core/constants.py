"""Presentation-neutral labels and ordering for built-in preset data."""

from __future__ import annotations

TRANSFORM_CATEGORY_ORDER = [
    "extension",
    "content_type",
    "magic",
    "polyglot",
    "config",
    "path",
    "race",
    "encoding",
]
TRANSFORM_CATEGORY_LABELS = {
    "extension": "A · 扩展名绕过",
    "content_type": "B · Content-Type 绕过",
    "magic": "C · 魔术字节 / 文件头",
    "polyglot": "D · 图片马 / Polyglot",
    "config": "E · 配置类上传",
    "path": "F · 路径穿越 / 文件名注入",
    "race": "G · 竞争条件（仅骨架）",
    "encoding": "I · 编码 / 传输变异",
    "custom": "J · 自定义技术",
}

TEMPLATE_CATEGORY_ORDER = [
    "request",
    "filename",
    "content_type",
    "magic",
    "polyglot",
    "config",
    "race",
    "webshell",
    "param",
    "encoding",
    "obfuscation",
    "image",
]
TEMPLATE_CATEGORY_LABELS = {
    "request": "请求骨架",
    "filename": "文件名模板",
    "content_type": "Content-Type 模板",
    "magic": "魔术字节模板",
    "polyglot": "图片马 / Polyglot",
    "config": "配置类模板",
    "race": "竞争条件操作序列",
    "webshell": "马骨架模板",
    "param": "参数接收模板",
    "encoding": "编码模板",
    "obfuscation": "混淆模板",
    "image": "图片马合成模板",
}

TARGET_CONTEXTS = [
    ("multipart 表单", "multipart"),
    ("Base64 文本", "base64"),
    ("JSON 字段", "json"),
    ("原始请求体", "raw"),
]
CONTEXT_IDS = [value for _label, value in TARGET_CONTEXTS]
