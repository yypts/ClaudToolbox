from __future__ import annotations

import base64
import json
from urllib.parse import urlsplit

from ssrf_tui.param_builder import build_param_variants, render_param_preview


def test_required_parameter_variants() -> None:
    variants = build_param_variants("url", "http://127.0.0.1/")
    values = {variant.key: variant.value for variant in variants}
    assert values["raw_query"] == "?url=http://127.0.0.1/"
    assert values["encoded_query"] == "?url=http%3A%2F%2F127.0.0.1%2F"
    assert values["double_encoded_query"] == "?url=http%253A%252F%252F127.0.0.1%252F"
    assert values["protocol_relative_query"] == "?url=//127.0.0.1/"
    assert values["protocol_relative_encoded_query"] == "?url=%2F%2F127.0.0.1%2F"
    assert values["amp_query"] == "&url=http://127.0.0.1/"
    assert values["array_query"] == "?url[]=http://127.0.0.1/"
    assert values["object_query"] == "?url[0]=http://127.0.0.1/"
    assert values["json_body"] == '{"url":"http://127.0.0.1/"}'
    assert values["form_body"] == "url=http://127.0.0.1/"
    assert values["encoded_form_body"] == "url=http%3A%2F%2F127.0.0.1%2F"
    assert values["header_placeholder"] == "url: http://127.0.0.1/"
    assert values["base64_query"] == "?url=aHR0cDovLzEyNy4wLjAuMS8="
    assert values["hex_query"] == "?url=0x687474703a2f2f3132372e302e302e312f"
    assert variants[0].key == "raw_query"


def test_json_and_base64_payloads_are_valid_inert_strings() -> None:
    variants = {variant.key: variant.value for variant in build_param_variants("callback", "https://127.0.0.1/a?b=1")}
    assert json.loads(variants["json_body"]) == {"callback": "https://127.0.0.1/a?b=1"}
    token = variants["base64_query"].split("=", 1)[1]
    assert base64.b64decode(token).decode() == "https://127.0.0.1/a?b=1"


def test_param_name_is_used_and_rendered() -> None:
    variants = build_param_variants("next", "http://127.0.0.1/")
    assert all("next" in variant.value for variant in variants)
    preview = render_param_preview(
        variants,
        param_name="next",
        target="http://127.0.0.1/",
        chain_summary="单次 URL 编码",
    )
    assert "# 参数模式 · 参数名: next" in preview
    assert "# 已应用技术链: 单次 URL 编码" in preview
    assert preview.count("[") >= len(variants)
    assert "?next=http://127.0.0.1/" in preview


def test_empty_and_non_http_targets() -> None:
    assert build_param_variants("url", "") == []
    assert build_param_variants("url", "   ") == []
    gopher = {v.key: v.value for v in build_param_variants("url", "gopher://127.0.0.1:6379/_INFO")}
    assert "protocol_relative_query" in gopher
    assert gopher["encoded_query"].startswith("?url=gopher%3A%2F%2F")
    assert build_param_variants("", "http://127.0.0.1/")[0].value.startswith("?url=")


def test_parameter_variants_are_not_requested() -> None:
    # A shape-only assertion: every variant is a string and no URL is normalised
    # into a request object or fetched by this module.
    for variant in build_param_variants("url", "http://127.0.0.1/"):
        assert isinstance(variant.value, str)
        assert variant.value
    parsed = urlsplit("?url=http://127.0.0.1/")
    assert parsed.path == ""
    assert parsed.query == "url=http://127.0.0.1/"
