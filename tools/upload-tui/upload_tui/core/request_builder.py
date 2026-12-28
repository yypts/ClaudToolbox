"""Render HTTP request *skeletons*.

This module only concatenates text.  It does not import an HTTP client,
resolve a host, open a socket, or send anything.  Placeholders such as
``{TARGET_PATH}``, ``{PAYLOAD}``, ``{BOUNDARY}`` and ``__PARAM__`` remain for
the user to replace in an authorized environment.
"""

from __future__ import annotations

import json

from .model import UploadPayload
from .utils import escape_bytes

DEFAULT_BOUNDARY = "{BOUNDARY}"


def _content_type(payload: UploadPayload) -> str:
    return payload.content_type if payload.content_type else "{CONTENT_TYPE}"


def _magic(payload: UploadPayload) -> str:
    return escape_bytes(payload.magic_prefix) if payload.magic_prefix else ""


def render_request_template(template: str, payload: UploadPayload) -> str:
    """Substitute safe tokens while keeping payload placeholders untouched."""
    magic = _magic(payload)
    # Insert CONTENT_TEMPLATE last: anything inside the user template (for
    # example {FILENAME} or {MAGIC}) is literal content and must not be
    # silently rewritten by the request renderer.
    rendered = template.replace("{FILENAME}", payload.filename)
    rendered = rendered.replace("{CONTENT_TYPE}", _content_type(payload))
    rendered = rendered.replace("{MAGIC}", magic)
    rendered = rendered.replace("{BOUNDARY}", DEFAULT_BOUNDARY)
    rendered = rendered.replace("{CONTENT_TEMPLATE}", payload.content_template)
    return rendered


def _multipart_standard(payload: UploadPayload) -> str:
    body = _magic(payload) + payload.content_template
    return render_request_template(
        """POST {TARGET_PATH} HTTP/1.1
Host: {TARGET_HOST}
Content-Type: multipart/form-data; boundary={BOUNDARY}

--{BOUNDARY}
Content-Disposition: form-data; name="file"; filename="{FILENAME}"
Content-Type: {CONTENT_TYPE}

{MAGIC}{CONTENT_TEMPLATE}
--{BOUNDARY}--""",
        payload,
    )


def _multipart_staged(payload: UploadPayload) -> str:
    boundary = DEFAULT_BOUNDARY
    lines = [
        "POST {TARGET_PATH} HTTP/1.1",
        "Host: {TARGET_HOST}",
        f"Content-Type: multipart/form-data; boundary={boundary}",
        "",
    ]
    for staged in payload.staged_files:
        lines.extend(
            [
                f"--{boundary}",
                'Content-Disposition: form-data; name="file"; '
                f'filename="{staged.filename}"',
                f"Content-Type: {staged.content_type}",
                "",
                staged.content,
            ]
        )
    # Config-only preview: when the visible content is exactly the last
    # staged config, do not pretend a second payload upload happened.
    config_only = bool(payload.staged_files) and (
        payload.content_template.rstrip("\n")
        == payload.staged_files[-1].content.rstrip("\n")
    )
    if not config_only:
        lines.extend(
            [
                f"--{boundary}",
                'Content-Disposition: form-data; name="file"; '
                f'filename="{payload.filename}"',
                f"Content-Type: {_content_type(payload)}",
                "",
                _magic(payload) + payload.content_template,
            ]
        )
    lines.append(f"--{boundary}--")
    return "\n".join(lines)


def _raw(payload: UploadPayload) -> str:
    return render_request_template(
        """POST {TARGET_PATH} HTTP/1.1
Host: {TARGET_HOST}
Content-Type: {CONTENT_TYPE}
Content-Length: {CONTENT_LENGTH}

{MAGIC}{CONTENT_TEMPLATE}""",
        payload,
    )


def _json_body(payload: UploadPayload) -> str:
    # Keep the user content behind a sentinel until all request-level tokens
    # have been substituted, so {FILENAME} inside content is not rewritten.
    sentinel = "__CONTENT_TEMPLATE_TOKEN__"
    body = {
        "filename": "{FILENAME}",
        "content_type": "{CONTENT_TYPE}",
        "content": "{MAGIC}" + sentinel,
    }
    rendered = render_request_template(
        """POST {TARGET_PATH} HTTP/1.1
Host: {TARGET_HOST}
Content-Type: application/json
Content-Length: {CONTENT_LENGTH}

""" + json.dumps(body, ensure_ascii=False, indent=2),
        payload,
    )
    return rendered.replace(sentinel, payload.content_template)


def _base64_body(payload: UploadPayload) -> str:
    return render_request_template(
        """POST {TARGET_PATH} HTTP/1.1
Host: {TARGET_HOST}
Content-Type: text/plain
Content-Length: {CONTENT_LENGTH}

filename={FILENAME}
content_type={CONTENT_TYPE}
content_base64=base64({MAGIC}{CONTENT_TEMPLATE})""",
        payload,
    )


def _race_sequence(payload: UploadPayload) -> str:
    lines = [
        "# 竞争条件操作序列骨架（仅人工在授权环境验证；不自动执行、不生成并发脚本）",
    ]
    for index, step in enumerate(payload.race_steps, start=1):
        lines.append(f"{index}. {step}")
    return "\n".join(lines)


def build_request_skeleton(payload: UploadPayload) -> str:
    """Build a text skeleton according to the staged/race/context state."""
    if payload.race_steps:
        return _race_sequence(payload)
    if payload.staged_files:
        return _multipart_staged(payload)
    if payload.request_template:
        return render_request_template(payload.request_template, payload)
    context = (payload.target_context or "multipart").lower()
    if context == "raw":
        return _raw(payload)
    if context == "json":
        return _json_body(payload)
    if context == "base64":
        return _base64_body(payload)
    return _multipart_standard(payload)
