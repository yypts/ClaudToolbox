"""Core data model shared by the engine, presets and the CustomTkinter GUI.

Everything in this module is plain data.  Loading a preset never executes a
transform, waits on I/O or touches a network resource.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


@dataclass
class StagedFile:
    """A supporting file uploaded *before* the main payload (skeleton only).

    For example an ``.htaccess`` skeleton paired with a later image upload.
    Contents are never read from or executed by the pipeline; the explicit
    export dialog may save a staged skeleton as user-chosen text.
    """

    filename: str
    content: str
    content_type: str = "text/plain"


@dataclass
class UploadPayload:
    """Mutable values are never mutated in place: transforms return a copy."""

    filename: str = "shell.php"
    content_template: str = "{PAYLOAD}"
    content_type: str = "application/octet-stream"
    magic_prefix: bytes = b""
    target_context: str = "multipart"
    target_parser: str = "php"
    notes: str = ""
    # Optional staging data used by config-class transforms / race-condition
    # operation sequences.  Both remain text skeletons; nothing is executed.
    staged_files: list[StagedFile] = field(default_factory=list)
    race_steps: list[str] = field(default_factory=list)
    # Optional request skeleton override set by a transform (header/body shape).
    request_template: str = ""


@dataclass
class UploadVariant:
    id: str
    transform_chain: list[str]
    filename: str
    content_type: str
    magic_prefix: bytes
    content_template: str
    request_skeleton: str
    explanation: list[str]
    risk_note: str


@dataclass
class UploadTransform:
    id: str
    name: str
    category: str
    description: str
    applicable_when: list[str]
    parser_scope: list[str]
    transform_fn: Callable[[UploadPayload], UploadPayload]
    example: str
    risk_note: str
    source: str = "builtin"


@dataclass
class FilterAssumption:
    id: str
    name: str
    recommended_transforms: list[str]
    description: str
    conflicts_with: list[str] = field(default_factory=list)
    conflicts_with_transforms: list[str] = field(default_factory=list)
    conflict_message: str = ""


@dataclass
class UploadTemplate:
    id: str
    name: str
    category: str
    template: str
    description: str = ""
    parser_scope: list[str] = field(default_factory=list)
    context_scope: list[str] = field(default_factory=list)
    language_scope: list[str] = field(default_factory=list)
    assumption_scope: list[str] = field(default_factory=list)
    risk_note: str = ""
    triggers: list[str] = field(default_factory=list)


@dataclass
class Strategy:
    id: str
    name: str
    chain: list[str]
    description: str
    scenario: str = ""
    parser_scope: list[str] = field(default_factory=list)
    assumption_scope: list[str] = field(default_factory=list)


@dataclass
class CompletionItem:
    id: str
    prefix: str
    label: str
    insert: str
    kind: str = "template"
    parser_scope: list[str] = field(default_factory=list)
    context_scope: list[str] = field(default_factory=list)
    language_scope: list[str] = field(default_factory=list)
    assumption_scope: list[str] = field(default_factory=list)
    template_id: str = ""
