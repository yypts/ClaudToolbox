"""Built-in template-engine plugins and lookup helpers."""

from __future__ import annotations

import re

from .base import EngineDefinition, ProfileEngine, TemplateEngine
from .jinja2 import ENGINE as _jinja2
from .twig import ENGINE as _twig
from .smarty import ENGINE as _smarty
from .freemarker import ENGINE as _freemarker
from .velocity import ENGINE as _velocity
from .thymeleaf import ENGINE as _thymeleaf
from .spel import ENGINE as _spel
from .ognl import ENGINE as _ognl
from .mvel import ENGINE as _mvel
from .jexl import ENGINE as _jexl
from .groovy import ENGINE as _groovy
from .erb import ENGINE as _erb
from .ejs import ENGINE as _ejs
from .handlebars import ENGINE as _handlebars
from .mustache import ENGINE as _mustache
from .razor import ENGINE as _razor
from .pug import ENGINE as _pug
from .django import ENGINE as _django
from .tornado import ENGINE as _tornado
from .mako import ENGINE as _mako
from .nunjucks import ENGINE as _nunjucks
from .pebble import ENGINE as _pebble

ENGINE_ORDER: tuple[str, ...] = (
    "jinja2",
    "twig",
    "smarty",
    "freemarker",
    "velocity",
    "thymeleaf",
    "spel",
    "ognl",
    "mvel",
    "jexl",
    "groovy",
    "erb",
    "ejs",
    "handlebars",
    "mustache",
    "razor",
    "pug",
    "django",
    "tornado",
    "mako",
    "nunjucks",
    "pebble",
)

_BUILTIN = (
    _jinja2,
    _twig,
    _smarty,
    _freemarker,
    _velocity,
    _thymeleaf,
    _spel,
    _ognl,
    _mvel,
    _jexl,
    _groovy,
    _erb,
    _ejs,
    _handlebars,
    _mustache,
    _razor,
    _pug,
    _django,
    _tornado,
    _mako,
    _nunjucks,
    _pebble,
)

ENGINES: dict[str, TemplateEngine] = {engine.id: engine for engine in _BUILTIN}

_ALIASES = {
    "jinja": "jinja2",
    "jinja2": "jinja2",
    "twig": "twig",
    "smarty": "smarty",
    "freemarker": "freemarker",
    "free-marker": "freemarker",
    "velocity": "velocity",
    "thymeleaf": "thymeleaf",
    "spel": "spel",
    "springel": "spel",
    "spring-el": "spel",
    "spring": "spel",
    "ognl": "ognl",
    "mvel": "mvel",
    "jexl": "jexl",
    "groovy": "groovy",
    "erb": "erb",
    "ejs": "ejs",
    "handlebars": "handlebars",
    "hbs": "handlebars",
    "mustache": "mustache",
    "razor": "razor",
    "pug": "pug",
    "jade": "pug",
    "django": "django",
    "djangotemplates": "django",
    "dtl": "django",
    "tornado": "tornado",
    "mako": "mako",
    "nunjucks": "nunjucks",
    "pebble": "pebble",
}


def _normalise(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.strip().lower())


def resolve_engine_name(value: str | None) -> str | None:
    """Resolve an engine id, display name or common alias."""

    if not value:
        return None
    key = _normalise(value)
    for engine in ENGINES.values():
        if key in {_normalise(engine.id), _normalise(engine.name)}:
            return engine.id
    if key in _ALIASES:
        return _ALIASES[key]
    return None


def make_yaml_engine(data: dict[str, object]) -> ProfileEngine:
    """Create a generic profile engine from YAML/JSON data."""

    required = ("id", "name", "language", "family", "primary_open", "primary_close")
    missing = [key for key in required if not data.get(key)]
    if missing:
        raise ValueError("missing engine fields: " + ", ".join(missing))

    def as_tuple(key: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
        value = data.get(key, default)
        if value is None:
            return ()
        if isinstance(value, str):
            return (value,)
        return tuple(str(item) for item in value)

    probe_exprs = as_tuple("probe_exprs") or as_tuple("probes")
    engine_id = str(data["id"])
    definition = EngineDefinition(
        id=engine_id,
        name=str(data["name"]),
        language=str(data["language"]),
        family=str(data["family"]),
        primary_open=str(data["primary_open"]),
        primary_close=str(data["primary_close"]),
        probe_exprs=probe_exprs,
        comment=str(data.get("comment", "")),
        concat_pattern=str(data.get("concat_pattern", "{a} + {b}")),
        attr_pattern=str(data.get("attr_pattern", "{obj}.{attr}")),
        call_pattern=str(data.get("call_pattern", "{name}({args})")),
        keywords=as_tuple("keywords"),
        syntax_variants=as_tuple("syntax_variants"),
        sandbox_text=str(data.get("sandbox_text", data.get("sandbox_notes", ""))),
        filter_profile=str(data.get("filter_profile", "jinja")),
        supported_syntaxes=as_tuple("supported_syntaxes"),
        wrap_template=str(data.get("wrap_template", "")),
        syntax_label_text=str(data.get("syntax_label_text", "")),
        filter_overrides=dict(data.get("filter_overrides") or {}),
    )
    return ProfileEngine(definition)


__all__ = [
    "ENGINE_ORDER",
    "ENGINES",
    "EngineDefinition",
    "ProfileEngine",
    "TemplateEngine",
    "make_yaml_engine",
    "resolve_engine_name",
]
