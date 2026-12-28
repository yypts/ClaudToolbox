"""Extension and project-manifest based language/framework detection.

Manifest files are read as inert text/JSON.  Nothing is imported or executed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

EXTENSION_LANGUAGE: dict[str, str] = {
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "js",
    ".ts": "ts",
    ".mts": "ts",
    ".cts": "ts",
    ".tsx": "ts",
    ".py": "py",
    ".pyw": "py",
    ".php": "php",
    ".phtml": "php",
    ".java": "java",
    ".go": "go",
    ".rb": "rb",
    ".rake": "rb",
    ".gemspec": "rb",
    ".cs": "cs",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
}

LANGUAGE_LABELS = {
    "js": "JavaScript",
    "ts": "TypeScript",
    "py": "Python",
    "php": "PHP",
    "java": "Java",
    "go": "Go",
    "rb": "Ruby",
    "cs": "C#",
    "c": "C",
    "cpp": "C++",
}

# tree-sitter-language-pack grammar ids used by the primary parser.
GRAMMAR_BY_EXTENSION = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".py": "python",
    ".pyw": "python",
    ".php": "php",
    ".phtml": "php",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".rake": "ruby",
    ".gemspec": "ruby",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
}

TEXTUAL_LANGUAGE = {
    "js": "javascript",
    "ts": "typescript",
    "py": "python",
    "php": "php",
    "java": "java",
    "go": "go",
    "rb": "ruby",
    "cs": "csharp",
    "c": "c",
    "cpp": "cpp",
}


def detect_language(path: str | Path) -> str | None:
    suffix = Path(path).suffix.lower()
    return EXTENSION_LANGUAGE.get(suffix)


def grammar_name(path: str | Path) -> str | None:
    suffix = Path(path).suffix.lower()
    return GRAMMAR_BY_EXTENSION.get(suffix)


def _read_small(path: Path, limit: int = 1_000_000) -> str:
    try:
        if not path.is_file() or path.is_symlink():
            return ""
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _frameworks_from_js(text: str) -> set[str]:
    found: set[str] = set()
    try:
        package = json.loads(text)
    except (ValueError, TypeError):
        return found
    dependencies: dict[str, str] = {}
    for key in ("dependencies", "devDependencies", "peerDependencies"):
        value = package.get(key) if isinstance(package, dict) else None
        if isinstance(value, dict):
            dependencies.update(value)
    names = " ".join(dependencies.keys()).lower()
    if "express" in names:
        found.add("express")
    if re.search(r"(^|\s)koa($|\s)", names):
        found.add("koa")
    if "fastify" in names:
        found.add("fastify")
    if "@nestjs/core" in names or "@nestjs/common" in names:
        found.add("nest")
    if re.search(r"(^|\s)next($|\s)", names):
        found.add("next")
    if "commander" in names or "yargs" in names:
        found.add("node-cli")
    if "socket.io" in names:
        found.add("socket.io")
    return found


def _frameworks_from_python(text: str) -> set[str]:
    lowered = text.lower()
    patterns = {
        "flask": r"\bflask\b",
        "django": r"\bdjango\b",
        "fastapi": r"\bfastapi\b",
        "tornado": r"\btornado\b",
        "sanic": r"\bsanic\b",
        "aiohttp": r"\baiohttp\b",
        "click": r"\bclick\b",
        "typer": r"\btyper\b",
        "celery": r"\bcelery\b",
        "apscheduler": r"\bapscheduler\b",
        "socketio": r"\bpython-socketio\b|\bflask-socketio\b",
    }
    return {name for name, pattern in patterns.items() if re.search(pattern, lowered)}


def _frameworks_from_composer(text: str) -> set[str]:
    lowered = text.lower()
    found: set[str] = set()
    if "laravel/framework" in lowered:
        found.add("laravel")
    if "topthink" in lowered:
        found.add("thinkphp")
    if "symfony/" in lowered:
        found.add("symfony")
    return found


def _frameworks_from_jvm(text: str) -> set[str]:
    lowered = text.lower()
    found: set[str] = set()
    if "spring-boot" in lowered or "spring-webmvc" in lowered or "spring-web" in lowered:
        found.add("spring")
    if "jersey" in lowered or "jakarta.ws.rs" in lowered or "javax.ws.rs" in lowered:
        found.add("jax-rs")
    if "javax.servlet" in lowered or "jakarta.servlet" in lowered:
        found.add("servlet")
    return found


def _frameworks_from_go(text: str) -> set[str]:
    lowered = text.lower()
    found: set[str] = set()
    if "gin-gonic/gin" in lowered:
        found.add("gin")
    if "labstack/echo" in lowered:
        found.add("echo")
    if "gofiber/fiber" in lowered:
        found.add("fiber")
    if "google.golang.org/grpc" in lowered:
        found.add("grpc")
    return found


def detect_project_frameworks(root: str | Path) -> list[str]:
    """Read well-known manifests without resolving or executing dependencies."""

    root = Path(root)
    found: set[str] = set()
    package = root / "package.json"
    if package.exists():
        found |= _frameworks_from_js(_read_small(package))
    requirements = root / "requirements.txt"
    if requirements.exists():
        found |= _frameworks_from_python(_read_small(requirements))
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        found |= _frameworks_from_python(_read_small(pyproject))
    composer = root / "composer.json"
    if composer.exists():
        found |= _frameworks_from_composer(_read_small(composer))
    for pom_name in ("pom.xml", "build.gradle", "build.gradle.kts"):
        pom = root / pom_name
        if pom.exists():
            found |= _frameworks_from_jvm(_read_small(pom))
    go_mod = root / "go.mod"
    if go_mod.exists():
        found |= _frameworks_from_go(_read_small(go_mod))
    return sorted(found)
