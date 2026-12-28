"""Language/framework entry-point detection.

The built-in detectors recognise common route/CLI/event/scheduled/serverless
patterns contextually (class controllers, decorators, route call arguments).
A data-driven regex engine adds the rules in entries.yaml and user extensions.
No framework code or target module is imported.
"""
from __future__ import annotations

import re
from collections import defaultdict
from pathlib import PurePosixPath

from ..core.model import EntryPoint, FunctionDef
from ..core.registry import RuleRegistry
from ..parser.base import FileAnalysis
from ..parser.fallback_parser import MaskedSource, _split_top_level
from .symbols import SymbolIndex

JS_ROUTE_METHODS = "get|post|put|patch|delete|all|use|on|once|addListener|addEventListener|schedule"
JS_HANDLER_REF = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$")
STRICT_HANDLER_REF = re.compile(r"^[A-Za-z_$][\w$]*(?:\s*(?:\.|::|->)\s*[A-Za-z_$][\w$]*)*$")
PY_ROUTE_DEC = re.compile(
    r"^@(?P<receiver>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.(?P<method>route|get|post|put|delete|patch|websocket)\s*\(\s*(?P<quote>['\"])(?P<route>[^'\"]+)(?P=quote)"
)
PY_EVENT_DEC = re.compile(
    r"^@(?P<receiver>[A-Za-z_]\w*)\.on\s*\(\s*['\"](?P<event>[^'\"]+)['\"]"
)
SPRING_MAPPING = re.compile(r"^@(?P<kind>Get|Post|Put|Delete|Patch)Mapping\b")
SPRING_REQUEST = re.compile(r"^@RequestMapping\b")
SPRING_REQUEST_METHOD = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)")
JAX_METHODS = {"GET": "GET", "POST": "POST", "PUT": "PUT", "DELETE": "DELETE", "PATCH": "PATCH", "HEAD": "HEAD"}


def _unquote(expression: str) -> str | None:
    text = (expression or "").strip()
    if not text:
        return None
    match = re.fullmatch(
        r"(?P<prefix>[A-Za-z]{0,2})(?P<quote>['\"`])(?P<body>.*)(?P=quote)",
        text,
        re.S,
    )
    if not match:
        return None
    if match.group("prefix") and not re.fullmatch(r"[rRbBuUfF]{0,2}", match.group("prefix")):
        return None
    body = match.group("body")
    return body


def _join_route(base: str, route: str) -> str:
    base = (base or "").strip()
    route = (route or "").strip()
    if not base:
        return route or "/"
    if not route:
        return base
    if base.endswith("/") and route.startswith("/"):
        return base[:-1] + route
    if not base.endswith("/") and not route.startswith("/"):
        return base + "/" + route
    return base + route


def _line_text(texts: dict[str, str], file: str, line: int) -> str:
    lines = texts.get(file, "").splitlines()
    return lines[line - 1].strip() if 1 <= line <= len(lines) else ""


def _inline_js(expression: str) -> bool:
    stripped = expression.strip()
    return "=>" in stripped or bool(
        re.match(r"(?:async\s+)?function\b", stripped)
    )


class EntryDetector:
    def __init__(
        self,
        registry: RuleRegistry,
        index: SymbolIndex,
        analyses: dict[str, FileAnalysis],
        texts: dict[str, str],
        frameworks: list[str],
    ) -> None:
        self.registry = registry
        self.index = index
        self.analyses = analyses
        self.texts = texts
        self.frameworks = list(frameworks)
        self.framework_set = set(frameworks)
        self.entries: list[EntryPoint] = []
        self._entry_keys: set[tuple[str, str, str]] = set()
        self._specialized_function_kinds: set[tuple[str, str]] = set()
        self._used_inline: set[str] = set()
        self._stub_count = 0
        self._current_file = ""

    # ------------------------------------------------------------------ public
    def detect(self) -> list[EntryPoint]:
        for file in sorted(self.analyses):
            self._current_file = file
            analysis = self.analyses[file]
            language = analysis.file.language
            if language in {"js", "ts"}:
                self._detect_js(file, analysis)
            elif language == "py":
                self._detect_python(file, analysis)
            elif language == "php":
                self._detect_php(file, analysis)
            elif language == "java":
                self._detect_java(file, analysis)
            elif language == "go":
                self._detect_go(file, analysis)
            elif language == "cs":
                self._detect_cs(file, analysis)
            elif language in {"c", "cpp"}:
                self._detect_c_main(file, analysis)
        # Data-driven configurable rules run after contextual detectors.
        self._apply_generic_rules()
        self._finalize()
        return self.entries

    # ------------------------------------------------------------- bookkeeping
    def _module_strings(self, file: str) -> set[str]:
        analysis = self.analyses.get(file)
        if analysis is None:
            return set()
        return {binding.module.lower() for binding in analysis.imports if binding.module}

    def _add(
        self,
        *,
        function: FunctionDef,
        kind: str,
        framework: str,
        route: str,
        handler_name: str,
        line: int,
        decorator_or_call: str,
        confidence: str,
        notes: str = "",
        origin: str = "specialized",
    ) -> EntryPoint | None:
        route = (route or "").strip()
        key = (function.id, kind, route)
        if key in self._entry_keys:
            return None
        if origin == "builtin" and (function.id, kind) in self._specialized_function_kinds:
            return None
        if confidence not in {"high", "medium", "low"}:
            confidence = "medium"
        entry = EntryPoint(
            id="",
            function=function.id,
            kind=kind,
            framework=framework,
            route=route or kind,
            handler_name=handler_name or function.name,
            # Registration file/line (may differ from the handler's file for
            # e.g. Laravel routes/web.php or Django urls.py).
            file=self._current_file or function.file,
            line=line,
            decorator_or_call=decorator_or_call[:400],
            confidence=confidence,
            notes=notes[:1000],
        )
        self.entries.append(entry)
        self._entry_keys.add(key)
        if origin == "specialized":
            self._specialized_function_kinds.add((function.id, kind))
        return entry

    def _has_specialized(self, function: FunctionDef, kind: str) -> bool:
        return (function.id, kind) in self._specialized_function_kinds

    def _stub_function(
        self,
        file: str,
        name: str,
        line: int,
        class_name: str | None = None,
    ) -> FunctionDef:
        analysis = self.analyses.get(file)
        if analysis is None:
            raise KeyError(file)
        clean = re.sub(r"[^A-Za-z0-9_$.<>@]", "_", name or f"<handler@{line}>").strip("_")
        if not clean:
            clean = f"<handler@{line}>"
        qualified = f"{class_name}.{clean}" if class_name else clean
        base_id = f"{file}::{qualified}"
        function_id = base_id
        if function_id in self.index.functions:
            function_id = f"{base_id}#entryL{line}"
        existing = self.index.functions.get(function_id)
        if existing is not None:
            return existing
        # Re-use a function on the exact same line with the same name first.
        for candidate in analysis.functions:
            if candidate.name == clean and candidate.line_start == line:
                return candidate
        function = FunctionDef(
            id=function_id,
            file=file,
            language=analysis.file.language,
            name=clean,
            qualified_name=qualified,
            kind="method" if class_name else "function",
            line_start=line,
            line_end=line,
            params=[],
            decorators=[],
            is_exported=False,
            is_async=False,
            body_text="Entry handler reference; the definition was not resolved in analyzed files.",
            enclosing_class=class_name,
            is_synthetic=True,
            is_stub=True,
        )
        analysis.functions.append(function)
        self.index.by_file.setdefault(file, []).append(function)
        self.index.functions[function_id] = function
        self._stub_count += 1
        return function

    def _resolve_or_stub(
        self,
        file: str,
        handler_ref: str,
        *,
        receiver: str = "",
        class_hint: str = "",
        fallback_name: str = "",
        line: int = 1,
        display_name: str = "",
    ) -> tuple[FunctionDef, str]:
        target = None
        note = ""
        if handler_ref:
            target, note = self.index.resolve_handler(
                file, handler_ref, receiver=receiver, class_hint=class_hint
            )
        if target is not None:
            return target, note
        candidate_name = fallback_name or handler_ref or display_name or f"<handler@{line}>"
        # Last conservative same-file match by simple name.
        simple = re.split(r"\.|::|->", candidate_name)[-1].lstrip("$")
        if simple:
            candidate = self.index.function_in_file(file, simple)
            if candidate is not None:
                return candidate, "同名函数模糊匹配（需人工确认）"
        function = self._stub_function(
            file, candidate_name, line, class_name=class_hint or None
        )
        return function, note or "未找到项目内定义，已创建边界节点"

    # ================================================================= JS/TS
    def _js_scan(self, file: str):
        text = self.texts.get(file, "")
        try:
            masked = MaskedSource(text, "js")
        except Exception:
            return
        method_re = re.compile(
            r"(?<![A-Za-z0-9_$])(?P<receiver>[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\.\s*(?P<method>"
            + JS_ROUTE_METHODS
            + r")\s*\("
        )
        for match in method_re.finditer(masked.masked):
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            raw_args = text[open_paren + 1 : close_paren]
            masked_args = masked.masked[open_paren + 1 : close_paren]
            yield {
                "receiver": re.sub(r"\s+", "", match.group("receiver")),
                "method": match.group("method"),
                "args": _split_top_level(raw_args, masked_args),
                "line": masked.line_of(open_paren),
                "close_line": masked.line_of(close_paren),
            }
        timer_re = re.compile(
            r"(?<![A-Za-z0-9_$])(?P<name>setTimeout|setInterval)\s*\("
        )
        for match in timer_re.finditer(masked.masked):
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            raw_args = text[open_paren + 1 : close_paren]
            masked_args = masked.masked[open_paren + 1 : close_paren]
            yield {
                "receiver": "",
                "method": match.group("name"),
                "args": _split_top_level(raw_args, masked_args),
                "line": masked.line_of(open_paren),
                "close_line": masked.line_of(close_paren),
            }

    def _js_route_receiver_ok(self, receiver: str) -> bool:
        simple = receiver.split(".")[-1].lstrip("$").lower()
        if simple in {
            "app",
            "router",
            "server",
            "fastify",
            "api",
            "route",
            "routes",
        }:
            return True
        return bool(re.search(r"(?:router|routes|server|fastify|api)$", simple))

    def _js_route_framework(self, file: str, receiver: str) -> str:
        modules = self._module_strings(file)
        simple = receiver.lower()
        if "fastify" in simple:
            return "fastify"
        for framework, needles in (
            ("fastify", ("fastify",)),
            ("express", ("express",)),
            ("koa", ("koa",)),
            ("nest", ("@nestjs/core", "@nestjs/common")),
        ):
            if any(needle in module for module in modules for needle in needles):
                return framework
        if "fastify" in self.framework_set:
            return "fastify"
        if "express" in self.framework_set:
            return "express"
        if "koa" in self.framework_set:
            return "koa"
        return "js-router"

    def _find_inline_js_function(
        self, file: str, call_line: int, close_line: int
    ) -> FunctionDef | None:
        analysis = self.analyses.get(file)
        if analysis is None:
            return None
        candidates = [
            function
            for function in analysis.functions
            if function.name.startswith("<handler@")
            and function.id not in self._used_inline
            and call_line - 1 <= function.line_start <= close_line + 1
        ]
        candidates.sort(key=lambda fn: (fn.line_start, fn.line_end))
        if candidates:
            function = candidates[0]
            self._used_inline.add(function.id)
            return function
        return None

    def _js_handler(
        self,
        file: str,
        expression: str,
        call_line: int,
        close_line: int,
        *,
        allow_stub: bool = True,
    ) -> tuple[FunctionDef | None, str, str]:
        expression = expression.strip()
        if not expression:
            return None, "<handler>", "缺少 handler 参数"
        if _inline_js(expression):
            function = self._find_inline_js_function(file, call_line, close_line)
            if function is not None:
                return function, function.name, "内联箭头/函数回调"
            if allow_stub:
                stub = self._stub_function(
                    file, f"<inline@{call_line}>", call_line
                )
                return stub, stub.name, "内联回调（降级模式未单独建函数节点）"
            return None, "<inline>", "内联回调"
        if JS_HANDLER_REF.match(expression):
            target, note = self.index.resolve_handler(file, expression)
            if target is not None:
                return target, expression, note
            if allow_stub:
                target, note = self._resolve_or_stub(
                    file,
                    expression,
                    line=call_line,
                    display_name=expression,
                )
                return target, expression, note
            return None, expression, note
        return None, expression, "handler 表达式不是命名引用或内联函数"

    def _detect_js(self, file: str, analysis: FileAnalysis) -> None:
        # Framework-specific serverless/page conventions first.
        self._js_next_entries(file, analysis)
        # Route, middleware, event, cron and timer registration calls.
        for call in list(self._js_scan(file)):
            receiver = call["receiver"]
            method = call["method"]
            args = call["args"]
            line = call["line"]
            close_line = call["close_line"]
            call_line_text = _line_text(self.texts, file, line)
            if method in {"get", "post", "put", "patch", "delete", "all"}:
                if not receiver or not self._js_route_receiver_ok(receiver):
                    continue
                if len(args) < 2:
                    continue
                route = _unquote(args[0])
                if route is None:
                    continue
                handler, handler_name, note = self._js_handler(
                    file, args[-1], line, close_line
                )
                if handler is None:
                    continue
                framework = self._js_route_framework(file, receiver)
                confidence = "high" if framework in {"express", "koa", "fastify"} else "medium"
                self._add(
                    function=handler,
                    kind="http_route",
                    framework=framework,
                    route=f"{method.upper()} {route}",
                    handler_name=handler_name,
                    line=line,
                    decorator_or_call=call_line_text,
                    confidence=confidence,
                    notes=f"{receiver}.{method} 路由注册；{note}",
                )
            elif method == "use":
                if not receiver or not self._js_route_receiver_ok(receiver) or not args:
                    continue
                path = _unquote(args[0]) if len(args) >= 2 else None
                if len(args) >= 2 and path is None:
                    continue
                handler_expr = args[-1]
                if handler_expr.startswith(("(", "{")) and not _inline_js(handler_expr) and not JS_HANDLER_REF.match(handler_expr):
                    # e.g. app.use(express.json()) — a middleware factory call, not a handler ref.
                    if "(" in handler_expr and not _inline_js(handler_expr):
                        continue
                handler, handler_name, note = self._js_handler(
                    file, handler_expr, line, close_line
                )
                if handler is None:
                    continue
                framework = self._js_route_framework(file, receiver)
                route_label = f"middleware:{path}" if path is not None else f"middleware:{handler_name}"
                self._add(
                    function=handler,
                    kind="middleware",
                    framework=framework,
                    route=route_label,
                    handler_name=handler_name,
                    line=line,
                    decorator_or_call=call_line_text,
                    confidence="high" if framework in {"express", "koa", "fastify"} else "medium",
                    notes=f"{receiver}.use 中间件；{note}",
                )
            elif method in {"on", "once", "addListener", "addEventListener"}:
                if len(args) < 2:
                    continue
                event = _unquote(args[0])
                if event is None:
                    continue
                handler, handler_name, note = self._js_handler(
                    file, args[-1], line, close_line
                )
                if handler is None:
                    continue
                self._add(
                    function=handler,
                    kind="event_listener",
                    framework="js-events",
                    route=f"event:{event}",
                    handler_name=handler_name,
                    line=line,
                    decorator_or_call=call_line_text,
                    confidence="medium",
                    notes=f"事件监听；{note}",
                )
            elif method == "schedule":
                # cron.schedule('* * * * *', handler) / scheduler.schedule(handler)
                if not args:
                    continue
                handler_expr = args[-1]
                schedule_label = ""
                if len(args) >= 2:
                    label = _unquote(args[0])
                    schedule_label = label or args[0]
                    if not label and not JS_HANDLER_REF.match(args[0]):
                        continue
                else:
                    continue
                handler, handler_name, note = self._js_handler(
                    file, handler_expr, line, close_line
                )
                if handler is None:
                    continue
                self._add(
                    function=handler,
                    kind="scheduled",
                    framework="js-scheduler",
                    route=f"scheduled:{schedule_label}",
                    handler_name=handler_name,
                    line=line,
                    decorator_or_call=call_line_text,
                    confidence="medium" if "cron" in receiver.lower() else "low",
                    notes=f"schedule 注册；{note}",
                )
            elif method in {"setTimeout", "setInterval"}:
                if not args or _unquote(args[0]) is not None:
                    # String timers are code_exec sinks, not function entries.
                    continue
                handler, handler_name, note = self._js_handler(
                    file, args[0], line, close_line
                )
                if handler is None:
                    continue
                self._add(
                    function=handler,
                    kind="scheduled",
                    framework="js-timers",
                    route=f"scheduled:{method}",
                    handler_name=handler_name,
                    line=line,
                    decorator_or_call=call_line_text,
                    confidence="low",
                    notes=f"{method} 非字符串回调；低置信度；{note}",
                )

        # CLI markers and exported non-page functions (low confidence).
        for function in list(analysis.functions):
            if "process.argv" in function.body_text and not any(
                entry.function == function.id and entry.kind == "cli" for entry in self.entries
            ):
                self._add(
                    function=function,
                    kind="cli",
                    framework="node-cli",
                    route=f"cli:{PurePosixPath(file).stem}",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="low",
                    notes="函数读取 process.argv；脚本入口为低置信度推断",
                )

        # Alt-syntax Next.js pages/api uses one default handler; done above.

        # CommonJS/ESM exported handler conventions.
        if not re.search(r"(?:^|/)pages/|(?:^|/)app/", file):
            modules = self._module_strings(file)
            for function in list(analysis.functions):
                if not function.is_exported or function.is_synthetic:
                    continue
                if function.enclosing_class is not None:
                    continue
                if any(entry.function == function.id for entry in self.entries):
                    continue
                if function.name == "handler" and (
                    any(module in modules for module in {"serverless", "lambda"})
                    or re.search(r"(?:^|/)(?:functions|lambda|handlers)/", file)
                ):
                    self._add(
                        function=function,
                        kind="serverless",
                        framework="serverless",
                        route=f"handler:{file}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=_line_text(self.texts, file, function.line_start),
                        confidence="medium",
                        notes="导出 handler；serverless 约定",
                    )
                    continue
                if function.name in {"handler", "lambda", "main"}:
                    # Covered below by the generic exported_handler low entry.
                    pass
                self._add(
                    function=function,
                    kind="exported_handler",
                    framework="js-module",
                    route=f"export:{function.qualified_name}",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="low",
                    notes="导出/模块函数的通用入口推断；低置信度，需人工确认",
                )

    def _js_next_entries(self, file: str, analysis: FileAnalysis) -> None:
        path = file.replace("\\", "/")
        pure = PurePosixPath(path)
        name = pure.name
        # App Router route handlers: app/api/**/route.(js|ts)
        app_match = re.search(r"(?:^|/)app/api/(.*)/route\.(?:js|ts|jsx|tsx)$", path)
        if not app_match:
            app_match = re.search(r"^app/api/(.*)/route\.(?:js|ts|jsx|tsx)$", path)
        if app_match or re.search(r"^app/api/route\.(?:js|ts|jsx|tsx)$", path):
            segments = (app_match.group(1).split("/") if app_match and app_match.group(1) else [])
            route = "/api" + ("/" + "/".join(self._next_segment(seg) for seg in segments) if segments else "")
            for function in analysis.functions:
                if function.enclosing_class is not None:
                    continue
                if function.name.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                    self._add(
                        function=function,
                        kind="http_route",
                        framework="next",
                        route=f"{function.name.upper()} {route}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=_line_text(self.texts, file, function.line_start),
                        confidence="high" if function.is_exported else "medium",
                        notes="Next.js App Router 路由文件导出",
                    )
        # Pages API default export.
        pages_api = re.search(r"(?:^|/)pages/api/(?P<rest>.+)\.(?:js|ts|jsx|tsx)$", path)
        if pages_api:
            rest = pages_api.group("rest").split("/")
            if rest and rest[-1] == "index":
                rest = rest[:-1]
            route = "/api" + ("/" + "/".join(self._next_segment(seg) for seg in rest) if rest else "")
            candidates = [
                function
                for function in analysis.functions
                if function.enclosing_class is None
                and function.kind in {"function", "arrow_func"}
                and (function.is_exported or function.name.startswith("<default@"))
            ]
            preferred = [fn for fn in candidates if fn.name == "handler"] or candidates
            if preferred:
                function = preferred[0]
                self._add(
                    function=function,
                    kind="serverless",
                    framework="next",
                    route=route,
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="high" if len(candidates) == 1 or function.name == "handler" else "medium",
                    notes="Next.js pages/api 默认导出",
                )
        # getServerSideProps / getStaticProps in page files.
        if re.search(r"(?:^|/)pages/", path) and not pages_api:
            for function in analysis.functions:
                if function.name in {"getServerSideProps", "getStaticProps", "getStaticPaths"}:
                    page = self._next_page_route(path)
                    self._add(
                        function=function,
                        kind="serverless",
                        framework="next",
                        route=f"ssr:{page}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=_line_text(self.texts, file, function.line_start),
                        confidence="medium",
                        notes="Next.js SSR 数据函数",
                    )

    @staticmethod
    def _next_segment(segment: str) -> str:
        if segment.startswith("[[...") and segment.endswith("]]"):
            return "*" + segment[5:-2]
        if segment.startswith("[...") and segment.endswith("]"):
            return "*" + segment[4:-1]
        if segment.startswith("[") and segment.endswith("]"):
            return ":" + segment[1:-1]
        return segment

    def _next_page_route(self, path: str) -> str:
        match = re.search(r"(?:^|/)pages/(?P<rest>.+)\.(?:js|ts|jsx|tsx)$", path)
        if not match:
            return "/"
        rest = match.group("rest").split("/")
        if rest and rest[-1] == "index":
            rest = rest[:-1]
        return "/" + "/".join(self._next_segment(seg) for seg in rest)

    # ================================================================= Python
    def _python_framework(self, file: str) -> str:
        modules = self._module_strings(file)
        for framework in ("fastapi", "flask", "django", "tornado", "sanic", "aiohttp", "quart"):
            if any(framework in module for module in modules):
                return framework
        for framework in ("fastapi", "flask", "django", "tornado", "sanic", "aiohttp", "quart"):
            if framework in self.framework_set:
                return framework
        return "python-web"

    def _detect_python(self, file: str, analysis: FileAnalysis) -> None:
        modules = self._module_strings(file)
        framework = self._python_framework(file)
        for function in analysis.functions:
            # Decorator-based routes/events/scheduling/CLI.
            for decorator in function.decorators:
                first_line = decorator.strip().splitlines()[0].strip() if decorator.strip() else ""
                route_match = PY_ROUTE_DEC.match(first_line)
                if route_match and route_match.group("method") != "websocket":
                    method = route_match.group("method")
                    route = route_match.group("route")
                    methods: list[str]
                    if method == "route":
                        methods = self._decorator_methods(decorator) or ["GET"]
                    else:
                        methods = [method.upper()]
                    handler_framework = framework
                    if handler_framework == "python-web":
                        handler_framework = "flask" if "flask" in modules else "python-web"
                    confidence = "high" if handler_framework in {"flask", "fastapi", "sanic", "quart"} else "medium"
                    for http_method in methods:
                        self._add(
                            function=function,
                            kind="http_route",
                            framework=handler_framework,
                            route=f"{http_method.upper()} {route}",
                            handler_name=function.name,
                            line=function.line_start,
                            decorator_or_call=decorator.strip(),
                            confidence=confidence,
                            notes="Python 装饰器路由",
                        )
                    continue
                if route_match and route_match.group("method") == "websocket":
                    self._add(
                        function=function,
                        kind="event_listener",
                        framework=framework if framework != "python-web" else "websocket",
                        route=f"WS {route_match.group('route')}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=decorator.strip(),
                        confidence="medium",
                        notes="WebSocket 路由装饰器",
                    )
                    continue
                event_match = PY_EVENT_DEC.match(first_line)
                if event_match:
                    self._add(
                        function=function,
                        kind="event_listener",
                        framework="socketio",
                        route=f"event:{event_match.group('event')}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=decorator.strip(),
                        confidence="high",
                        notes="Socket.IO 事件装饰器",
                    )
                    continue
                if re.match(r"^@(?:click|typer)\.(?:command|group)\b", first_line):
                    self._add(
                        function=function,
                        kind="cli",
                        framework="click" if "click" in first_line else "typer",
                        route=f"cli:{PurePosixPath(file).stem}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=decorator.strip(),
                        confidence="high",
                        notes="CLI 命令装饰器",
                    )
                    continue
                if re.search(r"\.(?:task|shared_task)\b|^@shared_task\b", first_line):
                    self._add(
                        function=function,
                        kind="scheduled",
                        framework="celery",
                        route=f"task:{function.name}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=decorator.strip(),
                        confidence="high",
                        notes="Celery 任务装饰器",
                    )
                    continue
            # Module entry point.
            if function.name == "__main__" and function.is_synthetic:
                self._add(
                    function=function,
                    kind="main",
                    framework="python",
                    route="main",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="high",
                    notes="if __name__ == '__main__' 入口",
                )
            if "argparse.ArgumentParser" in function.body_text and not any(
                entry.function == function.id and entry.kind == "cli" for entry in self.entries
            ):
                self._add(
                    function=function,
                    kind="cli",
                    framework="argparse",
                    route=f"cli:{PurePosixPath(file).stem}",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="medium",
                    notes="函数构造 argparse.ArgumentParser",
                )
            # Tornado RequestHandler methods.
            if (
                function.name in {"get", "post", "put", "delete", "head", "patch"}
                and function.enclosing_class
                and any("RequestHandler" in base for base in function.class_bases)
            ):
                self._add(
                    function=function,
                    kind="http_route",
                    framework="tornado",
                    route=f"tornado:{function.enclosing_class}.{function.name}",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="medium",
                    notes="Tornado RequestHandler 方法；路由表未解析",
                )

        # Django URL patterns.
        if "django" in self.framework_set or any(
            module.startswith("django") for module in modules
        ):
            text = self.texts.get(file, "")
            pattern = re.compile(
                r"(?m)^[ \t]*(?:re_)?(?:path|url)\(\s*(?P<quote>['\"])(?P<route>[^'\"]+)(?P=quote)\s*,\s*(?P<handler>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
            )
            for match in pattern.finditer(text):
                handler_ref = match.group("handler")
                if handler_ref == "include":
                    continue
                handler, note = self._resolve_or_stub(
                    file,
                    handler_ref,
                    line=match.start(),
                    display_name=handler_ref,
                )
                line = text.count("\n", 0, match.start()) + 1
                confidence = "high" if file.endswith("urls.py") else "medium"
                self._add(
                    function=handler,
                    kind="http_route",
                    framework="django",
                    route=match.group("route"),
                    handler_name=handler_ref,
                    line=line,
                    decorator_or_call=text.splitlines()[line - 1].strip() if text.splitlines() else "",
                    confidence=confidence,
                    notes=f"Django URL pattern；{note}",
                )

    def _decorator_methods(self, decorator: str) -> list[str]:
        match = re.search(r"methods\s*=\s*[\[\(]([^\]\)]+)[\]\)]", decorator, re.S)
        if not match:
            return []
        return [method.upper() for method in re.findall(r"['\"]([A-Za-z]+)['\"]", match.group(1))]

    # ==================================================================== PHP
    def _php_route_handler(
        self, file: str, raw_expression: str, line: int
    ) -> tuple[FunctionDef, str, str]:
        raw = raw_expression.strip()
        unquoted = _unquote(raw)
        text = unquoted if unquoted is not None else raw
        # [UserController::class, 'show']
        match = re.match(
            r"^\[\s*(?P<class>[A-Za-z_\\][\w\\]*)::class\s*,\s*['\"](?P<method>\w+)['\"]\s*\]$",
            raw,
        )
        if match:
            class_name = match.group("class")
            method = match.group("method")
            simple_class = class_name.split("\\")[-1]
            target, note = self.index.resolve_handler(
                file,
                method,
                receiver=simple_class,
                class_hint=simple_class,
            )
            if target is None:
                target, note = self._resolve_or_stub(
                    file,
                    "",
                    class_hint=simple_class,
                    fallback_name=f"{simple_class}.{method}",
                    line=line,
                    display_name=f"{simple_class}@{method}",
                )
            return target, f"{simple_class}@{method}", note
        # 'UserController@show'
        match = re.match(
            r"^(?P<class>[A-Za-z_\\][\w\\]*)@(?P<method>\w+)$", text
        )
        if match:
            class_name = match.group("class").split("\\")[-1]
            method = match.group("method")
            target, note = self.index.resolve_handler(
                file, method, receiver=class_name, class_hint=class_name
            )
            if target is None:
                target, note = self._resolve_or_stub(
                    file,
                    "",
                    class_hint=class_name,
                    fallback_name=f"{class_name}.{method}",
                    line=line,
                    display_name=f"{class_name}@{method}",
                )
            return target, f"{class_name}@{method}", note
        # Closure or arrow function.
        if re.match(r"^(?:static\s+)?(?:function|fn)\b", raw) or (
            unquoted is not None and re.match(r"^(?:static\s+)?(?:function|fn)\b", text)
        ):
            target, note = self._resolve_or_stub(
                file,
                "",
                fallback_name=f"<closure@{line}>",
                line=line,
                display_name="Closure",
            )
            return target, "Closure", note
        if re.fullmatch(r"[A-Za-z_]\w*", text):
            target, note = self.index.resolve_handler(file, text)
            if target is None:
                target, note = self._resolve_or_stub(
                    file, text, line=line, display_name=text
                )
            return target, text, note
        target, note = self._resolve_or_stub(
            file,
            "",
            fallback_name=f"<handler@{line}>",
            line=line,
            display_name="route handler",
        )
        return target, "route handler", note

    def _detect_php(self, file: str, analysis: FileAnalysis) -> None:
        text = self.texts.get(file, "")
        framework = "laravel"
        if "thinkphp" in self.framework_set:
            framework = "thinkphp"
        elif "symfony" in self.framework_set and "laravel" not in self.framework_set:
            framework = "symfony"
        # Route facade calls (works on top-level PHP route files).
        for call in analysis.calls:
            simple = call.callee_simple
            if (
                simple in {"get", "post", "put", "patch", "delete", "any", "options", "resource"}
                and call.expression.startswith("Route::")
            ):
                if len(call.args) < 2:
                    continue
                route = _unquote(call.args[0])
                if route is None:
                    continue
                method = simple.upper()
                if method == "RESOURCE":
                    route_display = f"RESOURCE {route}"
                else:
                    route_display = f"{method} {route}"
                handler, handler_name, note = self._php_route_handler(
                    file, call.args[1], call.line
                )
                confidence = "high" if "/routes/" in f"/{file}" or file.startswith("routes/") else "medium"
                self._add(
                    function=handler,
                    kind="http_route",
                    framework=framework,
                    route=route_display,
                    handler_name=handler_name,
                    line=call.line,
                    decorator_or_call=(text.splitlines()[call.line - 1].strip() if 0 < call.line <= len(text.splitlines()) else ""),
                    confidence=confidence,
                    notes=f"PHP Route facade；{note}",
                )
            # Swoole request handlers: $server->on('request', handler)
            if simple == "on" and call.receiver and call.receiver.lower().endswith("server") and len(call.args) >= 2:
                event = _unquote(call.args[0])
                if event in {"request", "receive"}:
                    handler, handler_name, note = self._php_route_handler(
                        file, call.args[1], call.line
                    )
                    self._add(
                        function=handler,
                        kind="http_route",
                        framework="swoole",
                        route=f"swoole:{event}",
                        handler_name=handler_name,
                        line=call.line,
                        decorator_or_call=(text.splitlines()[call.line - 1].strip() if 0 < call.line <= len(text.splitlines()) else ""),
                        confidence="medium",
                        notes=f"Swoole server event；{note}",
                    )
        # Symfony-style route attributes.
        for function in analysis.functions:
            for decorator in function.decorators:
                match = re.search(
                    r"#\[Route\(\s*['\"](?P<route>[^'\"]+)['\"]", decorator
                )
                if not match:
                    continue
                route = match.group("route")
                self._add(
                    function=function,
                    kind="http_route",
                    framework="symfony",
                    route=f"ANY {route}",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=decorator.strip(),
                    confidence="medium",
                    notes="Symfony #[Route] 属性；HTTP 方法未声明时为 ANY",
                )
        # Every PHP file is a potential direct script entry (low confidence).
        module = next(
            (fn for fn in analysis.functions if fn.name == "<module>"),
            None,
        )
        if module is None:
            module = self._stub_function(file, "<module>", 1)
        self._add(
            function=module,
            kind="direct_php",
            framework="php-script",
            route=f"direct:{file}",
            handler_name="<script>",
            line=1,
            decorator_or_call="<?php direct script entry",
            confidence="low",
            notes="每个 .php 文件均为潜在入口；低置信度",
        )
        if re.search(r"\$argv\b", text):
            self._add(
                function=module,
                kind="cli",
                framework="php-cli",
                route=f"cli:{PurePosixPath(file).stem}",
                handler_name="<script>",
                line=1,
                decorator_or_call="$argv usage",
                confidence="low",
                notes="PHP CLI 脚本推断（检测到 $argv）",
            )

    # =================================================================== Java
    @staticmethod
    def _annotation_path(annotation: str) -> str:
        quoted = re.findall(r"\"([^\"]*)\"", annotation)
        return quoted[0] if quoted else ""

    def _java_entries_for_spring(self, file: str, analysis: FileAnalysis) -> None:
        for function in analysis.functions:
            decorators = list(function.decorators)
            if not decorators:
                continue
            class_base = ""
            for class_dec in function.class_decorators:
                if class_dec.strip().startswith("@RequestMapping"):
                    class_base = self._annotation_path(class_dec)
                    break
                if class_dec.strip().startswith("@Path") and not class_base:
                    class_base = self._annotation_path(class_dec)
            controller = any(
                re.match(r"^@(?:Rest)?Controller\b", dec.strip())
                for dec in function.class_decorators
            )
            for decorator in decorators:
                dec = decorator.strip()
                mapping = SPRING_MAPPING.match(dec)
                if mapping:
                    route = self._annotation_path(dec)
                    method = mapping.group("kind").upper()
                    combined = _join_route(class_base, route)
                    self._add(
                        function=function,
                        kind="http_route",
                        framework="spring",
                        route=f"{method} {combined}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=dec,
                        confidence="high" if controller else "medium",
                        notes="Spring @*Mapping" + ("" if controller else "（未确认 Controller 注解）"),
                    )
                    continue
                if SPRING_REQUEST.match(dec):
                    route = self._annotation_path(dec)
                    method_match = SPRING_REQUEST_METHOD.search(dec)
                    method = method_match.group(1) if method_match else "ANY"
                    combined = _join_route(class_base, route)
                    self._add(
                        function=function,
                        kind="http_route",
                        framework="spring",
                        route=f"{method} {combined}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=dec,
                        confidence="high" if controller else "medium",
                        notes="Spring @RequestMapping",
                    )
                    continue
                if dec.startswith("@Scheduled"):
                    self._add(
                        function=function,
                        kind="scheduled",
                        framework="spring",
                        route="scheduled",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=dec,
                        confidence="high",
                        notes="Spring @Scheduled",
                    )
                    continue
                jax_verb = re.match(r"^@(GET|POST|PUT|DELETE|PATCH|HEAD)\b", dec)
                if jax_verb and any(
                    item.strip().startswith("@Path") for item in function.class_decorators
                ):
                    route = self._annotation_path(dec)
                    for item in decorators:
                        if item.strip().startswith("@Path"):
                            route = self._annotation_path(item) or route
                    combined = _join_route(class_base, route)
                    self._add(
                        function=function,
                        kind="http_route",
                        framework="jax-rs",
                        route=f"{jax_verb.group(1)} {combined}",
                        handler_name=function.name,
                        line=function.line_start,
                        decorator_or_call=dec,
                        confidence="medium",
                        notes="JAX-RS 资源方法",
                    )
            # Servlet methods.
            if (
                function.enclosing_class
                and function.name in {"doGet", "doPost", "doPut", "doDelete", "doHead"}
                and any("HttpServlet" in item or "GenericServlet" in item for item in function.class_bases)
            ):
                servlet_path = ""
                for class_dec in function.class_decorators:
                    if "WebServlet" in class_dec:
                        servlet_path = self._annotation_path(class_dec)
                        break
                method = {
                    "doGet": "GET",
                    "doPost": "POST",
                    "doPut": "PUT",
                    "doDelete": "DELETE",
                    "doHead": "HEAD",
                }[function.name]
                self._add(
                    function=function,
                    kind="http_route",
                    framework="servlet",
                    route=f"{method} {servlet_path or '/'}",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="medium",
                    notes="Servlet do* 方法",
                )

    def _detect_java(self, file: str, analysis: FileAnalysis) -> None:
        self._java_entries_for_spring(file, analysis)
        for function in analysis.functions:
            if function.name == "main":
                is_spring = any(
                    "SpringBootApplication" in dec or "SpringBootConfiguration" in dec
                    for dec in function.class_decorators
                )
                self._add(
                    function=function,
                    kind="main",
                    framework="spring" if is_spring else "java",
                    route="main",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="high" if is_spring else "medium",
                    notes="Java main 方法",
                )
            # JAX-RS method without @Path on the method but with verb.
            if any(dec.strip().startswith(("@GET", "@POST", "@PUT", "@DELETE", "@PATCH")) for dec in function.decorators) and any(
                dec.strip().startswith("@Path") for dec in function.class_decorators
            ):
                verb = next(
                    (
                        dec.strip()[1:].split()[0]
                        for dec in function.decorators
                        if dec.strip().startswith(("@GET", "@POST", "@PUT", "@DELETE", "@PATCH"))
                    ),
                    "ANY",
                )
                base = ""
                for class_dec in function.class_decorators:
                    if class_dec.strip().startswith("@Path"):
                        base = self._annotation_path(class_dec)
                        break
                route = ""
                for dec in function.decorators:
                    if dec.strip().startswith("@Path"):
                        route = self._annotation_path(dec)
                        break
                self._add(
                    function=function,
                    kind="http_route",
                    framework="jax-rs",
                    route=f"{verb} {_join_route(base, route)}",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=next(
                        (
                            dec.strip()
                            for dec in function.decorators
                            if dec.strip().startswith(("@GET", "@POST", "@PUT", "@DELETE", "@PATCH"))
                        ),
                        "",
                    ),
                    confidence="medium",
                    notes="JAX-RS 资源方法（类级 @Path）",
                )

    # ===================================================================== Go
    def _go_file_framework(self, file: str) -> str:
        modules = self._module_strings(file)
        if any("gin-gonic/gin" in module for module in modules):
            return "gin"
        if any("labstack/echo" in module for module in modules):
            return "echo"
        if any("gofiber/fiber" in module for module in modules):
            return "fiber"
        for framework in ("gin", "echo", "fiber"):
            if framework in self.framework_set:
                return framework
        return ""

    def _detect_go(self, file: str, analysis: FileAnalysis) -> None:
        file_framework = self._go_file_framework(file)
        text = self.texts.get(file, "")
        package_main = bool(re.search(r"(?m)^\s*package\s+main\b", text))
        for call in analysis.calls:
            simple = call.callee_simple
            args = call.args
            if (
                simple in {"HandleFunc", "Handle"}
                and (call.receiver in {"http", "mux", "server", "defaultMux"} or call.expression.startswith("http."))
                and len(args) >= 2
            ):
                route = _unquote(args[0])
                if route is None:
                    continue
                handler, handler_name, note = self._go_handler(
                    file, args[-1], call.line
                )
                self._add(
                    function=handler,
                    kind="http_route",
                    framework="net-http",
                    route=route,
                    handler_name=handler_name,
                    line=call.line,
                    decorator_or_call=(text.splitlines()[call.line - 1].strip() if 0 < call.line <= len(text.splitlines()) else ""),
                    confidence="high" if package_main else "medium",
                    notes=f"Go net/http HandleFunc；{note}",
                )
                continue
            if file_framework in {"gin", "echo", "fiber"}:
                method = simple.upper()
                if method in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ANY"} and len(args) >= 2:
                    route = _unquote(args[0])
                    if route is None:
                        continue
                    handler, handler_name, note = self._go_handler(
                        file, args[-1], call.line
                    )
                    self._add(
                        function=handler,
                        kind="http_route",
                        framework=file_framework,
                        route=f"{method if method != 'ANY' else 'ANY'} {route}",
                        handler_name=handler_name,
                        line=call.line,
                        decorator_or_call=(text.splitlines()[call.line - 1].strip() if 0 < call.line <= len(text.splitlines()) else ""),
                        confidence="high",
                        notes=f"{file_framework} 路由注册；{note}",
                    )
                    continue
            if re.match(r"^Register\w*ServiceServer$", simple) and len(args) >= 2:
                handler, handler_name, note = self._go_handler(file, args[-1], call.line)
                self._add(
                    function=handler,
                    kind="http_route",
                    framework="grpc",
                    route=f"grpc:{simple}",
                    handler_name=handler_name,
                    line=call.line,
                    decorator_or_call=(text.splitlines()[call.line - 1].strip() if 0 < call.line <= len(text.splitlines()) else ""),
                    confidence="medium",
                    notes=f"gRPC 服务注册；{note}",
                )
        for function in analysis.functions:
            if function.name == "main":
                self._add(
                    function=function,
                    kind="main",
                    framework="go",
                    route="main",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="high" if package_main else "medium",
                    notes="Go func main()",
                )

    def _go_handler(
        self, file: str, expression: str, line: int
    ) -> tuple[FunctionDef, str, str]:
        expression = expression.strip()
        unquoted = _unquote(expression)
        if unquoted is not None:
            handler = expression
        else:
            handler = expression
        if re.match(r"^func\s*,?$", expression) or expression.startswith("func(") or expression.startswith("func ("):
            target, note = self._resolve_or_stub(
                file,
                "",
                fallback_name=f"<closure@{line}>",
                line=line,
                display_name="func literal",
            )
            return target, "func literal", note
        # http.HandlerFunc(handler) wrapper.
        wrapper = re.match(r"^(?:http\.)?HandlerFunc\(\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\)$", expression)
        if wrapper:
            expression = wrapper.group(1)
        if STRICT_HANDLER_REF.match(expression):
            target, note = self.index.resolve_handler(file, expression)
            if target is not None:
                return target, expression, note
            target, note = self._resolve_or_stub(
                file, expression, line=line, display_name=expression
            )
            return target, expression, note
        target, note = self._resolve_or_stub(
            file,
            "",
            fallback_name=f"<inline@{line}>",
            line=line,
            display_name=expression,
        )
        return target, expression or "<inline>", note

    # ===================================================================== C#
    def _detect_cs(self, file: str, analysis: FileAnalysis) -> None:
        for function in analysis.functions:
            if function.name == "Main":
                self._add(
                    function=function,
                    kind="main",
                    framework="dotnet",
                    route="main",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="high" if function.is_exported or function.enclosing_class else "medium",
                    notes="C# Main 方法",
                )
            # Attribute routes.
            class_base = ""
            for dec in function.class_decorators:
                match = re.search(r"\[Route\(\s*\"([^\"]*)\"\s*\)\]", dec)
                if match:
                    class_base = match.group(1)
                    break
            controller = any(
                re.search(r"\[(?:ApiController|Controller)(?:\(|\])", dec)
                for dec in function.class_decorators
            )
            for dec in function.decorators:
                match = re.search(
                    r"\[(?P<kind>HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)\(\s*\"(?P<route>[^\"]*)\"\s*\)\]",
                    dec,
                )
                if not match:
                    continue
                kind = match.group("kind")
                method = kind[4:].upper() if kind.startswith("Http") else "ANY"
                combined = _join_route(class_base, match.group("route"))
                self._add(
                    function=function,
                    kind="http_route",
                    framework="aspnet",
                    route=f"{method} {combined}",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=dec.strip(),
                    confidence="high" if controller else "medium",
                    notes="ASP.NET 属性路由",
                )

    # ================================================================= C main
    def _detect_c_main(self, file: str, analysis: FileAnalysis) -> None:
        for function in analysis.functions:
            if function.name == "main":
                self._add(
                    function=function,
                    kind="main",
                    framework="native",
                    route="main",
                    handler_name=function.name,
                    line=function.line_start,
                    decorator_or_call=_line_text(self.texts, file, function.line_start),
                    confidence="medium",
                    notes="C/C++ main()",
                )

    # ========================================================= generic YAML rules
    def _next_function(
        self, analysis: FileAnalysis, line: int
    ) -> FunctionDef | None:
        candidates = [
            function
            for function in analysis.functions
            if function.line_start > line
            and not function.name.startswith("<")
            and function.line_start - line <= 80
        ]
        candidates.sort(key=lambda function: function.line_start)
        return candidates[0] if candidates else None

    def _apply_generic_rules(self) -> None:
        for file in sorted(self.analyses):
            self._current_file = file
            analysis = self.analyses[file]
            text = self.texts.get(file, "")
            language = analysis.file.language
            rules = self.registry.entries_for(language)
            if not rules:
                continue
            for rule in rules:
                if not rule.enabled:
                    continue
                try:
                    matches = list(re.finditer(rule.pattern, text, re.MULTILINE))
                except re.error:
                    continue
                for match in matches:
                    line = text.count("\n", 0, match.start()) + 1
                    line_text_value = _line_text(self.texts, file, line)
                    if line_text_value.lstrip().startswith(("//", "#", "/*", "*")):
                        continue
                    groups = match.groupdict()
                    handler_group = groups.get(rule.handler_group) or groups.get("handler")
                    function: FunctionDef | None = None
                    handler_ref = ""
                    if rule.handler_mode == "next_definition":
                        function = self._next_function(analysis, line)
                        if function is None:
                            continue
                        # Do not treat an annotation above a class as a route
                        # when the next definition is not a callable method:
                        # the contextual detector already covers real ones.
                        if rule.origin == "builtin" and self._has_specialized(function, rule.kind):
                            continue
                    else:
                        if not handler_group:
                            # No handler capture -> cannot anchor a function.
                            # Contextual detectors handle facade-style routes
                            # such as Laravel's Route::get.
                            continue
                        handler_ref = handler_group.strip()
                        target, _note = self.index.resolve_handler(file, handler_ref)
                        if target is None:
                            target, _note = self._resolve_or_stub(
                                file,
                                handler_ref,
                                line=line,
                                fallback_name=handler_ref,
                                display_name=handler_ref,
                            )
                        function = target
                        if rule.origin == "builtin" and self._has_specialized(function, rule.kind):
                            continue
                    if function is None:
                        continue
                    route_value = groups.get(rule.route_group) or groups.get("route") or ""
                    method_value = groups.get(rule.method_group) or groups.get("method") or ""
                    if not method_value and rule.kind == "http_route" and language == "py":
                        methods = self._decorator_methods(line_text_value)
                        method_value = methods[0] if methods else "GET"
                    if not method_value and rule.kind == "http_route" and rule.framework in {
                        "flask",
                        "python-web",
                        "spring",
                    }:
                        method_value = "GET"
                    values = defaultdict(
                        str,
                        {
                            key: (value or "")
                            for key, value in groups.items()
                            if isinstance(value, str)
                        },
                    )
                    values.update(
                        {
                            "method": method_value,
                            "method_upper": method_value.upper(),
                            "route": route_value,
                            "handler": handler_ref or function.name,
                            "name": groups.get("name") or "",
                            "path": groups.get("path") or "",
                        }
                    )
                    try:
                        route = rule.route_template.format_map(values).strip()
                    except (KeyError, ValueError):
                        route = route_value or rule.kind
                    route = re.sub(r"\s+", " ", route).strip()
                    if not route:
                        route = rule.kind
                    entry_line = function.line_start if rule.handler_mode == "next_definition" else line
                    origin_notes = "" if rule.origin == "builtin" else f"规则来源 {rule.origin}；"
                    self._add(
                        function=function,
                        kind=rule.kind,
                        framework=rule.framework,
                        route=route,
                        handler_name=handler_ref or function.name,
                        line=entry_line,
                        decorator_or_call=line_text_value,
                        confidence=rule.confidence,
                        notes=(rule.notes + "；" if rule.notes else "")
                        + origin_notes
                        + f"规则 {rule.id}",
                        origin=rule.origin,
                    )

    # ---------------------------------------------------------------- finalise
    def _finalize(self) -> None:
        deduped: dict[tuple[str, str, str], EntryPoint] = {}
        for entry in self.entries:
            key = (entry.function, entry.kind, entry.route)
            if key not in deduped:
                deduped[key] = entry
        entries = sorted(
            deduped.values(),
            key=lambda item: (
                item.file,
                item.line,
                item.function,
                item.kind,
                item.route,
                item.framework,
            ),
        )
        for index, entry in enumerate(entries, start=1):
            entry.id = f"entry-{index:04d}"
        self.entries = entries
