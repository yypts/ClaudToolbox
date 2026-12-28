"""Module/import resolution shared by call-graph, entry and path analysis.

Only file paths, import clauses and inert manifest text are used.  There is no
module loading, package import from the target, reflection or execution.
"""
from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path, PurePosixPath
from typing import Iterable

from ..core.model import CallSite, FunctionDef
from ..parser.base import FileAnalysis, ImportBinding

JS_INDEX_CANDIDATES = (
    "",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    "/index.js",
    "/index.jsx",
    "/index.ts",
    "/index.tsx",
    "/index.mjs",
    "/index.cjs",
)


class SymbolIndex:
    """Resolve imports and concrete call targets over the parsed project."""

    def __init__(
        self,
        analyses: dict[str, FileAnalysis],
        root: str | Path,
        frameworks: Iterable[str] | None = None,
    ) -> None:
        self.analyses = analyses
        self.root = Path(root).expanduser()
        self.frameworks = set(frameworks or [])
        self.files = set(analyses)
        self.functions: dict[str, FunctionDef] = {}
        self.by_file: dict[str, list[FunctionDef]] = {}
        self.classes_by_file: dict[str, list[str]] = {}
        for file, analysis in analyses.items():
            functions = list(analysis.functions)
            self.by_file[file] = functions
            for function in functions:
                self.functions[function.id] = function
            self.classes_by_file[file] = [item.name for item in analysis.classes]
        self._php_psr4: list[tuple[str, str]] = self._load_psr4()
        self._go_module: str = self._load_go_module()

    # --------------------------------------------------------------- manifests
    def _load_psr4(self) -> list[tuple[str, str]]:
        path = self.root / "composer.json"
        if not path.is_file() or path.is_symlink():
            return []
        try:
            if path.stat().st_size > 1_000_000:
                return []
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return []
        mapping: list[tuple[str, str]] = []
        autoload = data.get("autoload") if isinstance(data, dict) else None
        if isinstance(autoload, dict):
            psr4 = autoload.get("psr-4")
            if isinstance(psr4, dict):
                for namespace, target in psr4.items():
                    if isinstance(target, str):
                        mapping.append((str(namespace), target.rstrip("/")))
                    elif isinstance(target, list) and target:
                        mapping.append((str(namespace), str(target[0]).rstrip("/")))
        return sorted(mapping, key=lambda item: -len(item[0]))

    def _load_go_module(self) -> str:
        path = self.root / "go.mod"
        if not path.is_file() or path.is_symlink():
            return ""
        try:
            if path.stat().st_size > 1_000_000:
                return ""
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return ""
        match = re.search(r"(?m)^\s*module\s+(\S+)", text)
        return match.group(1).strip() if match else ""

    # ---------------------------------------------------------- import resolve
    def prepare_imports(self) -> None:
        for file, analysis in self.analyses.items():
            for binding in analysis.imports:
                language = analysis.file.language
                if binding.kind in {"side_effect", "wildcard"}:
                    binding.is_external = True
                    continue
                try:
                    target, directory = self._resolve_module(language, file, binding)
                except Exception:
                    target, directory = None, ""
                binding.resolved_file = target
                binding.resolved_dir = directory or ""
                binding.is_external = not bool(target or directory)
                if language == "py" and binding.kind == "named":
                    self._python_submodule_adjust(file, binding)

    def _resolve_module(
        self, language: str, file: str, binding: ImportBinding
    ) -> tuple[str | None, str]:
        module = (binding.module or "").strip().replace("\\", "/")
        if language in {"js", "ts"}:
            if binding.kind == "file":
                return self._resolve_js_relative(file, module), ""
            if module.startswith("."):
                return self._resolve_js_relative(file, module), ""
            return None, ""
        if language == "py":
            return self._resolve_python(file, binding), ""
        if language == "php":
            if binding.kind == "file":
                return self._resolve_php_relative(file, module), ""
            full_class = module.replace("/", "\\").strip("\\")
            imported = (binding.imported or "").strip()
            if imported and not full_class.endswith(imported):
                full_class = (full_class + "\\" + imported).strip("\\")
            return self._resolve_php_class(full_class, imported), ""
        if language == "java":
            if binding.kind == "class":
                return self._resolve_java_class(file, module), ""
            return None, ""
        if language == "go":
            if binding.kind == "package":
                directory = self._resolve_go_package(module)
                return None, directory
            return None, ""
        if language == "rb":
            if binding.kind == "file":
                target = self._resolve_ruby_relative(file, module)
                return target, ""
            return None, ""
        if language == "cs":
            # Namespace-only imports are resolved lazily by unique class name.
            return None, ""
        return None, ""

    # ---- JavaScript/TypeScript
    def _resolve_js_relative(self, file: str, module: str) -> str | None:
        base = posixpath.dirname(file)
        target = posixpath.normpath(posixpath.join(base, module))
        if target == ".." or target.startswith("../") or target.startswith("/"):
            return None
        candidates: list[str] = []
        if target in self.files:
            candidates.append(target)
        for suffix in JS_INDEX_CANDIDATES:
            if not suffix:
                continue
            candidate = target + suffix
            candidates.append(candidate)
        # TS projects often import './x.js' while the file is x.ts.
        suffix = PurePosixPath(target).suffix
        if suffix in {".js", ".jsx", ".mjs", ".cjs"}:
            stem = target[: -len(suffix)]
            for replacement in (".ts", ".tsx", ".mts", ".cts", ".jsx", ".js"):
                candidates.append(stem + replacement)
                candidates.append(stem + replacement + "/index.ts")
        for candidate in candidates:
            candidate = posixpath.normpath(candidate)
            if candidate in self.files:
                return candidate
        return None

    # ---- Python
    def _python_package_parts(self, file: str) -> list[str]:
        parent = PurePosixPath(file).parent
        if str(parent) == ".":
            return []
        return list(parent.parts)

    def _python_file_for_parts(self, parts: list[str]) -> str | None:
        if not parts:
            return None
        joined = "/".join(parts)
        for candidate in (joined + ".py", joined + "/__init__.py"):
            if candidate in self.files:
                return candidate
        return None

    def _resolve_python(self, file: str, binding: ImportBinding) -> str | None:
        raw = (binding.module or "").replace("\\", "/")
        level = binding.level or max(0, len(raw) - len(raw.lstrip(".")))
        module = raw.lstrip(".")
        parts = [part for part in module.split(".") if part]
        base_parts: list[str] | None = None
        if level > 0:
            package = self._python_package_parts(file)
            up = level - 1
            if up > len(package):
                return None
            base_parts = package[: len(package) - up] if up else package
            target = self._python_file_for_parts(base_parts + parts)
            if target:
                return target
            return None
        target = self._python_file_for_parts(parts)
        if target:
            return target
        # Project layouts often put packages under a src/ or backend/ directory.
        suffix = "/".join(parts)
        matches = sorted(
            candidate
            for candidate in self.files
            if candidate.endswith(suffix + ".py")
            or candidate.endswith(suffix + "/__init__.py")
        )
        if len(matches) == 1:
            return matches[0]
        return None

    def _python_submodule_adjust(self, file: str, binding: ImportBinding) -> None:
        """Detect ``from . import user`` / ``from pkg import user`` submodules."""

        imported = (binding.imported or "").strip()
        if not imported or imported == "*":
            return
        package = self._python_package_parts(file)
        raw = (binding.module or "").lstrip(".")
        level = binding.level or 0
        module_parts = [part for part in raw.split(".") if part]
        if level > 0:
            up = level - 1
            if up > len(package):
                return
            base = package[: len(package) - up] if up else package
        else:
            base = []
            # Absolute package imports: locate the module path on disk.
            for candidate in (module_parts,):
                target = self._python_file_for_parts(candidate)
                if target:
                    suffix = PurePosixPath(target).with_suffix("")
                    base = list(suffix.parts)
                    if target.endswith("__init__.py"):
                        base = list(PurePosixPath(target).parent.parts)
                    break
            if not base:
                return
        # base here should point at the package directory, not the __init__ file.
        if raw and base and base[-1] == module_parts[-1]:
            pass
        candidate_parts = [*base, *module_parts, imported] if level > 0 else [*base, imported]
        target = self._python_file_for_parts(candidate_parts)
        if target:
            binding.resolved_file = target
            binding.kind = "namespace"
            binding.resolved_symbol = None
            binding.is_external = False

    # ---- PHP
    def _resolve_php_relative(self, file: str, module: str) -> str | None:
        base = posixpath.dirname(file)
        target = posixpath.normpath(posixpath.join(base, module))
        if target.startswith("../") or target.startswith("/"):
            return None
        if not PurePosixPath(target).suffix:
            target += ".php"
        return target if target in self.files else None

    def _resolve_php_class(self, full_class: str, imported: str) -> str | None:
        normalized = full_class.lstrip("\\")
        for namespace, directory in self._php_psr4:
            if normalized.startswith(namespace):
                remainder = normalized[len(namespace) :].replace("\\", "/")
                candidate = posixpath.normpath(posixpath.join(directory, remainder + ".php"))
                if candidate in self.files:
                    return candidate
        name = imported or normalized.replace("/", "\\").split("\\")[-1]
        matches = sorted(
            candidate
            for candidate in self.files
            if candidate.lower().endswith("/" + name.lower() + ".php")
            or candidate.lower() == name.lower() + ".php"
        )
        return matches[0] if len(matches) == 1 else None

    # ---- Java
    def _resolve_java_class(self, file: str, module: str) -> str | None:
        path = module.replace(".", "/")
        candidate = path + ".java"
        if candidate in self.files:
            return candidate
        matches = sorted(
            candidate
            for candidate in self.files
            if candidate.endswith("/" + path + ".java") or candidate == path + ".java"
        )
        if len(matches) == 1:
            return matches[0]
        # Classes in the same package are often not imported.
        simple = module.rsplit(".", 1)[-1]
        package = module.rsplit(".", 1)[0] if "." in module else ""
        package_dir = package.replace(".", "/") if package else posixpath.dirname(file)
        candidate = posixpath.join(package_dir, simple + ".java")
        if candidate in self.files:
            return candidate
        return None

    # ---- Go / Ruby
    def _resolve_go_package(self, import_path: str) -> str:
        if not self._go_module or not import_path.startswith(self._go_module):
            return ""
        remainder = import_path[len(self._go_module) :].strip("/")
        if not remainder:
            return "."
        # Only accept a directory that actually contains analyzed Go files.
        if any(posixpath.dirname(file) == remainder for file in self.files):
            return remainder
        return ""

    def _resolve_ruby_relative(self, file: str, module: str) -> str | None:
        base = posixpath.dirname(file)
        target = posixpath.normpath(posixpath.join(base, module))
        if not PurePosixPath(target).suffix:
            target += ".rb"
        return target if target in self.files else None

    # ----------------------------------------------------------- lookups
    def functions_in_file(self, file: str) -> list[FunctionDef]:
        return self.by_file.get(file, [])

    def function_in_file(
        self, file: str, name: str, class_name: str | None = None
    ) -> FunctionDef | None:
        candidates = [
            function
            for function in self.by_file.get(file, [])
            if function.name == name
            and (class_name is None or function.enclosing_class == class_name)
        ]
        if not candidates:
            return None
        if class_name is not None:
            exact = [
                function
                for function in candidates
                if function.enclosing_class == class_name
                and function.qualified_name.endswith("." + name)
            ]
            if len(exact) == 1:
                return exact[0]
        top = [
            function
            for function in candidates
            if function.enclosing_class is None and "." not in function.qualified_name
        ]
        if len(top) == 1:
            return top[0]
        if len(candidates) == 1:
            return candidates[0]
        return None

    def functions_by_simple(self, name: str) -> list[FunctionDef]:
        return [fn for fn in self.functions.values() if fn.name == name]

    def find_method(
        self, file: str, class_name: str, name: str
    ) -> FunctionDef | None:
        if not class_name:
            return None
        simple_class = class_name.split(".")[-1]
        matches = [
            function
            for function in self.by_file.get(file, [])
            if function.name == name
            and function.enclosing_class
            and function.enclosing_class.split(".")[-1] == simple_class
        ]
        return matches[0] if len(matches) == 1 else None

    def functions_in_package(self, directory: str, name: str) -> list[FunctionDef]:
        results: list[FunctionDef] = []
        for file, functions in self.by_file.items():
            if posixpath.dirname(file) != directory:
                continue
            for function in functions:
                if function.name != name:
                    continue
                if "go" in {function.language} or function.enclosing_class is None:
                    results.append(function)
        return results

    def _find_import(self, file: str, local: str) -> ImportBinding | None:
        for binding in self.analyses[file].imports:
            if binding.local_name == local:
                return binding
        return None

    def _find_import_root(self, file: str, receiver: str) -> ImportBinding | None:
        if not receiver:
            return None
        root = receiver.split(".", 1)[0].split("->", 1)[0].lstrip("$")
        for binding in self.analyses[file].imports:
            if binding.local_name and (
                binding.local_name == receiver or binding.local_name == root
            ):
                return binding
        return None

    # --------------------------------------------------------- call resolution
    def module_hint_for(self, file: str, call: CallSite) -> str:
        for binding in self.analyses[file].imports:
            if binding.local_name and binding.local_name == call.callee_simple and binding.kind in {
                "named",
                "default",
                "static",
            }:
                return binding.module or ""
        receiver = call.receiver
        if receiver:
            root = receiver.split(".", 1)[0].lstrip("$")
            for binding in self.analyses[file].imports:
                if binding.local_name in {receiver, root}:
                    return binding.module or ""
        # require('child_process').exec style
        match = re.search(r"require\(['\"]([^'\"]+)['\"]\)", call.expression)
        if match:
            return match.group(1)
        return ""

    def resolve_call(
        self, call: CallSite, caller: FunctionDef
    ) -> tuple[str | None, str]:
        file = caller.file
        language = caller.language
        simple = call.callee_simple or self._simple_from_expression(call.expression)
        if call.is_dynamic:
            return None, "动态调用/反射/计算成员，无法静态解析 (dynamic boundary)"
        if call.receiver and call.dispatch in {"computed"}:
            return None, "动态成员调用，需人工确认"

        binding = None
        target: FunctionDef | None = None
        note = ""

        # this.foo() / self.foo() / Java super.foo() within a class.
        if call.dispatch in {"this", "self"} or call.receiver in {"this", "self", "cls", "$this"}:
            caller_class = caller.enclosing_class
            if caller_class:
                target = self.find_method(file, caller_class, simple)
                if target:
                    note = f"同类方法 {caller_class}.{simple}"
            if not target:
                return None, "同类方法未找到，可能来自父类或动态混入"
        if target is None and call.dispatch == "super":
            return None, "父类/超类方法未静态解析"

        # Named imports callable directly: find, import alias, Python from-import.
        if target is None:
            named = self._find_import(file, simple)
            if named and named.kind in {"named", "static"} and not call.receiver:
                target = self._target_for_named_import(named)
                if target:
                    note = self._alias_note(named, target)
            if target is None and named and named.kind in {"namespace", "default"} and not call.receiver:
                # A default-imported callable/member is usually invoked as a
                # member, but some bundlers allow `ns()`; leave unresolved.
                pass

        # Namespace/package/static imports invoked as receiver.member().
        if target is None and call.receiver:
            rx = self._find_import_root(file, call.receiver)
            if rx is not None:
                if rx.kind == "package" and rx.resolved_dir:
                    candidates = self.functions_in_package(rx.resolved_dir, simple)
                    if len(candidates) == 1:
                        target = candidates[0]
                        note = f"Go 包 {rx.module}::{simple}"
                    elif len(candidates) > 1:
                        return None, f"Go 包 {rx.module} 中存在多个 {simple}，需人工确认"
                elif rx.kind in {"class", "static"} and rx.resolved_file and language in {
                    "php",
                    "java",
                    "cs",
                }:
                    class_name = (rx.imported or call.receiver.split(".")[-1]).split("\\")[-1]
                    target = self.find_method(rx.resolved_file, class_name, simple)
                    if target:
                        note = f"导入类 {rx.module}::{class_name}.{simple}"
                elif rx.resolved_file and rx.kind not in {"named"}:
                    target = self.function_in_file(rx.resolved_file, simple)
                    if target:
                        note = f"导入模块 {rx.module}::{simple}"
                if target is None and rx.resolved_file:
                    # Namespace/class resolution was attempted; keep the
                    # generic unresolved reason below.
                    pass

        # Static/class calls within the same file.
        if target is None and call.receiver and language in {"js", "ts", "java", "cs", "php"}:
            receiver_class = call.receiver.split(".")[-1].split("->")[-1].lstrip("$")
            if receiver_class in self.classes_by_file.get(file, []):
                target = self.find_method(file, receiver_class, simple)
                if target:
                    note = f"同文件类 {receiver_class}.{simple}"

        # Implicit this for languages where bare method calls dispatch on self.
        if target is None and not call.receiver and caller.enclosing_class:
            implicit_self = {"java", "cs", "rb"}
            if language in implicit_self:
                target = self.find_method(file, caller.enclosing_class, simple)
                if target:
                    note = f"隐式同类方法 {caller.enclosing_class}.{simple}"

        # Same-file functions (top-level / nested / package peers).
        if target is None and not call.receiver:
            if language == "go":
                directory = posixpath.dirname(file)
                candidates = self.functions_in_package(directory, simple)
                if len(candidates) == 1:
                    target = candidates[0]
                    note = f"同 Go 包 {directory or '.'}"
                elif len(candidates) > 1:
                    return None, f"同包存在多个 {simple}，需人工确认"
            else:
                candidates = [
                    function
                    for function in self.by_file.get(file, [])
                    if function.name == simple
                    and function.qualified_name != caller.qualified_name
                ]
                # Prefer nested/local then top-level.
                local = [
                    function
                    for function in candidates
                    if function.qualified_name == f"{caller.qualified_name}.{simple}"
                ]
                if len(local) == 1:
                    target = local[0]
                    note = "同函数作用域"
                else:
                    top = [
                        function
                        for function in candidates
                        if function.enclosing_class is None
                        and "." not in function.qualified_name
                    ]
                    if len(top) == 1:
                        target = top[0]
                        note = "同文件"
                    elif len(candidates) == 1:
                        target = candidates[0]
                        note = "同文件"
                    elif len(candidates) > 1:
                        return None, f"同文件存在多个 {simple}，需人工确认"
            # Ruby implicit receiver methods are handled by same-file lookup.

        if target is not None:
            return target.id, note or "已解析"

        # Construct explanation for the unresolved boundary.
        if call.receiver:
            if any(
                binding.local_name == call.receiver.split(".")[0] for binding in self.analyses[file].imports
            ):
                return None, f"接收者 {call.receiver} 的成员 {simple} 未在导入目标中找到（或来自外部库）"
            return None, f"接收者 {call.receiver} 的类型/来源未知（跨文件、字段对象或框架约定），需人工确认"
        if language in {"js", "ts"}:
            return None, "同文件/导入中未找到定义（可能是外部库、框架约定或回调）"
        if language == "php":
            return None, "同文件/导入类中未找到定义（可能是外部全局函数或框架助手）"
        return None, "未在导入/同文件/同包中找到唯一 target，可能是外部库、反射或框架约定"

    @staticmethod
    def _simple_from_expression(expression: str) -> str:
        return re.split(r"\.|->|::", expression)[-1].lstrip("$")

    def _alias_note(self, binding: ImportBinding, target: FunctionDef) -> str:
        if binding.local_name and binding.imported and binding.local_name != binding.imported:
            return f"导入别名 {binding.local_name} -> {target.file}::{target.name}"
        return f"导入 -> {target.file}::{target.name}"

    def _target_for_named_import(self, binding: ImportBinding) -> FunctionDef | None:
        if not binding.resolved_file:
            return None
        symbol = binding.resolved_symbol or binding.imported or ""
        if not symbol or symbol in {"default", "*"}:
            # A default import has no local export map in this lightweight
            # model; accept an unambiguous exported top-level function.
            exported = [
                function
                for function in self.by_file.get(binding.resolved_file, [])
                if function.is_exported and function.enclosing_class is None
            ]
            return exported[0] if len(exported) == 1 else None
        if symbol == "default":
            exported = [
                function
                for function in self.by_file.get(binding.resolved_file, [])
                if function.is_exported and function.enclosing_class is None
            ]
            return exported[0] if len(exported) == 1 else None
        target = self.function_in_file(binding.resolved_file, symbol)
        if target:
            return target
        # Class import in Java/PHP that is used as a call target is not a
        # function unless a matching constructor/method exists.
        return None

    def target_for_binding_method(
        self, binding: ImportBinding, class_hint: str, method: str
    ) -> FunctionDef | None:
        if binding.resolved_dir:
            candidates = self.functions_in_package(binding.resolved_dir, method)
            return candidates[0] if len(candidates) == 1 else None
        if not binding.resolved_file:
            return None
        class_name = class_hint or binding.imported or ""
        if class_name:
            target = self.find_method(
                binding.resolved_file, class_name, method
            )
            if target:
                return target
        return self.function_in_file(binding.resolved_file, method)

    # ------------------------------------------------------- entry resolution
    def resolve_handler(
        self,
        file: str,
        handler: str,
        *,
        receiver: str = "",
        class_hint: str = "",
    ) -> tuple[FunctionDef | None, str]:
        """Resolve a route/event handler expression for entry detection.

        ``handler`` may be an identifier or a dotted/member expression.
        """

        handler = (handler or "").strip().strip("'\"")
        if not handler or handler.startswith(("(", "{", "[")):
            return None, "内联回调或匿名处理函数"
        if "->" in handler:
            receiver, _, handler = handler.rpartition("->")
        elif "::" in handler:
            receiver, _, handler = handler.rpartition("::")
        elif "." in handler and not receiver:
            receiver, _, handler = handler.rpartition(".")
        receiver = receiver.strip().lstrip("$")
        handler = handler.strip().lstrip("$")
        if not handler:
            return None, "缺少 handler 名称"
        language = self.analyses[file].file.language
        if receiver:
            binding = self._find_import_root(file, receiver)
            if binding is not None:
                target = self.target_for_binding_method(binding, class_hint, handler)
                if target:
                    return target, f"handler 由导入 {binding.module} 解析"
                # Same-file class hint fallback for middleware factories.
            if receiver in self.classes_by_file.get(file, []):
                target = self.find_method(file, receiver, handler)
                if target:
                    return target, f"同文件类 {receiver}.{handler}"
            if language == "go":
                target = self.function_in_file(file, handler)
                if target:
                    return target, "同文件 handler"
            return None, f"接收者 {receiver} 未解析为项目内函数"
        binding = self._find_import(file, handler)
        if binding is not None and binding.kind in {"named", "static"}:
            target = self._target_for_named_import(binding)
            if target:
                return target, "handler 由导入解析"
        if class_hint:
            target = self.find_method(file, class_hint, handler)
            if target:
                return target, "同类 handler"
        target = self.function_in_file(file, handler)
        if target:
            return target, "同文件 handler"
        if language == "go":
            candidates = self.functions_in_package(posixpath.dirname(file), handler)
            if len(candidates) == 1:
                return candidates[0], "同 Go 包 handler"
        candidates = [
            function for function in self.by_file.get(file, []) if function.name == handler
        ]
        if len(candidates) == 1:
            return candidates[0], "同文件 handler (nested)"
        return None, "未找到 handler 定义（外部/框架约定/匿名回调）"
