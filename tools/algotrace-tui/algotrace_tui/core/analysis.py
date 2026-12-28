"""Analysis pipeline orchestration, cache integration and codegen hook-up."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any

from ..algos.fingerprints import classify_functions
from ..codegen.forward import generate_forward
from ..codegen.inverse import generate_inverse
from ..codegen.solve_skeleton import generate_solve
from ..trace.compare_detect import detect_compare_points
from ..trace.const_table import extract_constant_tables
from ..trace.input_detect import build_dataflows, detect_input_points
from ..trace.loop_detect import detect_loops
from ..trace.transform_trace import build_chains
from .binary_loader import BinaryImage, load_binary
from .cache import AnalysisCache
from .config import AppConfig, VERSION
from .disasm_engine import Disassembly, disassemble
from .model import AnalysisResult, LogEntry
from .rules import RuleStore


class Analyzer:
    """Static, non-executing analysis pipeline.

    The target is only ever read as bytes and disassembled with Capstone.
    """

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        rules: RuleStore | None = None,
        use_cache: bool | None = None,
    ) -> None:
        self.config = config or AppConfig.load()
        self.rule_store = rules or RuleStore(self.config.rules_dir)
        self.rules = self.rule_store.rules
        self.cache = AnalysisCache(self.config, enabled=use_cache)

    # ------------------------------------------------------------------ API
    def analyze(self, path: str | Path, *, force: bool = False) -> AnalysisResult:
        start = time.perf_counter()
        target = Path(path).expanduser()
        if not target.is_file():
            raise FileNotFoundError(f"目标文件不存在: {target}")
        raw = target.read_bytes()
        sha256 = hashlib.sha256(raw).hexdigest()
        if not force:
            cached = self.cache.load(sha256, self.rules.fingerprint)
            if cached is not None:
                cached.cache_hit = True
                cached.elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
                cached.disassembly = None
                cached.logs.append(LogEntry(level="success", message=f"缓存命中（key={cached.cache_key[:12]}…），跳过重新解析与指纹匹配"))
                return cached
        image = load_binary(target)
        view = disassemble(image)
        result = self._analyze_loaded(image, view)
        result.cache_key = AnalysisCache.key(sha256, self.rules.fingerprint)
        result.rules_fingerprint = self.rules.fingerprint
        saved = self.cache.save(sha256, self.rules.fingerprint, result)
        if saved is not None:
            result.logs.append(LogEntry(level="info", message=f"分析结果已缓存: {saved}"))
        result.elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        result.cache_hit = False
        result.disassembly = view
        return result

    def analyze_loaded(self, path: str | Path) -> AnalysisResult:
        target = Path(path).expanduser()
        image = load_binary(target)
        view = disassemble(image)
        result = self._analyze_loaded(image, view)
        result.cache_key = AnalysisCache.key(image.info.sha256, self.rules.fingerprint)
        result.elapsed_ms = 0.0
        result.disassembly = view
        return result

    @staticmethod
    def attach_disassembly(result: AnalysisResult, path: str | Path) -> Disassembly:
        """Re-open/disassemble only for UI presentation on a cache hit."""
        if result.disassembly is not None:
            return result.disassembly
        image = load_binary(path)
        view = disassemble(image)
        result.disassembly = view
        if result.binary is None:
            result.binary = image.info
        return view

    # ----------------------------------------------------------- internals
    def _analyze_loaded(self, image: BinaryImage, view: Disassembly) -> AnalysisResult:
        result = AnalysisResult()
        result.binary = image.info
        result.rules_fingerprint = self.rules.fingerprint
        logs: list[LogEntry] = []
        warnings: list[str] = []

        def log(level: str, message: str, address: int | None = None) -> None:
            logs.append(LogEntry(level=level, message=message, address=address))

        log("info", f"读取 {Path(image.path).name}：{image.info.file_type}/{image.info.arch}/{image.info.bits}-bit，sha256={image.info.sha256[:16]}…")
        if image.info.protections:
            log("info", "保护/属性: " + ", ".join(image.info.protections))
        for warning in image.warnings:
            warnings.append(warning)
            log("warn", f"分析可能失效：{warning}")
        for protection in image.info.protections:
            if protection.startswith("Packed?") or protection in {"W+X section", "High-entropy executable section (packed/encrypted?)"}:
                text = f"检测到 {protection}：加壳/SMC 特征，静态分析可能失效；工具不尝试脱壳"
                if text not in warnings:
                    warnings.append(text)
                log("warn", text)
        for error in view.errors:
            log("warn", f"反汇编告警: {error}")

        flows = build_dataflows(view)
        log("info", f"函数入口 {len(view.function_entries)} 个，指令 {len(view.instructions)} 条，导入符号 {len(image.imports)} 个")
        if not view.instructions:
            log("warn", "没有反汇编出任何指令；架构可能不受支持或代码被加密/压缩，分析可能失效")

        inputs, input_meta, input_logs = detect_input_points(view, self.rules, flows)
        for line in input_logs:
            log("info", line)
        compares, compare_meta, compare_logs = detect_compare_points(view, self.rules, flows)
        for line in compare_logs:
            log("warn", line)
        loops = detect_loops(view, self.rules, flows)
        extraction = extract_constant_tables(view, self.rules, flows)
        log("info", f"输入点 {len(inputs)}，比较点 {len(compares)}，循环 {len(loops)}，常量表 {len(extraction.tables)}")
        for table in extraction.tables:
            detail = f"常量表 {table.id}: {table.kind} @ 0x{table.address:x} ({table.size} 字节)"
            if table.matched_algorithm:
                detail += f" 匹配 {table.matched_algorithm}"
            if table.diff_from_standard:
                detail += f"；{table.diff_from_standard}"
            log("info" if table.confidence != "low" else "warn", detail, table.address)

        classification = classify_functions(view, self.rules, extraction, loops, flows)
        for line in classification.logs:
            log("success", line)
        for match in classification.algorithms:
            if match.variant:
                log("info", f"算法变体 {match.name}: {match.variant}（{match.function}，{match.confidence}）")
        build = build_chains(
            view, self.rules, flows, inputs, input_meta, compares, compare_meta,
            extraction, loops, classification,
        )
        for line in build.logs:
            log("warn", line)

        if not inputs:
            log("warn", "未识别到输入点；可能为 argv/文件读入被内联、静态链接或对抗性代码，链为空属预期限制")
        if not compares:
            log("warn", "未识别到比较点；目标密文无法提取，只完成常量/算法指纹识别")

        # Code generation and assembly.
        skeletons = []
        # Prefer the explicit user templates directory when it exists; the
        # loader falls back to built-in templates per file otherwise.
        user_templates = self.config.templates_dir if self.config.templates_dir and self.config.templates_dir.is_dir() else None
        by_id = {p.id: p for p in compares}
        for chain in build.chains:
            compare = by_id.get(chain.compare_point)
            fwd = generate_forward(chain, compare, extraction.tables, user_templates, self.rules)
            fwd.id = f"code_{chain.id}_forward"
            skeletons.append(fwd)
            inv = generate_inverse(chain, extraction.tables, user_templates, self.rules)
            if inv is not None:
                inv.id = f"code_{chain.id}_inverse"
                skeletons.append(inv)
            else:
                chain.limitations.append("不可逆，需字典/爆破/碰撞；未生成逆运算骨架")
                log("warn", f"{chain.id}: is_invertible=no，不生成逆运算骨架；不可逆，需字典/爆破/碰撞")
            solve = generate_solve(chain, compare, extraction.tables, self.rules)
            if solve is not None:
                solve.id = f"code_{chain.id}_solve"
                skeletons.append(solve)

        # Deduplicate chain limitations after codegen appended the inverse note.
        for chain in build.chains:
            chain.limitations = list(dict.fromkeys(chain.limitations))
            # Keep limitations on produced skeletons in sync for UI warnings.
            for sk in skeletons:
                if sk.chain_id == chain.id:
                    if any("不可逆" in lim and lim not in sk.warnings for lim in chain.limitations):
                        for lim in chain.limitations:
                            if lim not in sk.warnings:
                                sk.warnings.append(lim)

        result.input_points = inputs
        result.compare_points = compares
        result.constant_tables = extraction.tables
        result.chains = build.chains
        result.algorithms = classification.algorithms
        result.skeletons = skeletons
        result.logs = logs
        result.warnings = list(dict.fromkeys(warnings))
        return result


def analyze_binary(path: str | Path, *, force: bool = False, config: AppConfig | None = None) -> AnalysisResult:
    return Analyzer(config=config).analyze(path, force=force)
