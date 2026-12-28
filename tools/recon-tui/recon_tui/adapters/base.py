"""外部工具适配器基类与安全执行辅助。

外部调用只使用参数列表（shell=False）。版本/能力自检使用 subprocess.run；
实际扫描使用可中止的 Popen 轮询，以便 Esc/中止按钮可以尽快停止长时间运行的进程。
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.config import AppConfig, package_root
from ..core.model import Finding, RateConfig, Target


class AdapterParseError(Exception):
    """外部工具输出无法解析（原始输出保留，其他适配器继续）。"""


@dataclass
class AdapterRequest:
    target: Target
    cfg: RateConfig
    base_url: str
    output_path: Path
    wordlist: Path | None = None
    extras: dict[str, Any] = field(default_factory=dict)


@dataclass
class AdapterCommand:
    adapter_id: str
    name: str
    cmd: list[str]
    output_path: Path
    estimated_requests: int
    timeout_seconds: float

    @property
    def display(self) -> str:
        # 仅用于界面展示；永不作为 shell 命令执行。
        return shlex.join(self.cmd)


@dataclass
class ProcessResult:
    returncode: int | None
    stdout: str
    stderr: str
    cancelled: bool = False
    timed_out: bool = False
    error: str | None = None


class ReconAdapter(ABC):
    id: str = ""
    name: str = ""
    binary: str = ""
    install_hint: str = ""
    stage: str = ""
    requires_authorized: bool = True
    destructive: bool = False
    is_default: bool = False
    fallback_id: str | None = None
    output_suffix: str = ".json"
    description: str = ""

    def __init__(self, app_cfg: AppConfig):
        self.app_cfg = app_cfg
        self._binary_path: str | None = None
        self._availability_checked = False
        self._help_cache: str | None = None
        self._version_cache: str | None = None

    # -------------------------------------------------------------- discovery
    def _candidate_paths(self) -> list[Path]:
        candidates: list[Path] = []
        override = self.app_cfg.tool_paths.get(self.id) or self.app_cfg.tool_paths.get(self.binary)
        if override:
            candidates.append(Path(str(override)).expanduser())
        env_value = os.environ.get(f"RECON_TUI_{self.id.upper()}_PATH") or os.environ.get(
            f"RECON_TUI_{self.binary.upper()}_PATH"
        )
        if env_value:
            candidates.append(Path(env_value).expanduser())
        exe_dir = Path(sys.executable).parent
        candidates.append(exe_dir / self.binary)
        bundle_dir = package_root() / "bundle" / self.id
        candidates.extend(
            [
                bundle_dir / self.binary,
                bundle_dir / f"{self.binary}.exe",
                bundle_dir / f"{self.binary}.bin",
            ]
        )
        which = shutil.which(self.binary)
        if which:
            candidates.append(Path(which))
        return candidates

    def resolve_binary(self) -> str | None:
        for candidate in self._candidate_paths():
            try:
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return str(candidate)
            except OSError:
                continue
        # 某些配置可能是以 PATH 名称而非绝对路径给出。
        override = self.app_cfg.tool_paths.get(self.id) or self.app_cfg.tool_paths.get(self.binary)
        if override and "/" not in str(override) and os.sep not in str(override):
            found = shutil.which(str(override))
            if found:
                return found
        return None

    def available(self) -> bool:
        if not self._availability_checked:
            self._binary_path = self.resolve_binary()
            self._availability_checked = True
        return bool(self._binary_path)

    def binary_path(self) -> str:
        if not self.available():
            raise FileNotFoundError(f"{self.name or self.id} 不可用: {self.install_hint}")
        assert self._binary_path
        return self._binary_path

    def refresh(self) -> bool:
        self._availability_checked = False
        self._binary_path = None
        self._help_cache = None
        self._version_cache = None
        return self.available()

    def version(self) -> str:
        if self._version_cache is not None:
            return self._version_cache
        if not self.available():
            return ""
        try:
            proc = subprocess.run(
                [self.binary_path(), "--version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            text = (proc.stdout or proc.stderr or "").strip().splitlines()
            self._version_cache = text[0][:200] if text else ""
        except (OSError, subprocess.SubprocessError):
            self._version_cache = ""
        return self._version_cache

    def help_text(self) -> str:
        if self._help_cache is not None:
            return self._help_cache
        if not self.available():
            self._help_cache = ""
            return ""
        try:
            proc = subprocess.run(
                [self.binary_path(), "--help"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            self._help_cache = (proc.stdout or "") + "\n" + (proc.stderr or "")
        except (OSError, subprocess.SubprocessError):
            self._help_cache = ""
        return self._help_cache

    def status_label(self) -> str:
        if self.available():
            return "可用"
        return "不可用"

    # ------------------------------------------------------------- build/parse
    @abstractmethod
    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        """构造参数列表命令。禁止 shell 字符串；所有并发/速率参数来自 RateConfig。"""

    @abstractmethod
    def parse(
        self,
        stdout: str,
        stderr: str,
        *,
        output_text: str | None = None,
        target: Target | None = None,
        scope: Any = None,
    ) -> list[Finding]:
        """解析 stdout/stderr/输出文件；只返回 Finding，不自行发请求。"""

    def request_count(self, stdout: str, output_text: str | None = None) -> int | None:
        """从输出中解析实际请求数，用于预算结算。无法解析时返回 None。"""
        return None

    def estimated_requests(self, request: AdapterRequest) -> int:
        return 1

    # --------------------------------------------------------------- execution
    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.setdefault("PYTHONUNBUFFERED", "1")
        env.setdefault("NO_COLOR", "1")
        env.setdefault("RECON_TUI_PYTHON", sys.executable)
        return env

    def run_process(self, command: AdapterCommand, cancel_event=None) -> ProcessResult:
        """安全执行外部命令；shell=False；可中止。"""
        cmd = [str(x) for x in command.cmd]
        output_path = command.output_path
        cwd = str(output_path.parent) if output_path else None
        try:
            proc = subprocess.Popen(
                cmd,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=cwd,
                env=self._env(),
            )
        except OSError as exc:
            return ProcessResult(None, "", "", error=f"启动失败: {type(exc).__name__}: {exc}")
        deadline = time.monotonic() + max(1.0, command.timeout_seconds)
        cancelled = False
        timed_out = False
        out = err = ""
        try:
            while True:
                try:
                    out, err = proc.communicate(timeout=0.2)
                    break
                except subprocess.TimeoutExpired:
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        try:
                            proc.terminate()
                        except OSError:
                            pass
                        try:
                            out, err = proc.communicate(timeout=2)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            out, err = proc.communicate()
                        break
                    if time.monotonic() >= deadline:
                        timed_out = True
                        try:
                            proc.terminate()
                        except OSError:
                            pass
                        try:
                            out, err = proc.communicate(timeout=2)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            out, err = proc.communicate()
                        break
        except Exception as exc:
            try:
                proc.kill()
            except OSError:
                pass
            return ProcessResult(proc.returncode, out or "", err or "", error=f"执行异常: {exc}")
        return ProcessResult(
            proc.returncode,
            out or "",
            err or "",
            cancelled=cancelled,
            timed_out=timed_out,
        )

    # ---------------------------------------------------------------- helpers
    def base_url(self, request: AdapterRequest) -> str:
        return request.base_url or (request.target.urls[0] if request.target.urls else "")

    def domain(self, request: AdapterRequest) -> str:
        return (request.target.primary_domain or "").strip().lower().rstrip(".")

    def scope_check_url(self, scope: Any, url: str) -> bool:
        if scope is None:
            return True
        decision = scope.check(url, record=True)
        return decision.allowed


def iter_json_lines(text: str):
    """解析 JSONL，也兼容整段 JSON 数组；跳过非 JSON 行。"""
    import json

    stripped = (text or "").strip()
    if not stripped:
        return
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = []
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    yield item
            return
    for line in stripped.splitlines():
        line = line.strip()
        if not line or line[0] not in "[{":
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, list):
            for sub in item:
                if isinstance(sub, dict):
                    yield sub
        elif isinstance(item, dict):
            yield item
