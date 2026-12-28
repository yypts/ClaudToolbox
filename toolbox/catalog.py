"""Metadata for every tool bundled in ClaudToolbox."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ToolSpec:
    id: str
    name: str
    category: str
    description: str
    directory: str
    module: str | None = None  # python -m <module>; None means run script entry
    script: str | None = None  # e.g. "main.py"
    extra_pythonpath: tuple[str, ...] = ()
    needs_file: str | None = None  # "image" | "binary" | None
    file_caption: str = ""
    file_filter: str = "所有文件 (*)"
    accent: str = "#38bdf8"

    def entry_args(self) -> list[str]:
        if self.module:
            return ["-m", self.module]
        if self.script:
            return [self.script]
        raise ValueError(f"tool {self.id} has no entry point")


TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        id="recon",
        name="recon",
        category="信息侦察",
        description="授权 Web 信息侦察编排与证据聚合：被动/DNS/主动探测、指纹、目录发现（内置 dirsearch）、JS 分析与报告导出。",
        directory="recon-tui",
        module="recon_tui",
        accent="#38bdf8",
    ),
    ToolSpec(
        id="algotrace",
        name="algotrace",
        category="二进制分析",
        description="ELF / PE / Mach-O 二进制静态变换链追踪、算法指纹识别与 Python 骨架生成。",
        directory="algotrace-tui",
        module="algotrace_tui",
        accent="#60a5fa",
    ),
    ToolSpec(
        id="taint",
        name="taint",
        category="二进制分析",
        description="二进制静态污点传播与可控性分析，定位输入到危险操作的传播路径。",
        directory="taint-tui",
        module="taint_tui",
        needs_file="binary",
        file_caption="选择待分析的二进制文件",
        file_filter="二进制文件 (*.elf *.exe *.dll *.so *.bin *.out *.dylib *);;所有文件 (*)",
        accent="#38bdf8",
    ),
    ToolSpec(
        id="vol3",
        name="vol3",
        category="二进制分析",
        description="离线内存镜像分析（Volatility 3，内置 Volatility 2 standalone 引擎）。",
        directory="vol3-tui",
        module="vol3_tui",
        extra_pythonpath=("src",),
        needs_file="image",
        file_caption="选择内存镜像文件",
        file_filter="内存镜像 (*.raw *.mem *.vmem *.lime *.dmp *.dd *.img *.bin *.elf *);;所有文件 (*)",
        accent="#818cf8",
    ),
    ToolSpec(
        id="heap",
        name="heap",
        category="漏洞利用",
        description="glibc 堆布局建模、chunk/tcache/fastbin 操作与堆利用可行性推演。",
        directory="heap-tui",
        script="main.py",
        accent="#f472b6",
    ),
    ToolSpec(
        id="sqli",
        name="sqli",
        category="Web 安全",
        description="上下文感知 SQL 注入 Payload 构造，支持多方言预设、WAF 配置与编辑器自动补全。",
        directory="sqli-tui",
        module="sqli_tui",
        accent="#4ade80",
    ),
    ToolSpec(
        id="manual-sqli",
        name="ManualSQLi",
        category="Web 安全",
        description="Repeater 风格的手动 SQL 注入请求测试台，构造请求并按授权确认后发送。",
        directory="ManualSQLi",
        script="main.py",
        accent="#22c55e",
    ),
    ToolSpec(
        id="xss",
        name="xss",
        category="Web 安全",
        description="上下文感知 XSS Payload 构造、浏览器/过滤器差异与语法变形参考。",
        directory="xss-tui",
        module="xss_tui",
        accent="#fbbf24",
    ),
    ToolSpec(
        id="ssti",
        name="ssti",
        category="Web 安全",
        description="模板注入表达式变形、引擎上下文与利用链对比辅助。",
        directory="ssti-tui",
        module="ssti_tui",
        accent="#fb923c",
    ),
    ToolSpec(
        id="ssrf",
        name="ssrf",
        category="Web 安全",
        description="SSRF URL 变形、过滤器假设验证与推荐策略生成。",
        directory="ssrf-tui",
        module="ssrf_tui",
        accent="#2dd4bf",
    ),
    ToolSpec(
        id="upload",
        name="upload",
        category="Web 安全",
        description="文件上传载荷骨架变形、扩展名/内容解析差异速查与导出。",
        directory="upload-tui",
        module="upload_tui",
        accent="#a78bfa",
    ),
    ToolSpec(
        id="audit",
        name="audit",
        category="代码审计",
        description="静态代码审计、调用图可视化与 source→sink 路径分析。",
        directory="audit-tui",
        module="audit_tui",
        accent="#34d399",
    ),
    ToolSpec(
        id="bash-evasiv",
        name="bash-evasiv",
        category="命令构造",
        description="Bash 命令混淆变体生成与 PHP 无字母自增马构造。",
        directory="bash_evasiv_tui",
        module="bash_evasiv_tui",
        accent="#f87171",
    ),
    ToolSpec(
        id="deser",
        name="deser",
        category="命令构造",
        description="反序列化对象图构造与多语言序列化载荷生成（PHP/Java/Pickle/Ruby/.NET/YAML）。",
        directory="deser-tui",
        module="deser_tui",
        accent="#facc15",
    ),
    ToolSpec(
        id="postexp",
        name="postexp",
        category="命令构造",
        description="后渗透命令/API 骨架构造与中间件知识速查。",
        directory="postexp-tui",
        module="postexp_tui",
        accent="#c084fc",
    ),
)

CATEGORY_ORDER = ["信息侦察", "二进制分析", "Web 安全", "漏洞利用", "代码审计", "命令构造"]


def tools_root() -> Path:
    import os

    override = os.environ.get("CLAUD_TOOLBOX_TOOLS")
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parent.parent / "tools"


def find_tool(tool_id: str) -> ToolSpec | None:
    for spec in TOOLS:
        if spec.id == tool_id:
            return spec
    return None
