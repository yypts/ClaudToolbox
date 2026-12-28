"""Confidence scoring and explicit limitation text."""
from __future__ import annotations

from ..core.model import confidence_rank, lower_confidence
from .state import TaintLabel

FLAG_LIMITATIONS: dict[str, str] = {
    "cross_func": "跨函数传播为粗粒度（仅参数/返回值级别；未建模结构体按值、variadic、多返回值）",
    "branch": "经过条件分支，未做路径敏感分析（分支下污点保守合并）",
    "branch_truncated": "分支摘要数量达到上限，部分分支未记录",
    "loop": "存在循环/回边，只做有限固定点传播，结果可能不完整",
    "alias": "未建模复杂指针别名/间接寻址（[reg+reg*scale]、多重指针解引用等）",
    "heap": "涉及堆内存：未建模堆与 malloc 返回地址，堆污点不在覆盖范围内",
    "unresolved": "进入未解析函数，污染可能扩散",
    "unknown_size": "输入缓冲区大小未知，覆盖范围仅按保守下界估计，溢出距离可能无法计算",
    "trace_truncated": "传播步骤达到最大深度，路径已截断",
    "state_truncated": "污点状态达到容量上限，部分传播被保守截断",
    "conservative_op": "部分算术/位运算/未建模指令采用保守污点合并",
    "return_merged": "跨函数返回值按污点来源粗粒度合并，未做调用上下文敏感分析",
    "indirect": "间接调用/跳转目标在运行时确定，未继续深入被调函数",
    "argv": "argv 参数区/运行时内存未建模，仅保守追踪 argv 指针",
    "format_dynamic": "格式串内容来自输入，但未解析格式占位符对应的后续参数",
    "unknown_fd": "输入函数的 fd 参数不是静态常量，来源判定存在不确定性",
    "internal_truncated": "分析达到函数/路径上限，部分函数未分析",
}

FLAG_ORDER = list(FLAG_LIMITATIONS.keys())


def _medium_risks(label: TaintLabel, source_confidence: str) -> int:
    risks = 0
    if source_confidence != "high":
        risks += 1
    if "branch" in label.flags:
        risks += 1
    if "conservative_op" in label.flags:
        risks += 1
    if "unknown_size" in label.flags:
        risks += 1
    if "branch_truncated" in label.flags:
        risks += 1
    if "format_dynamic" in label.flags:
        risks += 1
    if "unknown_fd" in label.flags:
        risks += 1
    # A single cross-function hop is a medium risk; multi-hop is handled as
    # a hard low condition below.
    if "cross_func" in label.flags:
        risks += 1
    return risks


def score_confidence(
    label: TaintLabel,
    source_confidence: str,
    kind: str,
    offset: int | None,
    source_kind: str = "",
) -> str:
    """Score high/medium/low according to the documented rules."""
    flags = label.flags
    hard_low = False
    if source_confidence == "low":
        return "low"
    if kind in ("indirect_call", "indirect_jmp", "unresolved_call"):
        hard_low = True
    if flags & {"unresolved", "alias", "heap", "loop", "trace_truncated", "state_truncated", "argv"}:
        hard_low = True
    if offset is None:
        hard_low = True
    if "cross_func" in flags and (label.cross_count >= 2 or len(label.chain) > 2):
        hard_low = True
    if "return_merged" in flags and "branch" in flags:
        hard_low = True
    if source_kind == "argv":
        hard_low = True
    if hard_low:
        return "low"

    risks = _medium_risks(label, source_confidence)
    if risks == 0:
        return "high"
    if risks >= 2:
        return "low"
    return "medium"


def limitations_for(
    label: TaintLabel,
    kind: str,
    offset: int | None,
    source_kind: str = "",
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()

    def add(text: str) -> None:
        if text and text not in seen:
            seen.add(text)
            out.append(text)

    for flag in FLAG_ORDER:
        if flag in label.flags:
            add(FLAG_LIMITATIONS[flag])
    if "cross_func" in label.flags and (label.cross_count >= 2 or len(label.chain) > 2):
        add("跨多层函数调用，调用链较长且未做上下文敏感分析")
    if offset is None:
        add("输入到 sink 的字节偏移无法由静态常量计算")
    if source_kind == "argv":
        add("来源为 argv 指针，参数区/堆内容未展开")
    if "argv" in label.flags:
        add("argv 来源仅按指针级污点处理，argv[1] 指向内容未展开")
    if kind == "ret_overwrite":
        add("污点到达返回地址只说明静态可控性；未判断 NX/Canary/ASLR/CFI 等缓解是否使其不可利用")
    if kind in ("printf_format",):
        add("仅识别到格式串参数受污染，未分析 %n 等具体格式化效果")
    if kind == "write_arg":
        add("仅识别输出缓冲区受污染，是否实际泄露取决于运行时输出路径")
    if kind in ("system_arg", "execve_arg"):
        add("仅识别参数受污染，未判断运行时命令/程序是否执行成功")
    add("仅说明静态可控性，不判断可利用性，不生成 exploit、libc 偏移或 ROP 链")
    return out
