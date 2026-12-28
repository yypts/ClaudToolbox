"""Filter-assumption presets and their local evaluation rules.

An assumption is a *hypothesis* about input filtering or target hardening.
These rules never inspect a target; they only decide whether a skeleton should
be marked as conflicting and whether it should be recommended.
"""
from __future__ import annotations

import re

from .models import FilterAssumption, PresetBase
from .placeholders import strip_placeholders


def assumption_conflict(preset: PresetBase, assumption: FilterAssumption) -> bool:
    """Return True when ``preset`` is likely unsuitable under ``assumption``."""
    if assumption.caveat_only:
        return False
    if assumption.scope and preset.service_scope != assumption.scope:
        return False
    if assumption.id in preset.conflicts:
        return True

    skeleton = preset.skeleton or ""
    if assumption.strip_placeholders:
        skeleton = strip_placeholders(skeleton)
    folded = skeleton.casefold()

    if assumption.tokens:
        for token in assumption.tokens:
            if token.casefold() in folded:
                return True
    if assumption.regex and re.search(assumption.regex, skeleton, re.IGNORECASE | re.MULTILINE):
        return True
    if assumption.flag and bool(getattr(preset, assumption.flag, False)):
        return True
    if assumption.min_length and len(preset.skeleton or "") > assumption.min_length:
        return True
    return False


def conflict_messages(
    preset: PresetBase,
    assumptions: list[FilterAssumption],
) -> list[str]:
    """Human-readable conflict lines for one preset."""
    messages: list[str] = []
    for assumption in assumptions:
        if assumption_conflict(preset, assumption):
            note = assumption.conflict_note or f"{assumption.name} 假设下该骨架不适用"
            messages.append(f"{note}（{preset.id}）")
    return messages


# ---------------------------------------------------------------------------
# Built-in assumptions (25)
# ---------------------------------------------------------------------------
_KEYWORDS = ("cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget")
_KEYWORD_RE = r"(?<![A-Za-z0-9_])(?:" + "|".join(_KEYWORDS) + r")(?![A-Za-z0-9_])"


def builtin_assumptions() -> list[FilterAssumption]:
    return [
        FilterAssumption(
            id="keyword-blacklist",
            name="命令关键字黑名单",
            category="输入过滤",
            description="假设关键字 cmd、exec、system、popen、bash、sh、curl、wget 被过滤（去除占位符后检查）。",
            regex=_KEYWORD_RE,
            strip_placeholders=True,
            conflict_note="命令关键字黑名单假设下该骨架可能被过滤",
        ),
        FilterAssumption(
            id="filter-http",
            name="http:// 被过滤",
            category="输入过滤",
            description="假设明文 http:// 字符串被拦截。",
            tokens=("http://",),
            conflict_note="http:// 被过滤假设下该骨架可能被拦截",
        ),
        FilterAssumption(
            id="filter-https",
            name="https:// 被过滤",
            category="输入过滤",
            description="假设 https:// 字符串被拦截。",
            tokens=("https://",),
            conflict_note="https:// 被过滤假设下该骨架可能被拦截",
        ),
        FilterAssumption(
            id="filter-slash",
            name="/ 被过滤",
            category="输入过滤",
            description="假设斜杠 / 被过滤（API 路径与文件系统目录骨架会受影响）。",
            tokens=("/",),
            conflict_note="/ 被过滤假设下该路径型骨架不适用",
        ),
        FilterAssumption(
            id="filter-dot",
            name=". 被过滤",
            category="输入过滤",
            description="假设英文句点 . 被过滤（点号语法、扩展名与 JSON 字段会受影响）。",
            tokens=(".",),
            conflict_note=". 被过滤假设下该骨架可能被拦截",
        ),
        FilterAssumption(
            id="filter-space",
            name="空格被过滤",
            category="输入过滤",
            description="假设空格与换行被过滤（含空格分隔的命令骨架会受影响）。",
            regex=r"\s",
            conflict_note="空格被过滤假设下该骨架可能需要改用无空格写法",
        ),
        FilterAssumption(
            id="filter-semicolon",
            name="分号被过滤",
            category="输入过滤",
            description="假设分号 ; 被过滤。",
            tokens=(";",),
            conflict_note="分号被过滤假设下该骨架不适用",
        ),
        FilterAssumption(
            id="filter-pipe",
            name="管道被过滤",
            category="输入过滤",
            description="假设管道符 | 被过滤。",
            tokens=("|",),
            conflict_note="管道被过滤假设下该骨架不适用",
        ),
        FilterAssumption(
            id="filter-quotes",
            name="引号被过滤",
            category="输入过滤",
            description="假设单引号与双引号被过滤（带引号参数的骨架会受影响）。",
            tokens=('"', "'"),
            conflict_note="引号被过滤假设下该骨架需要改写引号",
        ),
        FilterAssumption(
            id="filter-backtick",
            name="反引号被过滤",
            category="输入过滤",
            description="假设反引号 ` 被过滤。",
            tokens=("`",),
            conflict_note="反引号被过滤假设下该骨架不适用",
        ),
        FilterAssumption(
            id="filter-cmdsubst",
            name="$() 被过滤",
            category="输入过滤",
            description="假设 $(...) 命令替换语法被过滤。",
            tokens=("$(",),
            conflict_note="$() 被过滤假设下该骨架不适用",
        ),
        FilterAssumption(
            id="length-limit",
            name="长度限制",
            category="输入过滤",
            description="假设输入长度受限（骨架超过 64 字符即标为冲突，阈值仅作提示）。",
            min_length=64,
            conflict_note="长度限制假设下该骨架可能超长",
        ),
        FilterAssumption(
            id="charset-limit",
            name="字符集限制",
            category="输入过滤",
            description="假设仅允许字母数字、下划线、花括号与少量分隔符；引号、括号等特殊字符会触发冲突提示。",
            regex=r"[^A-Za-z0-9_{}\s:.,/=\-]",
            conflict_note="字符集限制假设下该骨架包含特殊字符",
        ),
        FilterAssumption(
            id="egress-limited",
            name="出站连接被限制",
            category="网络条件",
            description="假设目标不能主动外连（带外 HTTP/DNS 回调与触发外部复制的骨架不适用）。",
            flag="requires_egress",
            conflict_note="出站连接被限制时该骨架不适用",
        ),
        FilterAssumption(
            id="dns-limited",
            name="DNS 被限制",
            category="网络条件",
            description="假设目标 DNS 解析受限（DNS 回调骨架不适用）。",
            flag="requires_dns",
            conflict_note="DNS 被限制时该回调骨架不适用",
        ),
        FilterAssumption(
            id="http-callback-limited",
            name="HTTP 回调被限制",
            category="网络条件",
            description="假设目标到回调地址的 HTTP 出站被限制（HTTP 回调骨架不适用）。",
            flag="requires_callback",
            conflict_note="HTTP 回调被限制时该回调骨架不适用",
        ),
        FilterAssumption(
            id="config-command-disabled",
            name="CONFIG 命令被重命名或禁用",
            category="Redis 配置",
            description="假设 Redis 已通过 ACL 或 rename-command 禁用、重命名 CONFIG。",
            scope="redis",
            regex=r"\bCONFIG\b",
            conflict_note="CONFIG 被禁用时该向量不可用",
        ),
        FilterAssumption(
            id="eval-disabled",
            name="EVAL/EVALSHA 被禁用",
            category="Redis 配置",
            description="假设 Redis 的 EVAL、EVALSHA、EVAL_RO 或 SCRIPT 被禁用或重命名。",
            scope="redis",
            regex=r"\bEVAL(?:_RO|SHA)?\b|\bSCRIPT\s+LOAD\b",
            conflict_note="EVAL/EVALSHA 被禁用时该向量不可用",
        ),
        FilterAssumption(
            id="module-disabled",
            name="MODULE 被禁用",
            category="Redis 配置",
            description="假设 Redis 的 MODULE 命令不可用。",
            scope="redis",
            regex=r"\bMODULE\b",
            conflict_note="MODULE 被禁用时该向量不可用",
        ),
        FilterAssumption(
            id="debug-disabled",
            name="DEBUG 被禁用",
            category="Redis 配置",
            description="假设 Redis 的 DEBUG 命令不可用。",
            scope="redis",
            regex=r"\bDEBUG\b",
            conflict_note="DEBUG 被禁用时该骨架不可用",
        ),
        FilterAssumption(
            id="slaveof-disabled",
            name="SLAVEOF/REPLICAOF 被禁用",
            category="Redis 配置",
            description="假设 Redis 的 SLAVEOF / REPLICAOF 被禁用或重命名。",
            scope="redis",
            regex=r"\b(?:REPLICAOF|SLAVEOF)\b",
            conflict_note="SLAVEOF/REPLICAOF 被禁用时该向量不可用",
        ),
        FilterAssumption(
            id="acl-restricted",
            name="ACL 被限制",
            category="Redis 配置",
            description="假设 Redis ACL 已限制 ACL 管理命令。",
            scope="redis",
            regex=r"\bACL\b",
            conflict_note="ACL 被限制时该向量不可用",
        ),
        FilterAssumption(
            id="protected-mode-on",
            name="protected-mode 开启",
            category="Redis 配置",
            description="假设 protected-mode yes 且未完成认证，未授权访问会受限；本项仅作上下文警示，不改变骨架适用性。",
            scope="redis",
            caveat_only=True,
            conflict_note="protected-mode 开启时未授权访问受限",
        ),
        FilterAssumption(
            id="rename-command",
            name="rename-command 配置",
            category="Redis 配置",
            description="假设目标通过 rename-command 重命名或禁用了常见敏感命令（按常见管理命令给出冲突提示）。",
            scope="redis",
            regex=r"\b(?:CONFIG|MODULE|EVAL(?:_RO|SHA)?|SCRIPT|SLAVEOF|REPLICAOF|DEBUG|ACL|FLUSHALL)\b",
            conflict_note="rename-command 配置下该命令可能已被重命名或禁用",
        ),
        FilterAssumption(
            id="acl-user-limited",
            name="ACL 用户权限限制",
            category="Redis 配置",
            description="假设当前 ACL 用户仅有受限命令集合；本项仅作上下文警示，具体以授权环境权限为准。",
            scope="redis",
            caveat_only=True,
            conflict_note="ACL 用户权限受限时该骨架可能无法执行",
        ),
    ]
