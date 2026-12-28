"""授权门禁与非破坏性约束。"""
from __future__ import annotations

from .errors import AuthorizationError
from .model import ACTIVE_STAGES, STAGE_LABELS, Target

# 仅允许只读方法。代码中没有构造其他方法的请求。
ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD"})


def validate_authorization_fields(authorized: bool, note: str) -> None:
    if authorized and not (note or "").strip():
        raise AuthorizationError("勾选授权后必须填写 authorization_note，例如“客户书面授权编号 XXX”或“CTF 比赛题目”")


def target_is_authorized(target: Target | None) -> bool:
    return bool(target and target.authorized and (target.authorization_note or "").strip())


def require_authorized(target: Target | None, action: str = "主动阶段") -> None:
    if target is None:
        raise AuthorizationError(f"未选择目标，无法执行{action}")
    if not target.authorized:
        raise AuthorizationError(f"需要授权确认：{action}需要先勾选 authorized")
    if not (target.authorization_note or "").strip():
        raise AuthorizationError("需要授权确认：请填写 authorization_note 授权说明")


def stage_requires_authorization(stage: str) -> bool:
    return stage in ACTIVE_STAGES


def stage_is_allowed(target: Target | None, stage: str) -> bool:
    """当前授权状态是否允许进入该阶段（阶段内敏感子项仍需单独确认）。"""
    if stage_requires_authorization(stage):
        return target_is_authorized(target)
    return target is not None


def assert_stage_allowed(target: Target | None, stage: str) -> None:
    if target is None:
        raise AuthorizationError("未选择目标")
    if stage not in STAGE_LABELS:
        raise AuthorizationError(f"未知阶段: {stage}")
    if stage_requires_authorization(stage):
        require_authorized(target, STAGE_LABELS.get(stage, stage))


def assert_non_destructive_method(method: str) -> str:
    method = (method or "").upper()
    if method not in ALLOWED_HTTP_METHODS:
        raise AuthorizationError(f"非破坏性约束拒绝 HTTP 方法: {method}（仅允许 GET/HEAD）")
    return method


def require_sensitive_probe(target: Target | None) -> None:
    """敏感文件探测的四重门禁之一：授权目标 + 显式确认由调用方/UI 负责。"""
    require_authorized(target, "敏感文件探测")
