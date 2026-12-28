"""统一异常类型。"""
from __future__ import annotations


class ReconError(Exception):
    """recon-tui 基础异常。"""


class ScopeViolation(ReconError):
    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason
        super().__init__(f"范围校验拒绝 {url}: {reason}")


class AuthorizationError(ReconError):
    """未授权或授权说明缺失时拒绝执行主动操作。"""


class BudgetExceeded(ReconError):
    def __init__(self, limit: int, used: int, requested: int = 1):
        self.limit = limit
        self.used = used
        self.requested = requested
        super().__init__(
            f"预计请求数超出预算上限：已使用 {used}/{limit}，本次需要 {requested}。"
        )


class BudgetPreflightError(BudgetExceeded):
    """外部工具调用前预扣预算失败。"""


class StageCancelled(ReconError):
    """用户中止或取消令牌触发。"""


class ToolUnavailable(ReconError):
    def __init__(self, adapter_id: str, message: str, hint: str = ""):
        self.adapter_id = adapter_id
        self.hint = hint
        super().__init__(message)


class ToolExecutionError(ReconError):
    def __init__(self, message: str, stdout: str = "", stderr: str = "", returncode: int | None = None):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        super().__init__(message)


class ConfirmationDenied(ReconError):
    """用户在确认框中选择取消。"""
