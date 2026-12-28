"""会话持久化。

会话保存于 ~/.recon-tui/sessions/<session_id>/session.json。
只保存脱敏后的 Finding（不保存 full_value）、阶段进度、已完成项、日志与原始输出。
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .model import BlockedRequest, Finding, Target, utc_now


class SessionStore:
    VERSION = 1

    def __init__(self, root: Path):
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True)

    def session_dir(self, session_id: str) -> Path:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in str(session_id))[:80]
        return self.root / (safe or "session")

    def session_file(self, session_id: str) -> Path:
        return self.session_dir(session_id) / "session.json"

    def exists(self, session_id: str) -> bool:
        return self.session_file(session_id).is_file()

    def save(
        self,
        *,
        target: Target,
        findings: list[Finding],
        stage_state: dict[str, dict[str, Any]],
        blocked_requests: list[BlockedRequest],
        budget_used: int = 0,
        raw_outputs: list[dict[str, Any]] | None = None,
        logs: list[dict[str, Any]] | None = None,
        selected_finding: str | None = None,
    ) -> Path:
        sid = target.id
        directory = self.session_dir(sid)
        directory.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "version": self.VERSION,
            "saved_at": utc_now(),
            "target": target.to_dict(),
            "findings": [f.to_dict() for f in findings],
            # full_value 明确排除，禁止写入磁盘。
            "stage_state": stage_state,
            "blocked_requests": [b.to_dict() for b in blocked_requests],
            "budget_used": int(budget_used),
            "raw_outputs": raw_outputs or [],
            "logs": logs or [],
            "selected_finding": selected_finding,
        }
        path = self.session_file(sid)
        tmp = path.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        tmp.replace(path)
        # 同时维护一个 latest 指针，便于“恢复最近会话”。
        meta = {"session_id": sid, "saved_at": payload["saved_at"]}
        try:
            (self.root / "latest.json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass
        return path

    def load(self, session_id: str) -> dict[str, Any] | None:
        path = self.session_file(session_id)
        if not path.is_file():
            return None
        try:
            with path.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, json.JSONDecodeError):
            return None

    def load_latest(self) -> dict[str, Any] | None:
        meta_path = self.root / "latest.json"
        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                data = self.load(meta.get("session_id", ""))
                if data:
                    return data
            except (OSError, json.JSONDecodeError):
                pass
        for path in sorted(self.root.glob("*/session.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
        return None

    def list_sessions(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for path in sorted(self.root.glob("*/session.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                items.append(
                    {
                        "session_id": data.get("target", {}).get("id", path.parent.name),
                        "target": data.get("target", {}).get("name", ""),
                        "domain": data.get("target", {}).get("primary_domain", ""),
                        "saved_at": data.get("saved_at", ""),
                        "findings": len(data.get("findings", [])),
                    }
                )
            except (OSError, json.JSONDecodeError):
                continue
        return items
