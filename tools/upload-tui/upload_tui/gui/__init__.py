"""CustomTkinter desktop GUI package for upload-tui."""

from __future__ import annotations

__all__ = ["UploadGuiApp"]


def __getattr__(name: str):
    if name == "UploadGuiApp":
        from .app import UploadGuiApp

        return UploadGuiApp
    raise AttributeError(name)
