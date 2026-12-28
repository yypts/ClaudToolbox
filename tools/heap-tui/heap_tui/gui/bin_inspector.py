"""Bin inspector helpers (re-exported from formatting) and Qt dialog."""
from __future__ import annotations

from ..formatting import BinEntry, bin_summary, build_bin_entries
from ..core.model import HeapState

__all__ = ["BinEntry", "bin_summary", "build_bin_entries", "BinInspectorDialog"]


class BinInspectorDialog:
    """Qt dialog factory (imported lazily to keep pure helpers Tk/Qt-free)."""

    def __new__(cls, master, state: HeapState, on_select=None):
        from .app import open_bin_inspector_dialog

        return open_bin_inspector_dialog(master, state, on_select)
