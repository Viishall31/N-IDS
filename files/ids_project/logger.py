"""
logger.py — IDS Logger
Thread-safe in-memory log buffer consumed by the SSE stream.
"""

import threading
import json
from datetime import datetime


class IDSLogger:
    """
    Lightweight ring-buffer logger.
    Each line is a JSON string: {"msg": "...", "cls": "t-info"}
    """

    CLS_MAP = {
        "info":    "t-info",
        "warn":    "t-warn",
        "error":   "t-error",
        "success": "t-success",
        "dim":     "t-dim",
    }

    def __init__(self, max_lines=300):
        self._lock     = threading.Lock()
        self._lines    = []
        self._max      = max_lines

    def log(self, msg: str, level: str = "dim"):
        cls = self.CLS_MAP.get(level, "t-dim")
        entry = json.dumps({"msg": msg, "cls": cls})
        with self._lock:
            self._lines.append(entry)
            if len(self._lines) > self._max:
                self._lines.pop(0)
        # Also print to console for debugging
        print(f"[IDS] {msg}")

    def get_lines(self):
        with self._lock:
            return list(self._lines)
