from __future__ import annotations

import ast
import logging
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "sentinel"
RESERVED = set(vars(logging.LogRecord("n", logging.INFO, "p", 1, "m", None, None))) | {"message", "asctime"}


def test_log_extra_keys_do_not_collide_with_logrecord_attributes() -> None:
    """logging raises KeyError at runtime if `extra` overwrites a LogRecord attribute."""
    offenders = []
    for path in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.keyword) and node.arg == "extra" and isinstance(node.value, ast.Dict):
                for key in node.value.keys:
                    if isinstance(key, ast.Constant) and key.value in RESERVED:
                        offenders.append(f"{path.relative_to(SRC)}:{key.lineno} {key.value!r}")
    assert offenders == []
