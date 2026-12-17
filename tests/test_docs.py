from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_detection_rule_reference_is_up_to_date() -> None:
    result = subprocess.run([sys.executable, "scripts/gen_rule_docs.py", "--check"], cwd=ROOT, check=False)
    assert result.returncode == 0, "docs/DETECTION_RULES.md is stale: run python scripts/gen_rule_docs.py"
