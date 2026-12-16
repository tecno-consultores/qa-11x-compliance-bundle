# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit test for `python3 -m compliance_bundle` entrypoint (REQ-006)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import compliance_bundle


def test_req_006_python_module_entrypoint() -> None:
    # REQ-006: verify python3 -m compliance_bundle CLI execution
    assert compliance_bundle.__file__ is not None
    pkg_parent = str(Path(compliance_bundle.__file__).resolve().parents[1])
    proc = subprocess.run(
        [sys.executable, "-m", "compliance_bundle", "--version"],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": pkg_parent},
        check=False,
    )
    assert proc.returncode == 0
    assert "qa-11x-compliance-bundle 1.2.0" in proc.stdout
