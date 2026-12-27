"""Offline unit tests for gwtest session tee logging (-L / --gwtest-log)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from gwtest.core.logging_utils import SessionLogTee, strip_ansi

pytestmark = pytest.mark.unit


def test_session_log_tee_strips_ansi_and_restores_streams(tmp_path: Path) -> None:
    assert strip_ansi("\x1b[1;32mPASSED\x1b[0m ok") == "PASSED ok"

    log_path = tmp_path / "nested" / "session.log"
    orig_out = sys.stdout
    orig_err = sys.stderr

    session = SessionLogTee(log_path, header="=== gwtest test log ===")
    session.start()
    try:
        print("\x1b[32mgreen stdout\x1b[0m")
        print("\x1b[31mred stderr\x1b[0m", file=sys.stderr)
    finally:
        session.stop()

    assert sys.stdout is orig_out
    assert sys.stderr is orig_err
    text = log_path.read_text(encoding="utf-8")
    assert "=== gwtest test log ===" in text
    assert "green stdout" in text
    assert "red stderr" in text
    assert "\x1b[" not in text


@pytest.mark.parametrize("flag", ["-L", "--gwtest-log"])
def test_pytest_gwtest_log_flag_tees_full_session_output(tmp_path: Path, flag: str) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GWTEST_")}
    log_path = tmp_path / f"run_{flag.lstrip('-')}.log"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/unit/test_zombie_probe.py",
            "-k",
            "test_parse_zombie_snapshot_and_find_new_zombies_delta",
            flag,
            str(log_path),
            "-v",
        ],
        cwd=str(repo_root),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "1 passed" in proc.stdout
    assert log_path.is_file()
    log_text = log_path.read_text(encoding="utf-8")
    assert "test_parse_zombie_snapshot_and_find_new_zombies_delta" in log_text
    assert "1 passed" in log_text
    assert "\x1b[" not in log_text
