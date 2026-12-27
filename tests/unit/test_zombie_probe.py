"""Offline unit tests for DUT zombie process detection (/proc scanner + delta tracking)."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from gwtest.debug import (
    CommandOutput,
    DutProcessInfo,
    DutProcessProbe,
    ZOMBIE_SCAN_COMMAND,
    find_new_zombies,
    parse_zombie_snapshot,
)

pytestmark = pytest.mark.unit


def test_parse_zombie_snapshot_and_find_new_zombies_delta() -> None:
    raw = (
        "101\t1\tZ (zombie)\tping\n"
        "  202\t  55\tZ (zombie)\tworker_a  \n"
        "malformed-line-ignored\n"
        "\n"
    )
    parsed = parse_zombie_snapshot(raw)
    assert parsed == (
        DutProcessInfo(pid=101, ppid=1, state="Z (zombie)", name="ping"),
        DutProcessInfo(pid=202, ppid=55, state="Z (zombie)", name="worker_a"),
    )

    before = (DutProcessInfo(pid=101, ppid=1, state="Z (zombie)", name="old_proc"),)
    after = (
        DutProcessInfo(pid=101, ppid=1, state="Z (zombie)", name="old_proc"),
        DutProcessInfo(pid=303, ppid=88, state="Z (zombie)", name="worker_b"),
    )
    leaked = find_new_zombies(before, after)
    assert leaked == (DutProcessInfo(pid=303, ppid=88, state="Z (zombie)", name="worker_b"),)


def test_dut_process_probe_uses_collector_and_raises_on_collector_failure() -> None:
    class _OkCollector:
        def __init__(self) -> None:
            self.commands: list[str] = []

        def run_command(self, remote_cmd: str) -> CommandOutput:
            self.commands.append(remote_cmd)
            return CommandOutput(0, "404\t12\tZ (zombie)\tping\n", "")

    ok_col = _OkCollector()
    probe = DutProcessProbe(ok_col)
    zombies = probe.list_zombies()
    assert len(ok_col.commands) == 1
    assert "/proc/[0-9]*/status" in ok_col.commands[0]
    assert zombies == (DutProcessInfo(pid=404, ppid=12, state="Z (zombie)", name="ping"),)

    class _FailCollector:
        def run_command(self, remote_cmd: str) -> CommandOutput:
            return CommandOutput(255, "", "Permission denied (publickey)")

    bad_probe = DutProcessProbe(_FailCollector())
    with pytest.raises(RuntimeError, match="Permission denied"):
        bad_probe.list_zombies()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc required")
def test_posix_proc_zombie_scan_command_detects_real_unreaped_linux_zombie() -> None:
    """Verify ZOMBIE_SCAN_COMMAND detects a real kernel Z-state child and clears once reaped."""
    before_out = subprocess.run(
        ["/bin/sh", "-c", ZOMBIE_SCAN_COMMAND],
        capture_output=True,
        text=True,
        check=True,
    )
    before = parse_zombie_snapshot(before_out.stdout)

    child = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        # Wait briefly so child exits and enters Z (zombie) state while unreaped
        deadline = time.monotonic() + 3.0
        detected: tuple[DutProcessInfo, ...] = ()
        while time.monotonic() < deadline:
            during_out = subprocess.run(
                ["/bin/sh", "-c", ZOMBIE_SCAN_COMMAND],
                capture_output=True,
                text=True,
                check=True,
            )
            detected = find_new_zombies(before, parse_zombie_snapshot(during_out.stdout))
            if any(z.pid == child.pid for z in detected):
                break
            time.sleep(0.02)

        assert any(z.pid == child.pid and z.ppid == os.getpid() for z in detected), (
            f"Expected zombie pid={child.pid} ppid={os.getpid()} in {detected}"
        )
    finally:
        child.wait(timeout=5.0)

    after_out = subprocess.run(
        ["/bin/sh", "-c", ZOMBIE_SCAN_COMMAND],
        capture_output=True,
        text=True,
        check=True,
    )
    after_leaked = find_new_zombies(before, parse_zombie_snapshot(after_out.stdout))
    assert not any(z.pid == child.pid for z in after_leaked)


def test_ssh_collector_places_sshpass_before_sudo_netns_exec() -> None:
    import shutil
    from gwtest.core import DebugConfig
    from gwtest.debug import SshDutCollector

    if shutil.which("sshpass") is None:
        pytest.skip("sshpass not installed")
    cfg = DebugConfig(
        enabled=True,
        transport="ssh",
        host="192.168.1.1",
        user="root",
        password="secret",
        netns="ns-pc",
    )
    argv = SshDutCollector(cfg).build_argv("true")
    assert argv[:2] == ["sshpass", "-e"]
    assert "ip" in argv and "netns" in argv and "ns-pc" in argv
    assert "secret" not in argv

    iface_argv = SshDutCollector(
        DebugConfig(
            enabled=True,
            transport="ssh",
            host="192.168.1.1",
            user="root",
            key_path="/tmp/fake_key",
            netns=None,
            interface="eth1",
        )
    ).build_argv("id")
    assert "-B" in iface_argv and iface_argv[iface_argv.index("-B") + 1] == "eth1"


def test_ssh_collector_wraps_payload_with_sh_and_extracts_marked_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from gwtest.core import DebugConfig
    from gwtest.debug import SshDutCollector
    from gwtest.debug.ssh_collector import build_wrapped_payload, extract_marked_output

    payload = build_wrapped_payload(
        "echo hello",
        start_marker="__START__",
        end_marker="__END__",
    )
    lines = payload.splitlines()
    assert lines[0] == "sh"
    assert any("PATH=" in ln for ln in lines)
    assert 'echo "__START__"' in lines
    assert "echo hello" in lines
    assert "__gwtest_rc=$?" in lines
    assert 'printf "%s:%s\\n" "__END__" "$__gwtest_rc"' in lines
    assert lines[-2:] == ["exit", "exit"]

    noisy_dut_output = (
        "Router Management CLI v1.0\r\n"
        "> sh\r\n"
        "# echo \"__START__\"\r\n"
        "__START__\r\n"
        "101|1|Z (zombie)|ping\r\n"
        "__END__\r\n"
        "# exit\r\n"
        "> exit\r\n"
    )
    extracted = extract_marked_output(noisy_dut_output, start_marker="__START__", end_marker="__END__")
    assert extracted == "101|1|Z (zombie)|ping"
    assert extract_marked_output("no markers here", start_marker="__START__", end_marker="__END__") is None

    # Verify SshDutCollector.run_command returns immediately on end_marker even if remote shell stays open
    cfg = DebugConfig(
        enabled=True,
        transport="ssh",
        host="192.168.1.1",
        user="root",
        netns=None,
        timeout_s=5.0,
    )
    collector = SshDutCollector(cfg)

    # Simulate an embedded router CLI that accepts `sh`, emits markers + payload, and never exits
    sim_script = (
        "import re, sys, time\n"
        "data = sys.stdin.read()\n"
        "assert data.startswith('sh\\n'), data\n"
        "start_m = re.search(r'__GWTEST_SSH_START_[0-9a-f]+__', data).group(0)\n"
        "end_m = re.search(r'__GWTEST_SSH_END_[0-9a-f]+__', data).group(0)\n"
        "rc = 23 if 'fail_cmd' in data else 0\n"
        "sys.stdout.write(f'Router CLI\\r\\n> sh\\r\\n{start_m}\\r\\n202|1|Z (zombie)|worker_a\\r\\n{end_m}:{rc}\\r\\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(30)\n"
    )
    monkeypatch.setattr(collector, "build_argv", lambda remote_cmd=None: [sys.executable, "-c", sim_script])
    t0 = time.monotonic()
    res = collector.run_command("echo probe")
    elapsed = time.monotonic() - t0
    assert res.return_code == 0
    assert res.stdout == "202|1|Z (zombie)|worker_a"
    assert elapsed < 2.0

    res_fail = collector.run_command("fail_cmd")
    assert res_fail.return_code == 23
    assert res_fail.stdout == "202|1|Z (zombie)|worker_a"

    # Verify timeout surfaces decoded partial stderr/stdout for immediate diagnosis
    timeout_cfg = DebugConfig(
        enabled=True,
        transport="ssh",
        host="192.168.1.1",
        user="root",
        netns=None,
        timeout_s=0.3,
    )
    timeout_col = SshDutCollector(timeout_cfg)
    hang_script = (
        "import sys, time\n"
        "sys.stdout.write('Router prompt> ')\n"
        "sys.stdout.flush()\n"
        "sys.stderr.write('debug hang info\\n')\n"
        "sys.stderr.flush()\n"
        "time.sleep(10)\n"
    )
    monkeypatch.setattr(timeout_col, "build_argv", lambda remote_cmd=None: [sys.executable, "-c", hang_script])
    res_to = timeout_col.run_command("echo probe")
    assert res_to.return_code == 124
    assert "Router prompt>" in res_to.stderr
    assert "debug hang info" in res_to.stderr
