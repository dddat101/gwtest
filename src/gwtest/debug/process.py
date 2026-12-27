"""Read-only DUT process table inspection for detecting leaked zombie processes."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Sequence

from .base import DutCommandCollector

# Fast BusyBox/POSIX /bin/sh scanner reading /proc/<pid>/status directly.
# Uses grep -l in C to pre-filter Z-state processes in milliseconds on embedded CPUs,
# then extracts Pid/PPid/State/Name only for matched zombie files.
ZOMBIE_SCAN_COMMAND = (
    "for s in $(grep -l 'State:.*Z' /proc/[0-9]*/status 2>/dev/null); do "
    '[ -r "$s" ] || continue; '
    'name=""; state=""; pid=""; ppid=""; '
    'while IFS= read -r line; do '
    'case "$line" in '
    'Name:*) name="${line#Name:}" ;; '
    'State:*) state="${line#State:}" ;; '
    'Pid:*) pid="${line#Pid:}" ;; '
    'PPid:*) ppid="${line#PPid:}" ;; '
    "esac; "
    'done < "$s"; '
    'case "$state" in '
    "*Z*) printf '%s|%s|%s|%s\\n' \"$pid\" \"$ppid\" \"$state\" \"$name\" ;; "
    "esac; "
    "done"
)


@dataclass(frozen=True)
class DutProcessInfo:
    """Normalized process entry parsed from Linux /proc/<pid>/status."""

    pid: int
    ppid: int
    state: str
    name: str

    @property
    def identity(self) -> tuple[int, int, str]:
        return (self.pid, self.ppid, self.name)


def parse_zombie_snapshot(stdout: str) -> tuple[DutProcessInfo, ...]:
    """Parse pipe- or tab-delimited zombie scan output into DutProcessInfo records."""
    records: list[DutProcessInfo] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        sep = "|" if "|" in line else "\t"
        parts = [part.strip() for part in line.split(sep, 3)]
        if len(parts) < 4:
            continue
        pid_raw, ppid_raw, state, name = parts
        try:
            pid = int(pid_raw)
            ppid = int(ppid_raw)
        except ValueError:
            continue
        records.append(DutProcessInfo(pid=pid, ppid=ppid, state=state, name=name))
    return tuple(records)


def find_new_zombies(
    before: Sequence[DutProcessInfo],
    after: Sequence[DutProcessInfo],
) -> tuple[DutProcessInfo, ...]:
    """Return zombies present in `after` that did not exist in `before`."""
    baseline = {proc.identity for proc in before}
    return tuple(proc for proc in after if proc.identity not in baseline)


def format_zombies(zombies: Sequence[DutProcessInfo]) -> str:
    """Format zombie entries concisely for assertion failure diagnostics."""
    if not zombies:
        return "none"
    return ", ".join(f"pid={z.pid} ppid={z.ppid} state='{z.state}' name='{z.name}'" for z in zombies)


class DutProcessProbe:
    """Inspects live DUT zombie processes through any configured DutCommandCollector."""

    def __init__(self, collector: DutCommandCollector) -> None:
        self._collector = collector

    def list_zombies(self) -> tuple[DutProcessInfo, ...]:
        result = self._collector.run_command(ZOMBIE_SCAN_COMMAND)
        if result.return_code != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise RuntimeError(
                f"DUT zombie process probe failed (rc={result.return_code}): {detail or 'no output'}"
            )
        return parse_zombie_snapshot(result.stdout)

    def wait_and_find_new_zombies(
        self,
        before: Sequence[DutProcessInfo],
        *,
        settle_s: float = 0.5,
    ) -> tuple[DutProcessInfo, ...]:
        """Allow brief child-reap grace window, then return newly created zombies."""
        if settle_s > 0:
            time.sleep(settle_s)
        after = self.list_zombies()
        return find_new_zombies(before, after)
