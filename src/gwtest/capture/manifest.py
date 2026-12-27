"""Per-run PCAP capture manifest schema and collision-safe filename helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Optional

_NON_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")


def sanitize_test_stem(nodeid: str, max_len: int = 100) -> str:
    """Turn a pytest nodeid into a filesystem-safe, collision-resistant filename stem."""
    raw_part = nodeid.rsplit("::", 1)[-1] if "::" in nodeid else nodeid
    cleaned = _NON_SAFE_RE.sub("_", raw_part)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("._-")
    if not cleaned:
        cleaned = "testcase"
    if len(cleaned) <= max_len:
        return cleaned
    digest = hashlib.sha1(nodeid.encode("utf-8")).hexdigest()[:6]
    prefix_len = max(1, max_len - 7)
    prefix = cleaned[:prefix_len].rstrip("._-")
    return f"{prefix}_{digest}"


@dataclass(frozen=True)
class ExtraPointArtifact:
    """Metadata for a secondary capture point artifact linked to a testcase."""

    pcap_file: str
    netns: Optional[str]
    interface: str
    bpf_filter: Optional[str]
    packet_count: Optional[int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "pcap_file": self.pcap_file,
            "netns": self.netns,
            "interface": self.interface,
            "bpf_filter": self.bpf_filter,
            "packet_count": self.packet_count,
        }


@dataclass(frozen=True)
class CaptureEntry:
    """Manifest record for a single retained per-testcase PCAP artifact."""

    seq: int
    nodeid: str
    outcome: str
    duration_s: float
    pcap_file: str
    tls_decrypted: bool
    packet_count: Optional[int]
    bpf_filter: Optional[str]
    wireshark_filter: str
    extra_pcaps: dict[str, ExtraPointArtifact] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "nodeid": self.nodeid,
            "outcome": self.outcome,
            "duration_s": round(self.duration_s, 3),
            "pcap_file": self.pcap_file,
            "tls_decrypted": self.tls_decrypted,
            "packet_count": self.packet_count,
            "bpf_filter": self.bpf_filter,
            "wireshark_filter": self.wireshark_filter,
            "extra_pcaps": {name: art.to_dict() for name, art in self.extra_pcaps.items()},
            "warnings": list(self.warnings),
        }


class CaptureRunManifest:
    """Mutable session-level index persisted to <run_dir>/manifest.json."""

    SCHEMA_VERSION = 1

    def __init__(
        self,
        *,
        run_id: str,
        capture_mode: str,
        runtime_mode: str,
        base_url: str,
        default_netns: Optional[str],
        default_interface: str,
        created_at: Optional[str] = None,
    ) -> None:
        self.run_id = run_id
        self.created_at = created_at or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        self.capture_mode = capture_mode
        self.runtime_mode = runtime_mode
        self.base_url = base_url
        self.default_netns = default_netns
        self.default_interface = default_interface
        self.discarded_skipped_count = 0
        self._entries: list[CaptureEntry] = []

    @property
    def entries(self) -> tuple[CaptureEntry, ...]:
        return tuple(self._entries)

    def next_seq(self) -> int:
        return len(self._entries) + 1

    def add_entry(self, entry: CaptureEntry) -> None:
        self._entries.append(entry)

    def record_discarded_skip(self) -> None:
        self.discarded_skipped_count += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.SCHEMA_VERSION,
            "run_id": self.run_id,
            "created_at": self.created_at,
            "capture_mode": self.capture_mode,
            "runtime_mode": self.runtime_mode,
            "base_url": self.base_url,
            "default_netns": self.default_netns,
            "default_interface": self.default_interface,
            "discarded_skipped_count": self.discarded_skipped_count,
            "entries": [entry.to_dict() for entry in self._entries],
        }

    def write_json(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        return path
