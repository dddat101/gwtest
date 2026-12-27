"""Opt-in per-testcase PCAP packet capture, TLS secret packaging, and run manifests."""

from __future__ import annotations

from .manager import (
    ActiveCaptureHandle,
    CaptureMarkerOptions,
    PcapCaptureManager,
    parse_pcap_marker_options,
)
from .manifest import (
    CaptureEntry,
    CaptureRunManifest,
    ExtraPointArtifact,
    sanitize_test_stem,
)
from .packaging import EditcapPackager, PackagedArtifact
from .runner import (
    CaptureProcessRunner,
    RunningCapture,
    SubprocessTcpdumpRunner,
    derive_default_bpf,
    resolve_default_interface,
)

__all__ = [
    "ActiveCaptureHandle",
    "CaptureEntry",
    "CaptureMarkerOptions",
    "CaptureProcessRunner",
    "CaptureRunManifest",
    "EditcapPackager",
    "ExtraPointArtifact",
    "PackagedArtifact",
    "PcapCaptureManager",
    "RunningCapture",
    "SubprocessTcpdumpRunner",
    "derive_default_bpf",
    "parse_pcap_marker_options",
    "resolve_default_interface",
    "sanitize_test_stem",
]
