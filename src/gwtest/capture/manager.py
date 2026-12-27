"""High-level per-testcase PCAP capture lifecycle manager."""

from __future__ import annotations

import atexit
from dataclasses import dataclass, field
from datetime import datetime
import os
from pathlib import Path
import threading
from typing import Any, Mapping, Optional, Sequence
import uuid
import weakref

from gwtest.core.config import CaptureConfig, CapturePointConfig, _parse_bool
from gwtest.core.exceptions import CaptureError, ConfigError

from .manifest import CaptureEntry, CaptureRunManifest, ExtraPointArtifact, sanitize_test_stem
from .packaging import EditcapPackager
from .runner import (
    CaptureProcessRunner,
    RunningCapture,
    SubprocessTcpdumpRunner,
    derive_default_bpf,
    resolve_default_interface,
)


@dataclass(frozen=True)
class CaptureMarkerOptions:
    """Per-testcase overrides parsed from @pytest.mark.pcap(...)."""

    bpf: Optional[str] = None
    interface: Optional[str] = None
    netns: Optional[str] = None
    inject_tls_keys: Optional[bool] = None
    extra_points: Optional[tuple[CapturePointConfig, ...]] = None


_ALLOWED_MARKER_KWARGS = frozenset({"bpf", "interface", "netns", "inject_tls_keys", "extra_points"})


def parse_pcap_marker_options(
    kwargs: Mapping[str, Any],
    *,
    args: Sequence[Any] = (),
) -> CaptureMarkerOptions:
    """Parse and validate arguments passed to @pytest.mark.pcap(...)."""
    if args:
        raise ConfigError(
            f"@pytest.mark.pcap(...) does not accept positional arguments: {args!r}; "
            f"use keyword options {sorted(_ALLOWED_MARKER_KWARGS)}"
        )
    unknown = sorted(set(kwargs.keys()) - _ALLOWED_MARKER_KWARGS)
    if unknown:
        raise ConfigError(
            f"Unsupported @pytest.mark.pcap option(s): {', '.join(unknown)}; "
            f"allowed options: {', '.join(sorted(_ALLOWED_MARKER_KWARGS))}"
        )

    bpf = str(kwargs["bpf"]).strip() if kwargs.get("bpf") is not None else None
    interface = str(kwargs["interface"]).strip() if kwargs.get("interface") is not None else None
    netns = str(kwargs["netns"]).strip() if kwargs.get("netns") is not None else None
    inject_raw = kwargs.get("inject_tls_keys")
    inject_tls_keys = _parse_bool(inject_raw) if inject_raw is not None else None

    parsed_points: Optional[tuple[CapturePointConfig, ...]] = None
    if "extra_points" in kwargs and kwargs["extra_points"] is not None:
        raw_points = kwargs["extra_points"]
        if not isinstance(raw_points, Sequence) or isinstance(raw_points, (str, bytes)):
            raise ConfigError("@pytest.mark.pcap(extra_points=...) must be a sequence")
        items: list[CapturePointConfig] = []
        for entry in raw_points:
            if isinstance(entry, CapturePointConfig):
                items.append(entry)
            elif isinstance(entry, Mapping):
                name = str(entry.get("name") or "").strip()
                if not name:
                    raise ConfigError("Each extra_points mapping requires a non-empty 'name'")
                pt_netns = str(entry["netns"]).strip() if entry.get("netns") else None
                pt_iface = str(entry.get("interface") or "eth0").strip() or "eth0"
                pt_bpf = str(entry["bpf_filter"]).strip() if entry.get("bpf_filter") is not None else None
                items.append(
                    CapturePointConfig(
                        name=name,
                        netns=pt_netns,
                        interface=pt_iface,
                        bpf_filter=pt_bpf,
                    )
                )
            else:
                raise ConfigError(
                    "Each entry in @pytest.mark.pcap(extra_points=...) must be CapturePointConfig or mapping"
                )
        parsed_points = tuple(items)

    return CaptureMarkerOptions(
        bpf=bpf,
        interface=interface or None,
        netns=netns or None,
        inject_tls_keys=inject_tls_keys,
        extra_points=parsed_points,
    )


@dataclass
class ActiveCaptureHandle:
    """In-flight capture state for one testcase."""

    nodeid: str
    ssl_keylog_file: Optional[Path]
    inject_tls_keys: bool
    primary: RunningCapture
    extras: list[RunningCapture] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _cleanup_weak_manager(ref: weakref.ReferenceType[PcapCaptureManager]) -> None:
    manager = ref()
    if manager is not None:
        manager.cleanup_active()


class PcapCaptureManager:
    """Orchestrates lazy per-run directories, per-test tcpdump handles, packaging, and manifests."""

    def __init__(
        self,
        config: CaptureConfig,
        *,
        runtime_mode: str,
        base_url: str,
        runner: Optional[CaptureProcessRunner] = None,
        packager: Optional[EditcapPackager] = None,
    ) -> None:
        self._config = config
        self._runtime_mode = runtime_mode
        self._base_url = base_url
        self._runner: CaptureProcessRunner = runner or SubprocessTcpdumpRunner()
        self._packager: EditcapPackager = packager or EditcapPackager()
        self._lock = threading.Lock()
        self._active: dict[int, ActiveCaptureHandle] = {}
        self._run_dir: Optional[Path] = None
        self._run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_iface = config.interface or resolve_default_interface(config.netns, base_url)
        self._manifest = CaptureRunManifest(
            run_id=self._run_id,
            capture_mode=config.mode,
            runtime_mode=runtime_mode,
            base_url=base_url,
            default_netns=config.netns,
            default_interface=default_iface,
        )
        atexit.register(_cleanup_weak_manager, weakref.ref(self))

    @property
    def config(self) -> CaptureConfig:
        return self._config

    @property
    def manifest(self) -> CaptureRunManifest:
        return self._manifest

    @property
    def run_dir(self) -> Optional[Path]:
        return self._run_dir

    def should_capture(self, *, has_marker: bool, is_unit_test: bool) -> bool:
        """Determine whether the current testcase should start packet capture."""
        mode = self._config.mode
        if mode == "off":
            return False
        if mode == "marked":
            return has_marker
        if mode in {"all", "failed"}:
            return has_marker or not is_unit_test
        return False

    def _ensure_run_dir(self) -> Path:
        if self._run_dir is None:
            candidate = self._config.output_dir / self._run_id
            suffix = 1
            while candidate.exists():
                candidate = self._config.output_dir / f"{self._run_id}_{suffix}"
                suffix += 1
            candidate.mkdir(parents=True, exist_ok=True)
            self._run_dir = candidate
            self._run_id = candidate.name
            self._manifest.run_id = candidate.name
        return self._run_dir

    def _merge_extra_points(
        self,
        marker_options: Optional[CaptureMarkerOptions],
    ) -> tuple[CapturePointConfig, ...]:
        if marker_options is None or marker_options.extra_points is None:
            return self._config.extra_points
        if len(marker_options.extra_points) == 0:
            return ()
        merged: dict[str, CapturePointConfig] = {pt.name: pt for pt in self._config.extra_points}
        for pt in marker_options.extra_points:
            merged[pt.name] = pt
        return tuple(merged.values())

    def _resolve_primary_bpf(self, marker_options: Optional[CaptureMarkerOptions]) -> Optional[str]:
        if marker_options is not None and marker_options.bpf is not None:
            return marker_options.bpf if marker_options.bpf else None
        if self._config.bpf_filter is not None:
            return self._config.bpf_filter if self._config.bpf_filter else None
        return derive_default_bpf(self._base_url)

    def start_test_capture(
        self,
        nodeid: str,
        *,
        has_marker: bool,
        is_unit_test: bool,
        marker_options: Optional[CaptureMarkerOptions] = None,
    ) -> Optional[ActiveCaptureHandle]:
        """Start tcpdump capture(s) for a single testcase when enabled."""
        if not self.should_capture(has_marker=has_marker, is_unit_test=is_unit_test):
            return None

        run_dir = self._ensure_run_dir()
        token = uuid.uuid4().hex[:8]
        primary_netns = (
            marker_options.netns
            if (marker_options is not None and marker_options.netns is not None)
            else self._config.netns
        )
        primary_iface = (
            marker_options.interface
            if (marker_options is not None and marker_options.interface is not None)
            else (self._config.interface or resolve_default_interface(primary_netns, self._base_url))
        )
        primary_bpf = self._resolve_primary_bpf(marker_options)
        inject_tls_keys = (
            marker_options.inject_tls_keys
            if (marker_options is not None and marker_options.inject_tls_keys is not None)
            else self._config.inject_tls_keys
        )

        keylog_path: Optional[Path] = None
        if inject_tls_keys:
            keylog_path = run_dir / f".staging_{token}.keylog"
            keylog_path.touch(exist_ok=True)
            try:
                os.chmod(keylog_path, 0o644)
            except OSError:
                pass

        raw_primary = run_dir / f".staging_{token}_primary.pcap"
        try:
            primary_running = self._runner.start_capture(
                "client",
                netns=primary_netns,
                interface=primary_iface,
                raw_pcap_path=raw_primary,
                bpf_filter=primary_bpf,
                snaplen=self._config.snaplen,
                startup_wait_s=self._config.startup_wait_s,
            )
        except Exception:
            if keylog_path is not None:
                keylog_path.unlink(missing_ok=True)
            raw_primary.unlink(missing_ok=True)
            raise

        extras: list[RunningCapture] = []
        warnings: list[str] = []
        handle = ActiveCaptureHandle(
            nodeid=nodeid,
            ssl_keylog_file=keylog_path,
            inject_tls_keys=inject_tls_keys,
            primary=primary_running,
            extras=extras,
            warnings=warnings,
        )
        with self._lock:
            self._active[id(handle)] = handle

        try:
            for point in self._merge_extra_points(marker_options):
                if self._runtime_mode != "live" and point.netns:
                    warnings.append(
                        f"Skipped extra capture point '{point.name}' (netns={point.netns}) in {self._runtime_mode} mode"
                    )
                    continue
                raw_extra = run_dir / f".staging_{token}_{point.name}.pcap"
                extra_bpf = point.bpf_filter if point.bpf_filter else None
                try:
                    started = self._runner.start_capture(
                        point.name,
                        netns=point.netns,
                        interface=point.interface,
                        raw_pcap_path=raw_extra,
                        bpf_filter=extra_bpf,
                        snaplen=self._config.snaplen,
                        startup_wait_s=self._config.startup_wait_s,
                    )
                    extras.append(started)
                except CaptureError as exc:
                    raw_extra.unlink(missing_ok=True)
                    warnings.append(f"Extra capture point '{point.name}' failed to start: {exc}")
        except BaseException:
            self._stop_handle_processes(handle)
            self._discard_staging(handle)
            with self._lock:
                self._active.pop(id(handle), None)
            raise

        return handle

    def _stop_handle_processes(self, handle: ActiveCaptureHandle) -> None:
        all_running = [handle.primary, *handle.extras]
        for idx, running in enumerate(all_running):
            drain = self._config.drain_wait_s if idx == 0 else 0.0
            try:
                self._runner.stop_capture(
                    running,
                    drain_wait_s=drain,
                    stop_timeout_s=self._config.stop_timeout_s,
                )
            except Exception as exc:
                handle.warnings.append(f"Error stopping capture point '{running.point_name}': {exc}")

    def _discard_staging(self, handle: ActiveCaptureHandle) -> None:
        handle.primary.raw_pcap_path.unlink(missing_ok=True)
        for extra in handle.extras:
            extra.raw_pcap_path.unlink(missing_ok=True)
        if handle.ssl_keylog_file is not None:
            handle.ssl_keylog_file.unlink(missing_ok=True)

    def finish_test_capture(
        self,
        handle: ActiveCaptureHandle,
        *,
        outcome: str,
        duration_s: float,
    ) -> Optional[CaptureEntry]:
        """Stop tcpdump processes, apply retention policy, and package retained captures."""
        self._stop_handle_processes(handle)
        with self._lock:
            self._active.pop(id(handle), None)

        if outcome == "skipped":
            self._discard_staging(handle)
            self._manifest.record_discarded_skip()
            return None

        if self._config.mode == "failed" and outcome != "failed":
            self._discard_staging(handle)
            return None

        run_dir = self._ensure_run_dir()
        seq = self._manifest.next_seq()
        stem = sanitize_test_stem(handle.nodeid)
        output_stem = run_dir / f"{seq:03d}_{stem}"

        primary_packaged = self._packager.package(
            handle.primary.raw_pcap_path,
            output_stem,
            keylog_path=handle.ssl_keylog_file,
            inject_tls_keys=handle.inject_tls_keys,
            keep_raw_artifacts=self._config.keep_raw_artifacts,
        )

        all_warnings = list(handle.warnings)
        all_warnings.extend(primary_packaged.warnings)

        extra_artifacts: dict[str, ExtraPointArtifact] = {}
        for extra in handle.extras:
            extra_stem = run_dir / f"{seq:03d}_{stem}__{extra.point_name}"
            packaged_extra = self._packager.package(
                extra.raw_pcap_path,
                extra_stem,
                keylog_path=None,
                inject_tls_keys=False,
                keep_raw_artifacts=self._config.keep_raw_artifacts,
            )
            all_warnings.extend(packaged_extra.warnings)
            extra_artifacts[extra.point_name] = ExtraPointArtifact(
                pcap_file=packaged_extra.pcap_path.name,
                netns=extra.netns,
                interface=extra.interface,
                bpf_filter=extra.bpf_filter,
                packet_count=packaged_extra.packet_count,
            )

        entry = CaptureEntry(
            seq=seq,
            nodeid=handle.nodeid,
            outcome=outcome,
            duration_s=duration_s,
            pcap_file=primary_packaged.pcap_path.name,
            tls_decrypted=primary_packaged.tls_decrypted,
            packet_count=primary_packaged.packet_count,
            bpf_filter=handle.primary.bpf_filter,
            wireshark_filter="http",
            extra_pcaps=extra_artifacts,
            warnings=tuple(all_warnings),
        )
        self._manifest.add_entry(entry)
        return entry

    def finalize_run(self) -> Optional[Path]:
        """Persist manifest.json and update <output_dir>/latest symlink if captures ran."""
        self.cleanup_active()
        if self._run_dir is None:
            return None
        manifest_path = self._manifest.write_json(self._run_dir / "manifest.json")
        latest_link = self._config.output_dir / "latest"
        try:
            if latest_link.is_symlink() or latest_link.exists():
                latest_link.unlink()
            latest_link.symlink_to(self._run_dir.name)
        except OSError:
            pass
        return manifest_path

    def cleanup_active(self) -> None:
        """Emergency cleanup terminating any still-running tcpdump handles."""
        with self._lock:
            pending = list(self._active.values())
            self._active.clear()
        for handle in pending:
            self._stop_handle_processes(handle)
            self._discard_staging(handle)
