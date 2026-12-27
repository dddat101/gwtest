"""Mock handler for service diagnostics ping and ping/stop endpoints."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from gwtest.core import ApiSchemaError, PingTargetsConfig, SchemaValidator

from .common import error_400, is_valid_diag_target


@dataclass(frozen=True)
class _MockPingParams:
    target: str
    count: int
    interval_ms: int
    size: int
    ip_version: str


@dataclass
class _MockPingJob:
    params: _MockPingParams
    started_at: float
    finish_at: float
    resolved_ip: str
    partial_lines: list[str]
    final_lines: list[str]
    has_stats: bool
    transmitted: int
    received: int
    error_mode: bool


class PingMockHandler:
    """Thread-safe mock state machine mirroring async diagnostics ping behavior."""

    def __init__(
        self,
        validator: SchemaValidator,
        targets: PingTargetsConfig,
    ) -> None:
        self._validator = validator
        self._targets = targets
        self._lock = threading.Lock()
        self._current_job: Optional[_MockPingJob] = None
        self.started_pings: int = 0
        self.stop_calls: int = 0

    def _build_job(self, params: _MockPingParams) -> _MockPingJob:
        now = time.monotonic()
        duration_s = 1.8 if params.count >= 10 else 0.06
        header_ip = params.target
        if self._targets.hostname_resolvable and params.target == self._targets.hostname_resolvable:
            header_ip = (
                self._targets.ipv6_reachable or "2001:db8:10::1"
                if params.ip_version == "ipv6"
                else self._targets.ipv4_reachable
            )

        if params.target.endswith(".invalid"):
            return _MockPingJob(
                params=params,
                started_at=now,
                finish_at=now + 0.03,
                resolved_ip=params.target,
                partial_lines=[],
                final_lines=[f"ping: bad address '{params.target}'"],
                has_stats=False,
                transmitted=0,
                received=0,
                error_mode=True,
            )

        header = f"PING {params.target} ({header_ip}): {params.size} data bytes"
        if self._targets.ipv4_unreachable and params.target == self._targets.ipv4_unreachable:
            final_lines = [
                header,
                f"--- {params.target} ping statistics ---",
                f"{params.count} packets transmitted, 0 packets received, 100% packet loss",
            ]
            return _MockPingJob(
                params=params,
                started_at=now,
                finish_at=now + duration_s,
                resolved_ip=header_ip,
                partial_lines=[header],
                final_lines=final_lines,
                has_stats=True,
                transmitted=params.count,
                received=0,
                error_mode=False,
            )

        replies = [
            f"{params.size + 8} bytes from {header_ip}: seq={idx} ttl=64 time=0.450 ms"
            for idx in range(params.count)
        ]
        final_lines = [
            header,
            *replies,
            f"--- {params.target} ping statistics ---",
            f"{params.count} packets transmitted, {params.count} packets received, 0% packet loss",
            "round-trip min/avg/max = 0.420/0.450/0.490 ms",
        ]
        return _MockPingJob(
            params=params,
            started_at=now,
            finish_at=now + duration_s,
            resolved_ip=header_ip,
            partial_lines=[header, replies[0]],
            final_lines=final_lines,
            has_stats=True,
            transmitted=params.count,
            received=params.count,
            error_mode=False,
        )

    def handle_diagnostics_ping(
        self,
        body: Mapping[str, Any],
        _path_params: Mapping[str, str],
        _token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        try:
            self._validator.validate("service/diagnostics_ping_req.json", body)
        except ApiSchemaError:
            return error_400()

        target = body.get("target")
        if not isinstance(target, str) or not target or len(target) >= 256:
            return error_400()

        if any(isinstance(body.get(k), bool) for k in ("count", "size", "interval")):
            return error_400()

        count = int(body["count"]) if "count" in body else 4
        interval = int(body["interval"]) if "interval" in body else 1000
        size = int(body["size"]) if "size" in body else 56
        ip_version = str(body.get("ipVersion", "ipv4"))

        if (
            count < 1
            or count > 100
            or size < 0
            or size > 65500
            or interval < 200
            or interval > 60000
            or ip_version not in {"ipv4", "ipv6"}
        ):
            return error_400()

        params = _MockPingParams(
            target=target,
            count=count,
            interval_ms=interval,
            size=size,
            ip_version=ip_version,
        )

        with self._lock:
            now = time.monotonic()
            job = self._current_job
            same_params = job is not None and job.params == params
            is_running = job is not None and now < job.finish_at

            if same_params and job is not None:
                if is_running:
                    resp: dict[str, object] = {
                        "status": "Requested",
                        "IpAddressUsed": job.resolved_ip,
                        "successCount": params.count,
                        "failureCount": 0,
                    }
                    if job.partial_lines:
                        resp["msg"] = list(job.partial_lines)
                    return 200, resp

                self._current_job = None
                if job.has_stats:
                    success_count = job.received
                    failure_count = max(0, job.transmitted - job.received)
                else:
                    success_count = 0
                    failure_count = params.count
                msg = (
                    ["Error_CannotResolveHostName"]
                    if (job.error_mode and not job.has_stats)
                    else list(job.final_lines)
                )
                return 200, {
                    "status": "Complete",
                    "IpAddressUsed": job.resolved_ip,
                    "successCount": success_count,
                    "failureCount": failure_count,
                    "msg": msg,
                }

            self._current_job = None

            if not is_valid_diag_target(params.target, params.ip_version):
                return 200, {
                    "status": "Complete",
                    "IpAddressUsed": params.target,
                    "successCount": 0,
                    "failureCount": params.count,
                    "msg": ["Error_CannotResolveHostName"],
                }

            self._current_job = self._build_job(params)
            self.started_pings += 1
            return 200, {
                "status": "Requested",
                "IpAddressUsed": params.target,
                "successCount": params.count,
                "failureCount": 0,
            }

    def handle_diagnostics_ping_stop(
        self,
        _body: Mapping[str, Any],
        _path_params: Mapping[str, str],
        _token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        with self._lock:
            self.stop_calls += 1
            self._current_job = None
            return 200, {}
