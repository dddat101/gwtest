"""Post-capture packaging: TLS secret injection into pcapng and stdin-streamed frame counting."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
from typing import Callable, Optional

_UNSET = object()

CommandRunnerFn = Callable[[list[str], Optional[bytes]], tuple[int, str, str]]


def _default_cmd_runner(argv: list[str], stdin_bytes: Optional[bytes] = None) -> tuple[int, str, str]:
    completed = subprocess.run(
        argv,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=15.0,
    )
    return (
        completed.returncode,
        completed.stdout.decode("utf-8", errors="replace"),
        completed.stderr.decode("utf-8", errors="replace"),
    )


@dataclass(frozen=True)
class PackagedArtifact:
    """Result of packaging a raw tcpdump capture into its final deliverable file."""

    pcap_path: Path
    tls_decrypted: bool
    packet_count: Optional[int]
    warnings: tuple[str, ...] = ()


class EditcapPackager:
    """Packages raw .pcap captures into self-contained .pcapng files with optional TLS keys."""

    def __init__(
        self,
        *,
        editcap_bin: object = _UNSET,
        tshark_bin: object = _UNSET,
        cmd_runner: Optional[CommandRunnerFn] = None,
    ) -> None:
        self._editcap_bin: Optional[str] = (
            shutil.which("editcap") if editcap_bin is _UNSET else (str(editcap_bin) if editcap_bin else None)
        )
        self._tshark_bin: Optional[str] = (
            shutil.which("tshark") if tshark_bin is _UNSET else (str(tshark_bin) if tshark_bin else None)
        )
        self._cmd_runner: CommandRunnerFn = cmd_runner or _default_cmd_runner

    def _count_packets(self, pcap_path: Path) -> Optional[int]:
        if not self._tshark_bin or not pcap_path.is_file():
            return None
        try:
            payload = pcap_path.read_bytes()
            rc, stdout, _ = self._cmd_runner(
                [self._tshark_bin, "-r", "-", "-T", "fields", "-e", "frame.number"],
                payload,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if rc != 0:
            return None
        return sum(1 for line in stdout.splitlines() if line.strip())

    def package(
        self,
        raw_pcap_path: Path,
        output_stem: Path,
        *,
        keylog_path: Optional[Path] = None,
        inject_tls_keys: bool = True,
        keep_raw_artifacts: bool = False,
    ) -> PackagedArtifact:
        """Package raw_pcap_path into output_stem.pcapng (or .pcap fallback)."""
        warnings: list[str] = []
        has_keylog = bool(keylog_path is not None and keylog_path.is_file() and keylog_path.stat().st_size > 0)
        final_pcapng = output_stem.parent / f"{output_stem.name}.pcapng"
        final_pcap = output_stem.parent / f"{output_stem.name}.pcap"
        final_keylog = output_stem.parent / f"{output_stem.name}.keylog"

        def _preserve_raw(preserve_keylog: bool) -> Optional[Path]:
            if raw_pcap_path.is_file() and raw_pcap_path != final_pcap:
                raw_pcap_path.replace(final_pcap)
            kept_kl: Optional[Path] = None
            if preserve_keylog and keylog_path is not None and keylog_path.is_file():
                if keylog_path != final_keylog:
                    keylog_path.replace(final_keylog)
                kept_kl = final_keylog
            return kept_kl

        if inject_tls_keys and has_keylog and keylog_path is not None:
            if self._editcap_bin:
                argv = [
                    self._editcap_bin,
                    "--inject-secrets",
                    f"tls,{keylog_path}",
                    str(raw_pcap_path),
                    str(final_pcapng),
                ]
                try:
                    rc, _, stderr = self._cmd_runner(argv, None)
                except (OSError, subprocess.SubprocessError) as exc:
                    kept_kl = _preserve_raw(preserve_keylog=True)
                    kl_note = f" and {kept_kl.name}" if kept_kl is not None else ""
                    warnings.append(
                        f"editcap TLS secret injection failed ({exc}); kept {final_pcap.name}{kl_note}"
                    )
                else:
                    if rc == 0 and final_pcapng.is_file():
                        if keep_raw_artifacts:
                            _preserve_raw(preserve_keylog=True)
                        else:
                            raw_pcap_path.unlink(missing_ok=True)
                            keylog_path.unlink(missing_ok=True)
                        return PackagedArtifact(
                            pcap_path=final_pcapng,
                            tls_decrypted=True,
                            packet_count=self._count_packets(final_pcapng),
                            warnings=tuple(warnings),
                        )
                    kept_kl = _preserve_raw(preserve_keylog=True)
                    kl_note = f" and {kept_kl.name}" if kept_kl is not None else ""
                    detail = f": {stderr.strip()}" if stderr.strip() else ""
                    warnings.append(
                        f"editcap TLS secret injection failed (rc={rc}){detail}; kept {final_pcap.name}{kl_note}"
                    )
            else:
                kept_kl = _preserve_raw(preserve_keylog=True)
                kl_note = f" and {kept_kl.name}" if kept_kl is not None else ""
                warnings.append(
                    f"editcap not found in PATH; kept {final_pcap.name}{kl_note} without TLS injection"
                )

            return PackagedArtifact(
                pcap_path=final_pcap,
                tls_decrypted=False,
                packet_count=self._count_packets(final_pcap),
                warnings=tuple(warnings),
            )

        # Non-TLS, empty keylog, or inject_tls_keys=False path
        if keylog_path is not None and keylog_path.is_file():
            if keep_raw_artifacts and has_keylog:
                if keylog_path != final_keylog:
                    keylog_path.replace(final_keylog)
            else:
                keylog_path.unlink(missing_ok=True)

        if self._editcap_bin:
            argv = [self._editcap_bin, "-F", "pcapng", str(raw_pcap_path), str(final_pcapng)]
            try:
                rc, _, stderr = self._cmd_runner(argv, None)
            except (OSError, subprocess.SubprocessError) as exc:
                warnings.append(f"editcap pcapng conversion failed ({exc}); kept {final_pcap.name}")
            else:
                if rc == 0 and final_pcapng.is_file():
                    if keep_raw_artifacts:
                        _preserve_raw(preserve_keylog=False)
                    else:
                        raw_pcap_path.unlink(missing_ok=True)
                    return PackagedArtifact(
                        pcap_path=final_pcapng,
                        tls_decrypted=False,
                        packet_count=self._count_packets(final_pcapng),
                        warnings=tuple(warnings),
                    )
                detail = f": {stderr.strip()}" if stderr.strip() else ""
                warnings.append(f"editcap pcapng conversion failed (rc={rc}){detail}; kept {final_pcap.name}")

        _preserve_raw(preserve_keylog=False)
        return PackagedArtifact(
            pcap_path=final_pcap,
            tls_decrypted=False,
            packet_count=self._count_packets(final_pcap),
            warnings=tuple(warnings),
        )
