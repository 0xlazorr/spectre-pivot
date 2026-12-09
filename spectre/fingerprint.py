import asyncio
from dataclasses import dataclass
from enum import Enum
import ipaddress
import math
import re
from typing import Dict, FrozenSet

CLOSE_TIMEOUT_SECONDS = 1.0
MAX_BANNER_LENGTH = 150
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


class FingerprintState(str, Enum):
    """Explicit state machine for service fingerprinting."""
    INIT = "init"
    CONNECTING = "connecting"
    PROBING = "probing"
    ANALYZING = "analyzing"
    CLASSIFIED = "classified"
    FAILED = "failed"


FINGERPRINT_TRANSITIONS: Dict[FingerprintState, FrozenSet[FingerprintState]] = {
    FingerprintState.INIT: frozenset({FingerprintState.CONNECTING, FingerprintState.FAILED}),
    FingerprintState.CONNECTING: frozenset({FingerprintState.PROBING, FingerprintState.FAILED}),
    FingerprintState.PROBING: frozenset({FingerprintState.ANALYZING, FingerprintState.FAILED}),
    FingerprintState.ANALYZING: frozenset({FingerprintState.CLASSIFIED, FingerprintState.FAILED}),
    FingerprintState.CLASSIFIED: frozenset(),
    FingerprintState.FAILED: frozenset(),
}


class FingerprintStateMachine:
    """Validated finite state machine for service fingerprinting."""

    def __init__(self) -> None:
        self._state: FingerprintState = FingerprintState.INIT

    @property
    def state(self) -> FingerprintState:
        return self._state

    def transition(self, target: FingerprintState) -> FingerprintState:
        allowed = FINGERPRINT_TRANSITIONS[self._state]
        if target not in allowed:
            raise ValueError(
                f"Invalid fingerprint state transition: {self._state.value} -> {target.value}"
            )
        self._state = target
        return self._state


def _sanitize_http_host(host: str) -> str:
    """Validate and format Host header value to prevent CRLF/header injection."""
    if not host or any(c in host for c in ("\r", "\n", "\x00", " ", "\t")):
        raise ValueError(f"Invalid host for HTTP probe: {host!r}")
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address):
            return f"[{host}]"
    except ValueError:
        pass
    return host


def sanitize_banner(raw: str, max_len: int = MAX_BANNER_LENGTH) -> str:
    """Strip ANSI escape sequences and control characters from untrusted banners."""
    cleaned = _ANSI_ESCAPE_RE.sub("", raw)
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned).strip()
    return cleaned[:max_len]


@dataclass
class ServiceInfo:
    host: str
    port: int
    service_name: str
    banner: str
    details: dict
    state: FingerprintState = FingerprintState.INIT


class ServiceFingerprinter:
    @staticmethod
    async def probe(host: str, port: int, timeout: float = 2.0) -> ServiceInfo:
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValueError(f"Port must be an integer between 1 and 65535, got {port!r}")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError(f"timeout must be a finite positive number, got {timeout!r}")

        fsm = FingerprintStateMachine()
        raw_banner = ""
        service = "unknown"
        details: dict = {}
        writer = None
        io_timeout = min(float(timeout), 2.0)

        try:
            fsm.transition(FingerprintState.CONNECTING)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=float(timeout)
            )
            fsm.transition(FingerprintState.PROBING)

            # Common probes by port
            if port in (80, 8080, 8000, 3000):
                safe_host = _sanitize_http_host(host)
                writer.write(f"HEAD / HTTP/1.0\r\nHost: {safe_host}\r\n\r\n".encode("ascii"))
                await asyncio.wait_for(writer.drain(), timeout=io_timeout)
                data = await asyncio.wait_for(reader.read(1024), timeout=io_timeout)
                raw_banner = data.decode(errors="ignore")
            elif port == 6379:
                writer.write(b"PING\r\n")
                await asyncio.wait_for(writer.drain(), timeout=io_timeout)
                data = await asyncio.wait_for(reader.read(256), timeout=io_timeout)
                raw_banner = data.decode(errors="ignore")
            elif port == 22:
                data = await asyncio.wait_for(reader.read(256), timeout=io_timeout)
                raw_banner = data.decode(errors="ignore")
            else:
                writer.write(b"\r\n")
                await asyncio.wait_for(writer.drain(), timeout=io_timeout)
                data = await asyncio.wait_for(reader.read(256), timeout=io_timeout)
                raw_banner = data.decode(errors="ignore")

            fsm.transition(FingerprintState.ANALYZING)
            banner = sanitize_banner(raw_banner)

            if port in (80, 8080, 8000, 3000):
                service = "http"
            elif port == 6379:
                if "+PONG" in banner:
                    service = "redis"
                    details["unauthenticated"] = True
            elif port == 22:
                service = "ssh"
            elif port == 23:
                service = "telnet"

            fsm.transition(FingerprintState.CLASSIFIED)
        except Exception as e:
            banner = sanitize_banner(f"Probe error: {e}")
            fsm.transition(FingerprintState.FAILED)
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=CLOSE_TIMEOUT_SECONDS)
                except Exception:
                    pass

        return ServiceInfo(
            host=host,
            port=port,
            service_name=service,
            banner=banner,
            details=details,
            state=fsm.state,
        )
