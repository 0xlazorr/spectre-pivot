import asyncio
import errno
from enum import Enum
import ipaddress
import math
from typing import Dict, FrozenSet, Iterable, List, Tuple
from dataclasses import dataclass

MAX_CONCURRENCY = 10000
MAX_CIDR_HOSTS = 65536
CLOSE_TIMEOUT_SECONDS = 1.0


class ProbeState(str, Enum):
    """Explicit state machine for port probing."""
    NOT_STARTED = "not_started"
    CONNECTING = "connecting"
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    TIMEOUT = "timeout"


PROBE_TRANSITIONS: Dict[ProbeState, FrozenSet[ProbeState]] = {
    ProbeState.NOT_STARTED: frozenset({ProbeState.CONNECTING}),
    ProbeState.CONNECTING: frozenset({
        ProbeState.OPEN,
        ProbeState.CLOSED,
        ProbeState.FILTERED,
        ProbeState.TIMEOUT,
    }),
    ProbeState.OPEN: frozenset(),
    ProbeState.CLOSED: frozenset(),
    ProbeState.FILTERED: frozenset(),
    ProbeState.TIMEOUT: frozenset(),
}


class ProbeStateMachine:
    """Validated finite state machine for a single port probe."""

    def __init__(self) -> None:
        self._state: ProbeState = ProbeState.NOT_STARTED

    @property
    def state(self) -> ProbeState:
        return self._state

    def transition(self, target: ProbeState) -> ProbeState:
        allowed = PROBE_TRANSITIONS[self._state]
        if target not in allowed:
            raise ValueError(
                f"Invalid probe state transition: {self._state.value} -> {target.value}"
            )
        self._state = target
        return self._state


@dataclass
class PortResult:
    host: str
    port: int
    is_open: bool
    state: ProbeState = ProbeState.CLOSED
    latency_ms: float = 0.0


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be an integer between 1 and 65535, got {port!r}")
    return port


class SpectreScanner:
    def __init__(
        self,
        concurrency: int = 150,
        timeout: float = 1.5,
        max_hosts: int = MAX_CIDR_HOSTS,
    ):
        if isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency < 1:
            raise ValueError(f"concurrency must be a positive integer, got {concurrency!r}")
        if concurrency > MAX_CONCURRENCY:
            raise ValueError(f"concurrency must not exceed {MAX_CONCURRENCY}, got {concurrency}")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError(f"timeout must be a finite positive number, got {timeout!r}")
        if isinstance(max_hosts, bool) or not isinstance(max_hosts, int) or max_hosts < 1:
            raise ValueError(f"max_hosts must be a positive integer, got {max_hosts!r}")

        self.concurrency = concurrency
        self.timeout = float(timeout)
        self.max_hosts = max_hosts
        self.semaphore = asyncio.Semaphore(concurrency)

    async def scan_port(self, host: str, port: int) -> PortResult:
        _validate_port(port)
        fsm = ProbeStateMachine()
        async with self.semaphore:
            fsm.transition(ProbeState.CONNECTING)
            loop = asyncio.get_running_loop()
            start = loop.time()
            writer = None
            try:
                conn = asyncio.open_connection(host, port)
                _, writer = await asyncio.wait_for(conn, timeout=self.timeout)
                elapsed = (loop.time() - start) * 1000.0
                fsm.transition(ProbeState.OPEN)
                return PortResult(
                    host=host,
                    port=port,
                    is_open=True,
                    state=fsm.state,
                    latency_ms=elapsed,
                )
            except asyncio.TimeoutError:
                fsm.transition(ProbeState.TIMEOUT)
                return PortResult(host=host, port=port, is_open=False, state=fsm.state)
            except ConnectionRefusedError:
                fsm.transition(ProbeState.CLOSED)
                return PortResult(host=host, port=port, is_open=False, state=fsm.state)
            except OSError as exc:
                if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM):
                    fsm.transition(ProbeState.FILTERED)
                else:
                    fsm.transition(ProbeState.CLOSED)
                return PortResult(host=host, port=port, is_open=False, state=fsm.state)
            finally:
                if writer is not None:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=CLOSE_TIMEOUT_SECONDS)
                    except Exception:
                        pass

    async def _scan_targets(self, targets: Iterable[Tuple[str, int]]) -> List[PortResult]:
        """Execute probes with bounded in-flight work to prevent OOM on large ranges."""
        queue: asyncio.Queue[Tuple[str, int] | None] = asyncio.Queue(
            maxsize=max(self.concurrency * 2, 16)
        )
        open_results: List[PortResult] = []
        worker_count = self.concurrency

        async def worker() -> None:
            while True:
                item = await queue.get()
                try:
                    if item is None:
                        return
                    host, port = item
                    res = await self.scan_port(host, port)
                    if res.is_open:
                        open_results.append(res)
                finally:
                    queue.task_done()

        workers = [asyncio.create_task(worker()) for _ in range(worker_count)]
        try:
            for host, port in targets:
                await queue.put((host, port))
            for _ in range(worker_count):
                await queue.put(None)
            await asyncio.gather(*workers)
        except BaseException:
            for w in workers:
                w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            raise

        return open_results

    async def scan_host(self, host: str, ports: List[int]) -> List[PortResult]:
        validated_ports = [_validate_port(p) for p in ports]
        if not validated_ports:
            return []
        return await self._scan_targets((host, p) for p in validated_ports)

    async def scan_cidr(self, cidr: str, ports: List[int]) -> List[PortResult]:
        validated_ports = [_validate_port(p) for p in ports]
        net = ipaddress.ip_network(cidr, strict=False)
        if net.num_addresses > self.max_hosts:
            raise ValueError(
                f"CIDR {cidr} contains {net.num_addresses} addresses, exceeding max_hosts={self.max_hosts}"
            )
        if not validated_ports:
            return []

        def target_iter() -> Iterable[Tuple[str, int]]:
            for host in net.hosts():
                host_str = str(host)
                for p in validated_ports:
                    yield (host_str, p)

        return await self._scan_targets(target_iter())
