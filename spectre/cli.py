import argparse
import asyncio
from typing import List
from spectre.scanner import SpectreScanner
from spectre.fingerprint import ServiceFingerprinter, ServiceInfo
from spectre.audit import SecurityAuditor
from spectre.reporter import SecurityReporter


def parse_ports(ports_arg: str) -> List[int]:
    """Parse and validate a comma-separated list of TCP port numbers."""
    ports: List[int] = []
    seen = set()
    for raw in ports_arg.split(","):
        token = raw.strip()
        if not token:
            continue
        try:
            port = int(token)
        except ValueError as exc:
            raise ValueError(f"Invalid port value: {token!r}") from exc
        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of range (1-65535): {port}")
        if port not in seen:
            seen.add(port)
            ports.append(port)
    if not ports:
        raise ValueError("At least one valid port must be specified.")
    return ports


async def run_scan(target: str, ports: List[int], concurrency: int):
    print(f"Scanning target {target} across {len(ports)} ports (concurrency={concurrency})...")
    scanner = SpectreScanner(concurrency=concurrency)

    if "/" in target:
        open_ports = await scanner.scan_cidr(target, ports)
    else:
        open_ports = await scanner.scan_host(target, ports)

    print(f"Discovered {len(open_ports)} open endpoints. Fingerprinting services...")
    sem = asyncio.Semaphore(concurrency)

    async def _probe_bounded(host: str, port: int) -> ServiceInfo:
        async with sem:
            return await ServiceFingerprinter.probe(host, port)

    services = list(
        await asyncio.gather(*(_probe_bounded(p.host, p.port) for p in open_ports))
    )

    findings = SecurityAuditor.audit(services)
    SecurityReporter.render(open_ports, services, findings)


def main():
    parser = argparse.ArgumentParser(description="Spectre Pivot Network Auditor")
    subparsers = parser.add_subparsers(dest="command")

    scan_p = subparsers.add_parser("scan", help="Scan host or CIDR subnet")
    scan_p.add_argument("--target", default="127.0.0.1", help="Target IP or CIDR")
    scan_p.add_argument("--ports", default="21,22,23,80,443,3000,6379,8000,8080", help="Comma-separated ports")
    scan_p.add_argument("--concurrency", type=int, default=100, help="Concurrency limit")

    args = parser.parse_args()
    if args.command == "scan":
        try:
            port_list = parse_ports(args.ports)
            if args.concurrency < 1:
                raise ValueError("--concurrency must be >= 1")
            asyncio.run(run_scan(args.target, port_list, args.concurrency))
        except ValueError as exc:
            parser.error(str(exc))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
