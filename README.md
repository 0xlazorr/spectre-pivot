# spectre-pivot

Asynchronous TCP subnet scanner, service fingerprinter, and misconfiguration auditor in Python (`asyncio`).

## Architecture

Probes target CIDR ranges using bounded `asyncio` semaphores, grabs protocol banners (SSH, HTTP, Redis, Postgres, MySQL, Telnet), checks for unauthenticated services and missing HTTP security headers, and outputs terminal or JSON reports.

## Usage

Scan a single host:
```bash
python3 -m spectre.cli scan --target 127.0.0.1 --ports 22,80,443,6379,8000,8080
```

Scan a local subnet:
```bash
python3 -m spectre.cli scan --target 192.168.1.0/24 --concurrency 250
```

## License

MIT License. Maintained by [0xlazorr](https://github.com/0xlazorr).
