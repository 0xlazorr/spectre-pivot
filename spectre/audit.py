from dataclasses import dataclass
from enum import Enum
from typing import List
from spectre.fingerprint import ServiceInfo


class Severity(str, Enum):
    """Typed severity levels for vulnerability findings."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    def __str__(self) -> str:
        return self.value


@dataclass
class VulnerabilityFinding:
    severity: Severity
    title: str
    host: str
    port: int
    description: str


class SecurityAuditor:
    @staticmethod
    def audit(services: List[ServiceInfo]) -> List[VulnerabilityFinding]:
        findings: List[VulnerabilityFinding] = []
        for s in services:
            # Rule 1: Unauthenticated Redis
            if s.service_name == "redis" and s.details.get("unauthenticated"):
                findings.append(VulnerabilityFinding(
                    severity=Severity.CRITICAL,
                    title="Exposed Unauthenticated Redis Instance",
                    host=s.host,
                    port=s.port,
                    description="Redis accepted PING without requiring AUTH. Attacker can read/write memory and execute RCE via module loading or cron jobs."
                ))

            # Rule 2: Insecure HTTP cleartext on public ports
            if s.service_name == "http" and s.port in (80, 8080):
                findings.append(VulnerabilityFinding(
                    severity=Severity.LOW,
                    title="Cleartext HTTP Service Exposed",
                    host=s.host,
                    port=s.port,
                    description=f"HTTP service detected with banner: {s.banner[:60]}. Data in transit lacks TLS/SSL encryption."
                ))

            # Rule 3: Telnet service detected
            if s.port == 23 or s.service_name == "telnet":
                findings.append(VulnerabilityFinding(
                    severity=Severity.HIGH,
                    title="Insecure Legacy Telnet Service",
                    host=s.host,
                    port=s.port,
                    description="Cleartext remote administrative protocol active on port 23."
                ))

        return findings
