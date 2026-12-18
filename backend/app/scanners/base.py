"""Scanner adapter framework: safe subprocess execution + normalized finding model."""
from __future__ import annotations

import hashlib
import os
import resource
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from ..config import settings

_ENV_PASSTHROUGH = ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "PIP_CERT",
                    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class NormalizedFinding:
    scanner: str
    category: str
    rule_id: str
    title: str
    severity: str
    confidence: str = "medium"
    file_path: str | None = None
    line: int | None = None
    package: str | None = None
    package_version: str | None = None
    cve_id: str | None = None
    fixed_version: str | None = None
    remediation: str | None = None
    evidence: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable identity used for deduplication across scans."""
        key = "|".join(str(x) for x in (self.category, self.rule_id, self.file_path, self.line, self.package, self.package_version))
        return hashlib.sha256(key.encode()).hexdigest()


@dataclass
class ScanResult:
    scanner: str
    version: str | None
    status: str  # success | failed | timeout
    duration_ms: int
    findings: list[NormalizedFinding] = field(default_factory=list)
    error: str | None = None


class ScopeError(ValueError):
    pass


def validate_scan_path(path: str) -> Path:
    """Reject paths outside the configured workspace root (prevents arbitrary filesystem scanning)."""
    root = Path(settings.scan_root).resolve()
    target = Path(path).resolve()
    if root != target and root not in target.parents:
        raise ScopeError("Scan path is outside the authorized workspace root")
    if not target.is_dir():
        raise ScopeError("Scan path is not an existing directory")
    return target


def _limits() -> None:
    mem = settings.scan_memory_mb * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (mem * 4, mem * 4))
    resource.setrlimit(resource.RLIMIT_CPU, (settings.scanner_timeout_seconds * 2,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
    os.setsid()


def run_command(cmd: list[str], cwd: Path, timeout: int | None = None) -> subprocess.CompletedProcess:
    """No shell, scrubbed environment, timeout and rlimits. Scanned code is never imported or executed."""
    env = {"PATH": os.environ.get("PATH", ""), "HOME": "/tmp", "LANG": "C.UTF-8"}
    # Only network/TLS plumbing is passed through; no application secrets reach scanner processes.
    for var in _ENV_PASSTHROUGH:
        if var in os.environ:
            env[var] = os.environ[var]
    return subprocess.run(
        cmd, cwd=cwd, env=env, capture_output=True, text=True,
        timeout=timeout or settings.scanner_timeout_seconds, preexec_fn=_limits, shell=False,
    )


class ScannerAdapter(ABC):
    name: str
    category: str
    ok_returncodes: tuple[int, ...] = (0,)  # exit codes that mean "scan completed" (some tools exit 1 when findings exist)

    @abstractmethod
    def command(self, target: Path) -> list[str]: ...

    @abstractmethod
    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]: ...

    def applicable(self, target: Path) -> bool:
        return True

    def version(self) -> str | None:
        try:
            out = subprocess.run([self.name, "--version"], capture_output=True, text=True, timeout=20)
            return (out.stdout or out.stderr).strip().splitlines()[0]
        except Exception:
            return None

    def run(self, target: Path) -> ScanResult:
        start = time.monotonic()
        ver = self.version()
        if not self.applicable(target):
            return ScanResult(self.name, ver, "success", 0, [], "not applicable to this target")
        try:
            proc = run_command(self.command(target), target)
            if proc.returncode not in self.ok_returncodes:
                # Never report a failed scan as "clean": that would be a silent false negative.
                raise RuntimeError(f"exit code {proc.returncode}: {proc.stderr.strip()[-300:]}")
            findings = self.parse(proc.stdout, target)
            status, err = "success", None
        except subprocess.TimeoutExpired:
            findings, status, err = [], "timeout", "scanner exceeded time limit"
        except Exception as exc:  # parse errors, missing binary
            findings, status, err = [], "failed", f"{type(exc).__name__}: {exc}"[:500]
        return ScanResult(self.name, ver, status, int((time.monotonic() - start) * 1000), findings, err)
