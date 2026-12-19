"""Scanner adapter framework: safe subprocess execution + normalized finding model."""
from __future__ import annotations

import hashlib
import os
import re
import resource
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from ..config import settings
from .iac_catalog import canonical_rule

_ENV_PASSTHROUGH = ("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "PIP_CERT",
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
        ident, path, line = self.rule_id, self.file_path, self.line
        if self.category == "sca":
            ident = self.cve_id or self.rule_id
            path = None  # same package from different manifests/scanners = same issue
        elif self.category == "iac":
            canon = canonical_rule(self.rule_id)  # Checkov/Trivy equivalent rules share an identity
            if canon:
                ident, line = f"iac:{canon}", None  # tools disagree on the reported line of the same resource
        key = "|".join(str(x) for x in (self.category, ident, path, line, self.package, self.package_version))
        return hashlib.sha256(key.encode()).hexdigest()


@dataclass
class ScanResult:
    scanner: str
    version: str | None
    status: str  # success | failed | timeout | skipped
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
    assert_no_escaping_symlinks(target)
    return target


MAX_WALK_ENTRIES = 200_000


def assert_no_escaping_symlinks(target: Path) -> None:
    """Scanners (e.g. Bandit) follow symlinks, so an untrusted repository could make them read files outside the workspace
    and surface their content in findings. Refuse any tree containing a symlink whose real path leaves the target directory."""
    base, seen = str(target.resolve()), 0
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        for name in dirnames + filenames:
            seen += 1
            if seen > MAX_WALK_ENTRIES:
                raise ScopeError("Workspace has too many entries to verify safely")
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                real = os.path.realpath(full)
                if real != base and not real.startswith(base + os.sep):
                    raise ScopeError(f"Workspace contains a symlink that points outside it ({os.path.relpath(full, target)}); refusing to scan")


def _make_limits(limit_address_space: bool = True):
    def _apply() -> None:
        _limits(limit_address_space)
    return _apply


def _limits(limit_address_space: bool = True) -> None:
    # Go binaries (e.g. gitleaks) reserve large virtual ranges and crash under RLIMIT_AS; they rely on cgroup limits instead.
    mem = settings.scan_memory_mb * 1024 * 1024
    if limit_address_space:
        resource.setrlimit(resource.RLIMIT_AS, (mem * 4, mem * 4))
    resource.setrlimit(resource.RLIMIT_CPU, (settings.scanner_timeout_seconds * 2,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
    os.setsid()


def scanner_env() -> dict[str, str]:
    path = os.environ.get("PATH", "")
    if settings.tools_path:
        path = f"{settings.tools_path}:{path}"
    return {"PATH": path, "HOME": "/tmp", "LANG": "C.UTF-8"}


def run_command(cmd: list[str], cwd: Path, timeout: int | None = None, limit_address_space: bool = True) -> subprocess.CompletedProcess:
    """No shell, scrubbed environment, timeout and rlimits. Scanned code is never imported or executed."""
    env = scanner_env()
    # Only network/TLS plumbing is passed through; no application secrets reach scanner processes.
    for var in _ENV_PASSTHROUGH:
        if var in os.environ:
            env[var] = os.environ[var]
    return subprocess.run(
        cmd, cwd=cwd, env=env, capture_output=True, text=True,
        timeout=timeout or settings.scanner_timeout_seconds, preexec_fn=_make_limits(limit_address_space), shell=False,
    )


class ScannerAdapter(ABC):
    name: str
    category: str
    limit_address_space: bool = True
    ok_returncodes: tuple[int, ...] = (0,)  # exit codes that mean "scan completed" (some tools exit 1 when findings exist)

    @abstractmethod
    def command(self, target: Path) -> list[str]: ...

    @abstractmethod
    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]: ...

    def applicable(self, target: Path) -> bool:
        return True

    _version_cache: str | None = None

    def version(self) -> str | None:
        if self._version_cache:
            return self._version_cache
        try:
            out = subprocess.run([self.name, "--version"], capture_output=True, text=True, timeout=90, env={**scanner_env(), **{k: v for k, v in os.environ.items() if k in _ENV_PASSTHROUGH}})
            text = (out.stdout or out.stderr).strip()
            m = re.search(r"\d+\.\d+(?:\.\d+)?(?:[\w.+-]*)", text)
            self._version_cache = f"{self.name} {m.group(0)}" if m else text.splitlines()[-1]
            return self._version_cache
        except Exception:
            return None

    def run(self, target: Path) -> ScanResult:
        start = time.monotonic()
        ver = self.version()
        if not self.applicable(target):
            return ScanResult(self.name, ver, "skipped", 0, [], "No matching files for this scanner")
        try:
            proc = run_command(self.command(target), target, limit_address_space=self.limit_address_space)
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
