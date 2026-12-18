from .bandit import BanditAdapter
from .gitleaks import GitleaksAdapter
from .pip_audit import PipAuditAdapter
from .semgrep import SemgrepAdapter

ADAPTERS = {a.name: a for a in (BanditAdapter(), PipAuditAdapter(), SemgrepAdapter(), GitleaksAdapter())}
