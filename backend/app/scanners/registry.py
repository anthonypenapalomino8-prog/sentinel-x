from .bandit import BanditAdapter
from .checkov import CheckovAdapter
from .gitleaks import GitleaksAdapter
from .grype import GrypeAdapter
from .pip_audit import PipAuditAdapter
from .semgrep import SemgrepAdapter
from .trivy import TrivyConfigAdapter

ADAPTERS = {a.name: a for a in (BanditAdapter(), PipAuditAdapter(), SemgrepAdapter(), GitleaksAdapter(), CheckovAdapter(), TrivyConfigAdapter(), GrypeAdapter())}
