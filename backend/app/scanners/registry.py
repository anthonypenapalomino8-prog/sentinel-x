from .bandit import BanditAdapter
from .pip_audit import PipAuditAdapter

ADAPTERS = {a.name: a for a in (BanditAdapter(), PipAuditAdapter())}
