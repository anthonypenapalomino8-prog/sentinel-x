# Architecture Decision Records

Each record states the context, the decision, and the consequences we accepted. Status is *Accepted* unless noted.

| # | Decision |
|---|---|
| [0001](0001-modular-monolith.md) | Modular monolith instead of microservices |
| [0002](0002-scanner-isolation-and-failure-semantics.md) | Scanners run as restricted subprocesses; failure is never "clean" |
| [0003](0003-heuristic-risk-score-not-cvss.md) | A transparent heuristic score, never presented as CVSS |
| [0004](0004-authorized-scope-for-external-assessment.md) | External assessment requires a recorded authorization scope |
| [0005](0005-ai-analyst-grounding.md) | The AI analyst is retrieval-bound, grounded and read-only |
| [0006](0006-in-process-job-queue.md) | In-process job queue behind a Celery-shaped contract |
| [0007](0007-deduplication-strategy.md) | Deduplication: fingerprints, CVE identity and an evidence-derived IaC catalogue |
