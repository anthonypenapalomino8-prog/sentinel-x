# 0001. Modular monolith instead of microservices
**Context.** The product needs an API, scanner orchestration, intelligence ingestion, reporting and an AI analyst. The team is small and the data model is highly relational (assets, findings, relationships, history).
**Decision.** One FastAPI application with clear module boundaries (`api/`, `services/`, `scanners/`, `risk/`) and one relational database. Scanner binaries are the only external processes.
**Consequences.** Transactions span findings, history and audit rows, which keeps remediation workflows consistent. Deployment is a single image plus the database. We give up independent scaling; the job queue (ADR 0006) is the first piece designed to be extracted if scan volume demands it.
