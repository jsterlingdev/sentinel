# Implementation Roadmap

This is the build order Sentinel followed, and the status of each phase. Anything not marked
done is listed honestly under "Not yet implemented" in the README.

| Phase | Scope | Status |
|-------|-------|--------|
| 0 | Repository layout, tooling (Ruff, mypy, pytest), `.gitignore`, `.env.example` | Done |
| 1 | Shared telemetry schemas (`sentinel.common`) used by both agent and server | Done |
| 2 | Monitoring agent: collectors, FIM scanner, enrollment, authenticated upload, backoff + spool | Done |
| 3 | Server core: settings, SQLAlchemy models, Alembic migration, password hashing, JWT, RBAC, audit log, rate limiting | Done |
| 4 | Ingestion API: endpoint enrollment, telemetry ingestion, inventory snapshots, network history | Done |
| 5 | Detection engine: rule framework, 9 rules, MITRE mapping, dedup, suppression, correlation | Done |
| 6 | Incident management: lifecycle, notes, evidence, timeline, closure report | Done |
| 7 | Automation engine: workflows, scheduler, retries, dry-run, approvals, notifications | Done |
| 8 | AI assistant: provider abstraction (Claude, OpenAI, offline), redaction, prompt-injection controls | Done |
| 9 | Deterministic demo lab with labelled synthetic scenarios replayed through the real pipeline | Done |
| 10 | React + TypeScript SOC dashboard with live WebSocket feed | Done |
| 11 | Docker / Compose, GitHub Actions CI | Done (Docker files written; not verified on the author's machine, see README) |
| 12 | Documentation: README, threat model, detection rules, interview guide | Done |

## Design principles

1. **Python does the real work.** Collection, hashing, detection, correlation, automation and
   redaction all live in Python. The API layer is thin; the frontend only renders.
2. **The server decides.** The agent reports raw observations; severity, deduplication and
   alerting are decided server-side so a compromised agent cannot suppress its own alerts.
3. **Read-only on endpoints.** The agent never changes endpoint configuration. Automation
   only acts on Sentinel's own data (incidents, reports, notifications).
4. **Explainability.** Every alert stores a human-readable reason and the evidence that
   triggered it.
5. **Honest data.** Simulated data is flagged (`is_demo`) in the database and labelled in the UI.
