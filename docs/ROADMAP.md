# Implementation Roadmap

This is the build order Sentinel followed and the status of each phase. Gaps are listed under
"Known limitations" in the README.

| Phase | Scope | Status |
|-------|-------|--------|
| 0 | Repository layout, tooling (Ruff, mypy, pytest), `.gitignore`, `.env.example` | Done |
| 1 | Shared telemetry schemas (`sentinel.common`) used by both agent and server | Done |
| 2 | Monitoring agent: collectors, FIM scanner, enrollment, authenticated upload, backoff + spool | Done |
| 3 | Server core: settings, SQLAlchemy models, Alembic migration, password hashing, JWT, RBAC, audit log, rate limiting | Done |
| 4 | Ingestion API: endpoint enrollment, telemetry ingestion, inventory snapshots, network history | Done |
| 5 | Detection engine: rule framework, 11 rules, MITRE mapping, dedup, suppression, correlation | Done |
| 6 | Incident management: lifecycle, notes, evidence, timeline, closure report | Done |
| 7 | Automation engine: workflows, scheduler, retries, dry-run, approvals, notifications | Done |
| 8 | AI assistant: provider abstraction (Claude, OpenAI, offline), redaction, prompt-injection controls | Done |
| 9 | Deterministic demo lab with labelled synthetic scenarios replayed through the real pipeline | Done |
| 10 | React + TypeScript SOC dashboard with live WebSocket feed | Done |
| 11 | Docker / Compose, GitHub Actions CI | Written; Docker and PostgreSQL are exercised only in CI (not available on the development machine) |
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

## Next

| Item | Why |
|------|-----|
| Shared store (Redis) for rate limits and lockout, and a scheduler lock | Required before running more than one server replica |
| Close WebSocket sessions when the token expires or the user is disabled | Today a socket stays open until it reconnects |
| macOS unified log collection | macOS hosts currently send no security events |
| Sigma rule import for process and log matches | Lets simple detections be added without a code change |
| Hash-chained audit log, optionally shipped to syslog | Detects tampering by someone with database access |
| OIDC single sign-on | Avoid local passwords in organisations that have an identity provider |
| Signed agent packages (MSI, deb) | Installation without a Python toolchain on the host |
| Screenshots and a recorded walkthrough | The dashboard can only be seen by running it today |
