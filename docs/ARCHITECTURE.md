# Architecture

This document describes how Sentinel is put together and why. The README has the feature overview;
this is for someone about to change the code.

## Components

| Component | Package | Runs where |
|-----------|---------|------------|
| Shared schemas | `sentinel.common` | imported by both sides |
| Agent | `sentinel.agent` | each monitored host, as a normal user (or elevated on Windows to read the Security log) |
| API server | `sentinel.server` | one process: FastAPI under uvicorn, plus the scheduler as an asyncio task |
| Database | PostgreSQL 16 (SQLite for development and tests) | |
| Dashboard | `frontend/` | static files served by the API server |

The agent and server share only `sentinel.common.schemas`, the Pydantic models for a telemetry batch.
The base `pip install` pulls in the agent's dependencies only (psutil, httpx, pydantic, defusedxml).
The server's FastAPI, SQLAlchemy, Alembic and Argon2 dependencies are in the `server` extra, so a
monitored host never has the server stack installed.

## Agent

```
runner ── every tick ──▶ due collectors ──▶ TelemetryBatch ──▶ uploader ──▶ POST /api/v1/ingest
   │                                                              │
   └── collector state (log offsets, last EventRecordID)          └── spool (bounded, in memory)
```

- Each collector has its own interval (metrics every 30 s, software every hour, and so on). A collector
  that raises is logged and reported in the batch's `errors` field. The other collectors keep running.
- Linux security logs are tailed by byte offset and inode, so a rotated log is re-read from the start
  and an unchanged one is not re-sent. Windows events are queried with `wevtutil` from the last seen
  `EventRecordID` per channel.
- FIM hashes files in the configured directories with SHA-256 and compares them with a baseline kept
  in the state directory. Roots (`/`, `C:\`) are refused, symlinks are skipped, and the file-size and
  file-count limits cap the work done per scan.
- When the server is unreachable, batches go to a bounded spool and uploads retry with capped
  exponential backoff and jitter. When the spool is full the oldest batch is dropped, which favours recent data.
- The agent changes nothing on the host. It reads `/proc` through psutil, log files, `wevtutil`, the
  service manager and package databases.

## Server request flow

### Ingest

```mermaid
sequenceDiagram
  participant A as Agent
  participant API as /ingest
  participant ING as ingest service
  participant DET as rules
  participant AL as alert service
  participant COR as correlation
  participant DB as database
  participant WS as WebSocket
  A->>API: batch + agent key
  API->>API: size limit, rate limit, key digest lookup
  API->>ING: ingest_batch()
  ING->>DB: store events, metrics, FIM changes
  ING->>DET: evaluate(ctx) for each enabled rule
  DET->>DB: read history
  DET-->>ING: detections
  ING->>AL: suppress / dedup / create
  ING->>COR: correlate endpoint
  ING->>DB: replace inventory snapshot, update baselines
  API->>DB: COMMIT
  DB-->>WS: after_commit: queued messages
  API-->>A: counts of alerts created and updated
```

The whole ingest is one transaction. If any step fails, nothing from the batch is stored and the agent
retries it later.

Rules run before the snapshot tables (`endpoint_processes`, `endpoint_services`, `listening_ports`,
`network_connections`) are replaced. While a rule runs, those tables still hold the previous upload,
which is what "service was running and now is stopped" or "process was already running" needs.

### Live updates

Code that changes data calls `queue_broadcast(session, type, data)`, which keeps the message on the
session. A SQLAlchemy `after_commit` listener publishes the queued messages; a rollback discards them.
The broadcaster hands each message to every connected socket's asyncio queue with
`call_soon_threadsafe`, because commits happen in FastAPI's worker threads and sockets live on the
event loop. Each queue holds 500 messages. For a slow client the oldest message is dropped, since the
dashboard refetches on reconnect anyway.

The dashboard opens one WebSocket for the whole app. Pages subscribe to message types with
`useLiveRefresh(["alert.", "incident."], reload)`, and the hook debounces reloads so a burst of
messages causes one refetch.

### Scheduler

`scheduler_loop` wakes every 30 seconds and calls `run_due_workflows`. A run is a row in
`automation_runs` and goes `queued → running → succeeded | failed`. A run that needs approval starts
as `pending_approval` and moves to `queued` when a different admin approves it, or to `rejected`.
Each attempt runs inside a savepoint. A `RetryableError` (a webhook timeout, for example) rolls the
attempt back and retries with exponential backoff up to the workflow's `max_attempts`; input and
configuration errors fail at once. Workflow code gets a context with the session, parameters and a
log, and returns a JSON result that is stored on the run and shown in the UI.

A dry-run uses the same path but rolls the savepoint back after a successful attempt and discards any
WebSocket messages the attempt queued. Workflows that send notifications check `ctx.dry_run` and
record the message they would have sent instead. Dry-runs never need approval, since nothing is
kept.

## Data model

```mermaid
erDiagram
  endpoints ||--o{ events : reports
  endpoints ||--o{ metric_samples : reports
  endpoints ||--o{ fim_events : reports
  endpoints ||--o{ alerts : raises
  alerts }o--o| incidents : "grouped into"
  incidents ||--o{ incident_notes : has
  incidents ||--o{ incident_evidence : has
  incidents ||--o{ incident_timeline : has
  automation_workflows ||--o{ automation_runs : runs
  users ||--o{ audit_logs : acts
```

| Kind | Tables | Notes |
|------|--------|-------|
| Identity | `users`, `enrollment_tokens` | token and key digests only |
| Inventory snapshot | `endpoint_processes`, `endpoint_services`, `endpoint_software`, `listening_ports`, `network_connections`, `fim_files` | replaced on each upload |
| Baselines | `known_processes`, `listening_ports.in_baseline`, `connection_history` | grow during the learning window, then drive "new" detections |
| History | `events`, `metric_samples`, `fim_events`, `connection_history` | append-only, pruned by retention |
| Detection | `detection_rule_configs`, `suppressions`, `alerts` | rule config overrides code defaults |
| Response | `incidents`, `incident_notes`, `incident_evidence`, `incident_timeline`, `reports` | |
| Platform | `automation_workflows`, `automation_runs`, `audit_logs`, `system_settings` | |

Every row created by the demo lab has `is_demo = true`. List endpoints accept `demo=all|real|demo`,
and resetting the demo deletes only demo rows.

Timestamps are stored as timezone-aware UTC. A custom column type normalises SQLite, which has no
timezone support, so comparisons behave the same on both databases.

Schema changes go through Alembic. The migrations ship inside the package
(`sentinel.server.migrations`), so `sentinel-server migrate` works from an installed wheel.
`tests/test_migrations.py` fails if the ORM models and the migrations disagree.

## Design decisions

**Synchronous SQLAlchemy behind FastAPI.** Ingest is a sequence of queries inside one transaction and
the detection rules are plain functions. The sync ORM in FastAPI's thread pool keeps that code simple
and lets the rules be tested without an event loop. Only the WebSocket and scheduler are async.

**Rules in Python, not a DSL.** Brute force needs a sliding window and a look-ahead for a successful
logon, listeners need a baseline, and resource anomalies need a z-score. Those are short in Python and
awkward in a matching language. The cost is that adding a rule means a code change and a release.
Sigma import for simple log and process matches is on the roadmap.

**The server owns detection state.** The agent sends observations only, and every threshold,
baseline and suppression lives on the server. Tuning is one place, and a tampered agent cannot
silence its own alerts.

**No endpoint actions.** Containment is recorded in Sentinel and done by a person with the right tools.
An agent that accepts commands would be the most valuable target in the system, and the project's
scope rules out changing endpoint security settings automatically.

**Single process.** The API, scheduler and WebSocket fan-out share one process. That keeps deployment
to one container. It also means the rate limiter, lockout counters, WebSocket subscribers and
scheduler are per-process, so running two replicas would split the limits and run every workflow
twice. Supporting replicas needs a shared store and a scheduler lock; see the roadmap.
