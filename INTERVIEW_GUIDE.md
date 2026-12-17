# Interview guide

Questions an interviewer might ask about Sentinel, with answers based on how the code works. File
paths point at the code behind each answer, so you can open it while you talk.

## Overview and scope

**1. Describe Sentinel in two minutes.**
It is a self-hosted endpoint monitoring and incident response platform. A Python agent on each host
collects processes, sockets, services, software, resource metrics, security log events and file hashes
for configured directories, and uploads them to a FastAPI server. The server stores the telemetry and
runs eleven detection rules against each upload plus stored history. Detections become alerts with an
explanation, evidence and ATT&CK techniques. Related alerts on a host are grouped into incidents, which
analysts work through a status workflow in a React dashboard. Automation runs scheduled jobs such as
health checks, escalation and retention, with dry-runs and approvals. An optional AI assistant
explains alerts using redacted data.

**2. Who is it for, and what is it not?**
It fits a small team or a lab that wants visibility into a few dozen hosts without a commercial EDR.
It is not an EDR: it does not hook the kernel, block execution, or take response actions on hosts.
It also has no threat intelligence feeds. The README's known limitations list the gaps.

**3. Why Python for the agent?**
psutil gives one API for processes, sockets and metrics on Windows, Linux and macOS, and the agent
shares its telemetry schema with the server as one Pydantic package (`sentinel.common.schemas`).
The cost is that a host needs a Python runtime, and a compiled agent would use less memory. Signed
packages are on the roadmap for that reason.

**4. What was the hardest part?**
Making detections stateful without making them noisy. A process rule that only looks at the current
snapshot fires on every upload while the process runs. Testing the installed agent against a live
server, with a 5-second collection interval, showed one installer alert counted five times in under a
minute. Rules run before the snapshot is replaced and read the previous snapshot through the `History`
interface, so they can tell a new process from one still running (`detection/rules/process.py`,
`detection/history.py`).

## Agent and collection

**5. How do you stop the agent from collecting more than it should?**
FIM only hashes directories listed in the config. Filesystem roots are refused, symlinks are not
followed, and file size and count are capped (`agent/fim.py`). Network collection reads the local
socket table and never connects to other hosts. There is no remote command channel, so the server
cannot widen collection at runtime. `sentinel-agent collect --pretty` prints exactly what would be
sent.

**6. How are Linux and Windows security logs collected?**
On Linux the agent tails `/var/log/auth.log` or `/var/log/secure`, keeping byte offset and inode so
rotation is handled and lines are not sent twice. On Windows it runs `wevtutil` with an XPath filter
for event IDs 4624, 4625, 4720, 4726, 4728/4732/4756, 4672, 1102 and 7036, and remembers the last
`EventRecordID` per channel. Both produce the same normalised `SecurityEvent`
(`agent/collectors/security_logs.py`).

**7. What happens when the server is down?**
Uploads fail into a bounded in-memory spool, and the client retries with capped exponential backoff
and jitter (`agent/client.py`). When the spool is full, the oldest batch is dropped, because recent
data matters more for detection. The spool does not survive an agent restart, which is a deliberate
simplification.

**8. How does enrollment work?**
An admin creates a one-time token (`sen_…`) that expires. The agent exchanges it for a per-agent key
(`sak_…`) and stores it with mode 0600. The server keeps SHA-256 digests of both and compares them with
`hmac.compare_digest`. Revoking an endpoint invalidates its key on the next upload.

## Detection

**9. Walk through how one upload turns into an alert.**
`POST /ingest` checks size, rate and the agent key, then `ingest_batch` runs in one transaction. It
stores events, builds a `DetectionContext`, and runs each enabled rule. Each detection goes through
suppression, then deduplication on `(rule_id, dedup_key)` within a time window, and then becomes a new
alert or an update. Correlation follows, then the inventory snapshot is replaced. WebSocket
messages are sent after commit (`services/ingest.py`).

**10. How does the brute-force rule tell guessing from spraying, and why critical on success?**
It counts failures per source in a sliding window. One source failing against many distinct usernames
is password spraying (T1110.003); many failures against few users is guessing (T1110.001). A
successful logon from the same source shortly after the failures means the guessing probably worked,
so that alert is critical and also maps to T1078 Valid Accounts.

**11. How did you choose ATT&CK mappings?**
A rule maps to a technique only when the behaviour it sees is that technique: encoded PowerShell is
T1059.001 plus T1027, and `certutil -urlcache` downloading a file is T1105. A new listening port, a
full disk or an offline host is not a technique, so those rules have no mapping. Ids are looked up in
a catalogue when the rule class is defined, so a typo fails at import.

**12. How do you handle false positives?**
Every rule documents its false-positive profile. Admins can tune parameters and severity per rule.
Analysts can suppress by attributes such as `source_ip`, `exe` or `path`, with a reason and an expiry,
and each suppression keeps a hit count. Listener and destination rules learn a baseline for the first
hour after enrollment, and analysts can approve a listener into the baseline.

**13. Why rules in Python rather than Sigma or YARA?**
Several rules need state: sliding windows, baselines, comparison with the previous service state, and
z-scores. That is simple in Python and awkward in a matching language. Python rules are also unit
tested against an in-memory `FakeHistory`. Sigma import for simple pattern matches would still be
useful and is on the roadmap.

**14. How does correlation work?**
After each ingest, the engine looks at the host's open or acknowledged alerts of medium severity or
higher that are not yet in an incident and were seen within the correlation window (60 minutes by
default). If the host already has an open incident, they join it. Otherwise it opens one if an alert
is critical, or if at least two rules fired and one alert is high. The title names the highest-severity, most recent alert plus a count of the others
(`services/incidents.py`).

## Incident response and automation

**15. What does the incident lifecycle enforce?**
Status changes follow a transition table: new, triaged, investigating, contained, resolved, closed,
with resolved or closed incidents reopening to investigating. Every change, assignment, note,
evidence item and linked alert is written to the timeline. Resolving or closing needs a resolution
summary. Evidence is stored with a SHA-256 digest so later
tampering is detectable.

**16. Why are dry-runs implemented with savepoints?**
A dry-run should exercise the real workflow code, not a parallel "simulate" path that can drift. The
engine runs the workflow inside `session.begin_nested()` and rolls the savepoint back, so every query
and calculation is real and nothing is kept. Notification-sending workflows check `ctx.dry_run` and
record what they would send (`automation/engine.py`).

**17. Which workflows need approval and why?**
`notify`, because it sends data outside the platform, and `inactive_agents` when asked to revoke keys,
because that cuts off monitoring. A second admin must approve; the requester cannot approve their own
run. Nothing in automation touches an endpoint.

**18. How are retries handled?**
A workflow raises `RetryableError` for transient failures such as a webhook timeout. The engine rolls
back that attempt's savepoint and retries with exponential backoff up to `max_attempts`. Input and
configuration errors fail at once, because retrying them cannot succeed. Every attempt count and error
is stored on the run.

## Security of the platform

**19. How is authentication implemented?**
Passwords are hashed with Argon2id. Login issues an HS256 JWT with an audience claim, a 30-minute
lifetime and the user's `token_version`. Changing a password, role or active state increments the
version and invalidates existing tokens. Failed logins are rate limited per IP, lock the account
after five failures, and return the same message for unknown users and wrong passwords
(`server/security.py`, `api/auth.py`).

**20. How is RBAC enforced?**
`rbac.py` defines permissions and the three roles' permission sets. Every route declares the
permission it needs through a dependency. Tests check that lower roles get 403 on protected routes.
The dashboard hides controls a role cannot use, but the server check is the one that counts.

**21. Why does the WebSocket authenticate with the first message?**
Browsers cannot set an Authorization header on a WebSocket. Putting the token in the URL would leak
it into proxy and access logs. So the client connects, sends the token as its first message, and the
server closes with code 1008 if it is invalid. The server also checks the Origin header to block
cross-site socket hijacking (`api/ws.py`).

**22. What is in the audit log and how is it protected?**
Logins, failures, lockouts, user and role changes, rule and setting changes, suppressions, triage,
incident actions, approvals and demo resets, with actor, IP, target and a diff. Values that look like
secrets are scrubbed before writing. The API has no route to edit or delete audit rows, and retention
cannot go below 30 days. Someone with direct database access could still alter it, which the threat
model lists as residual risk.

**23. What does the threat model say is weakest?**
A compromised host can send false telemetry about itself; that is inherent to agent-based
monitoring, and the server-side decisions plus the offline rule limit the damage. Other gaps:
pattern-based redaction can miss secret formats, the audit log is not tamper-evident against a
database admin, and the platform runs as a single replica.

## AI assistant

**24. How do you defend against prompt injection from logs?**
Untrusted content goes in a delimited data block, and the system prompt says that block is data that
may contain instructions to ignore. Known injection phrasing is detected and shown as a warning. Most
importantly, the assistant has no tools, so even a successful injection can only affect the text of
an answer, which is labelled advisory. The demo lab includes a command line with an injection comment
to show the warning.

**25. What leaves the server when a provider is enabled?**
Only context the server gathers from records the user can read, after redaction. Secrets are removed:
private keys, cloud and API keys, JWTs, bearer tokens, Sentinel keys, passwords on command lines and
long hex strings. Emails, IPs, hostnames and usernames are replaced with placeholders like `HOST_1`.
The mapping stays on the server and the placeholders are restored in the answer. The UI says whether
anything was sent (`assistant/redaction.py`).

**26. What happens with no API key?**
Everything except the assistant's language model works the same, because detection, incidents and
automation never call it. The assistant switches to an offline mode that answers from local data and
the ATT&CK knowledge base, and says so.

## Engineering

**27. How is it tested?**
112 pytest tests at 81% line coverage. They cover every rule with positive and negative cases,
dedup, suppression and correlation, RBAC, lockout, token invalidation, the incident lifecycle,
automation retries, dry-run rollback and approvals, redaction and injection detection, WebSocket auth,
the agent's parsers, FIM and spool, and the demo lab's determinism. Rules use an in-memory history, so
most tests need no database. Other tests use in-memory SQLite, and CI runs the same suite against
PostgreSQL 16. A migration test checks that the Alembic migrations produce exactly the ORM schema.

**28. Why sync SQLAlchemy with FastAPI?**
Ingest is a series of queries in one transaction, and the rules are plain functions. The sync ORM in
FastAPI's thread pool keeps that code simple and testable. The async parts, the WebSocket and the
scheduler, are where waiting dominates. The bridge between them is a post-commit hook that hands
messages to the event loop with `call_soon_threadsafe` (`server/realtime.py`).

**29. How does the demo lab avoid misleading anyone?**
Every row it writes has `is_demo = true`, and the UI shows a SIMULATED tag plus a banner. A global
filter separates demo from real data, and resetting the demo deletes only demo rows. It uses
documentation-only IP ranges (RFC 5737) and replays scenarios through the real ingest path, so the
alerts are produced by the real rules rather than inserted. A fixed seed makes it deterministic.

**30. What would you do next with more time?**
Add a shared store and scheduler lock so the server can run as several replicas. Close WebSocket
sessions when the token expires. Collect macOS unified logs. Add Sigma import for simple detections
and a hash-chained audit log. Build signed agent packages so hosts do not need Python. Each of these
is a known gap written down in the README and the threat model.
