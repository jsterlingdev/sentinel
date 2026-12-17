# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **Security → Report a vulnerability** form on
this repository, not as a public issue or pull request.

Include the affected version or commit, the component (agent, server, dashboard, Docker setup), steps
to reproduce, and the impact you expect. Redact real hostnames, addresses, credentials and logs.

This is a personal open-source project maintained in spare time. Reports are read and acknowledged as
soon as possible, but there is no guaranteed response time and no bug bounty.

## Supported versions

Only the latest commit on `main` receives fixes.

## Scope

In scope:

- authentication, session handling and role checks in the API
- agent enrollment, agent keys and the ingest endpoint
- injection into the dashboard (XSS) or the database
- secrets or personal data leaking through logs, the audit log, reports or the AI assistant
- prompt injection that makes the assistant reveal data the user's role cannot read

Out of scope:

- findings that need an already-compromised admin account or host running the server
- denial of service through traffic volume
- reports generated only by automated scanners, without a demonstrated impact
- the simulated demo data, which is fictional by design

## Running Sentinel safely

- Only monitor hosts you own or are authorised to monitor, and configure FIM for specific
  directories, never whole drives.
- Run with `SENTINEL_ENVIRONMENT=production`, a random `SENTINEL_SECRET_KEY` of at least 32
  characters, and PostgreSQL.
- Put the server behind a reverse proxy that terminates TLS and limits request body size. Agents
  should use `https://` URLs.
- Remove `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` from the environment after the first start.
- Configure an AI provider only if sending redacted telemetry to that provider is acceptable under
  your organisation's data policy.

The design and its known gaps are documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
