# Threat model

This covers Sentinel as deployed with `docker-compose.yml` behind a TLS reverse proxy, with agents
on hosts the operator is authorised to monitor. It uses STRIDE per trust boundary. Mitigations are
described as implemented. Where a threat is only partly handled, the **Residual** line says so.

## Assets

| Asset | Why it matters |
|-------|----------------|
| Telemetry (processes, command lines, logs, sockets, file hashes) | Reveals internal hostnames, usernames, software and sometimes secrets on command lines |
| Alerts, incidents and evidence | Investigation record; tampering hides an intrusion |
| User accounts and sessions | Admins can change rules, suppress alerts and revoke agents |
| Agent keys | Allow uploading telemetry as a host |
| Audit log | Accountability for analyst and admin actions |
| AI provider API key | Billing, and access to whatever the provider retains |
| Signing key (`SENTINEL_SECRET_KEY`) | Forges any session |

## Trust boundaries

```
 [monitored host: agent] ──(1) HTTPS──▶ [reverse proxy] ──▶ [Sentinel server] ──(3)──▶ [PostgreSQL]
                                              ▲                    │
                     [analyst browser] ──(2)──┘                    └──(4) HTTPS──▶ [LLM provider, webhook, SMTP]
```

1. Agent to server: the server trusts the agent's identity only after key verification, and never
   trusts the content.
2. Browser to server: users authenticate with a password; every request is authorised by role.
3. Server to database: a private network in Compose; credentials come from the environment.
4. Server to external services: outbound only, and only when configured.

## Agent to server

| Threat | Mitigation |
|--------|------------|
| **Spoofing:** an attacker uploads telemetry as a host | Agents need a one-time enrollment token (expires, single use) to get a key. Keys are 32 random bytes from `secrets` with a `sak_` prefix; the server stores only their SHA-256 digest and compares digests with `hmac.compare_digest`. Admins can revoke an endpoint, and its key is rejected on the next upload. |
| **Tampering:** a compromised host sends false data | Accepted as unavoidable: a host's own telemetry cannot be trusted once the host is compromised. The agent has no say in severity, deduplication or suppression, so it can lie about observations but cannot hide an alert the server would raise. If it stops reporting, `availability.endpoint_offline` fires. |
| **Tampering:** malicious content in telemetry (XSS, SQL, prompt injection) | All values are validated by Pydantic with length limits. SQL is parameterised through SQLAlchemy. The dashboard renders text with React, which escapes it, and the Markdown renderer builds elements rather than setting HTML. CSP forbids inline script. For the assistant, see below. |
| **Denial of service:** oversized or frequent uploads | A `Content-Length` over 5 MB is rejected before the body is read, and the body is checked again before JSON parsing. Each agent is limited to 120 uploads per minute. String and list sizes in the batch schema are capped. **Residual:** a chunked upload with no `Content-Length` is buffered before the size check; the reverse proxy's body-size limit should cover that. |
| **Information disclosure:** telemetry read in transit | The agent verifies TLS by default and supports a private CA bundle. The Compose file binds to 127.0.0.1 so the server is not exposed without a proxy. **Residual:** plain HTTP works if an operator points the agent at an `http://` URL. The example config uses HTTPS and the README says to. |
| **Elevation:** the agent becomes a remote-control channel | The server cannot send commands to the agent. The agent only makes outbound requests and acts on nothing in the responses except enrollment credentials and retry timing. |

## Browser to server

| Threat | Mitigation |
|--------|------------|
| **Spoofing:** password guessing | Argon2id hashes. 10 login attempts per IP per minute. Lockout after 5 failures for 15 minutes, audited. Login returns the same error for unknown users and wrong passwords. |
| **Spoofing:** stolen session token | 30-minute JWTs with audience and a per-user token version. Changing a password, disabling a user or changing their role increments the version and invalidates existing tokens. The token is kept in `sessionStorage` rather than `localStorage`, so it ends with the tab. **Residual:** script injection in the dashboard could read it. CSP and the absence of `innerHTML` are the controls for that. |
| **Spoofing:** cross-site WebSocket hijacking | The socket checks `Origin` against the configured origins or the page's own host, and authenticates with the first message instead of a cookie or a URL parameter. |
| **Tampering:** CSRF | No cookie authentication; the bearer token must be added by script, so another site cannot make an authenticated request. CORS allows only configured origins, never `*`. |
| **Repudiation:** an analyst suppresses an alert and denies it | Suppressions, triage changes, incident changes, rule edits, settings, approvals, user changes and demo resets are written to `audit_logs` with actor, IP, target and a scrubbed diff. Nothing in the API edits or deletes audit rows. |
| **Elevation:** an analyst performs admin actions | Permissions are checked server-side on every route. Tests assert that viewers and analysts get 403 on admin routes. The UI hides controls by role, but that is only a convenience. |
| **Elevation:** one admin pushes through a risky automation | Workflows that send data out or revoke agents need approval from a second admin; self-approval is rejected. |
| **Information disclosure:** API or stack details in errors | Unhandled exceptions return a generic 500 body with a request id; the traceback goes to the server log only. The OpenAPI docs are public, which is fine because they describe an open-source API. |

## Server and database

| Threat | Mitigation |
|--------|------------|
| Secrets in the repository | Configuration comes from environment variables. `.env`, agent state, credentials and database files are gitignored. `.env.example` holds placeholders only. |
| Weak production configuration | In production mode the server refuses to start with a signing key under 32 characters or with SQLite. |
| Container escape or lateral movement | The image runs as UID 10001. Compose sets a read-only root filesystem, drops all capabilities and sets `no-new-privileges`. The database is on an internal network. |
| Unbounded data growth | The retention workflow deletes old events, metrics, FIM history, connection history, resolved unlinked alerts and audit entries. Audit retention cannot be set below 30 days. |
| Vulnerable dependencies | CI runs `pip-audit` and `npm audit`; Dependabot opens update PRs. |
| **Residual:** database administrators | Anyone with direct database access can change alerts and audit rows. The audit log is not hash-chained or shipped off-box. |

## AI assistant

The assistant is disabled unless a provider and key are configured.

| Threat | Mitigation |
|--------|------------|
| **Prompt injection** in logs, command lines, file paths or analyst notes | Untrusted content is placed in a delimited data block, and the system prompt says the block is data that may contain instructions to ignore. Injection phrasing is detected and shown to the analyst as a warning. The assistant has no tools: it cannot change alerts, incidents, rules or endpoints. The worst case is a misleading answer, and the UI labels answers as advisory. **Residual:** a well-crafted injection can still skew the text of an answer. |
| **Disclosure** of secrets and personal data to the provider | Before sending, the server removes private keys, cloud keys, JWTs, bearer tokens, Sentinel keys, common API key formats, passwords on command lines and long hex strings. It replaces emails, IPs, hostnames and usernames with placeholders and restores them in the answer locally. Untrusted content is capped at 30,000 characters. The UI states whether data was sent. **Residual:** pattern-based redaction misses unfamiliar secret formats, and free text can still identify a person or system. |
| **Data access** beyond the user's role | Context is gathered on the server from records the user can read. The client sends ids, never raw records. |
| **Availability** of the platform without the provider | Detection, alerting, incidents and automation do not call the assistant. With no key, the assistant answers from local data. |
| **Key exposure** | The provider key is read from the environment and held as a Pydantic `SecretStr`, so it is masked if the settings object is printed or logged. The settings API does not return it. |

## Out of scope

- Compromise of the host running the server, or of the reverse proxy.
- An attacker who already controls an agent host hiding activity *from the agent* (rootkits,
  stopping the agent quickly). Sentinel reports the agent going silent but cannot see past the OS.
- Multi-tenant isolation. One Sentinel instance is one organisation.
