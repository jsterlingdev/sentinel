"""Local knowledge used by the offline assistant (and to enrich AI prompts)."""

from __future__ import annotations

PLAYBOOKS: dict[str, list[str]] = {
    "auth.brute_force": [
        "Confirm whether the source address is internal, a known scanner, or external.",
        "Check whether any attempt succeeded (look for auth_success events from the same source after the failures).",
        "If a logon succeeded, treat the account as compromised: review its activity since that time and reset its credentials.",
        "Review whether the targeted service (SSH/RDP) needs to be reachable from that network at all.",
        "Consider account lockout policy and MFA for the targeted accounts.",
    ],
    "account.admin_change": [
        "Identify who made the change (subject account) and whether a change ticket exists.",
        "Verify the new or modified account is expected; check its group memberships.",
        "Review logons by the account since it was created or elevated.",
        "If unauthorised, disable the account and investigate how the actor obtained admin rights.",
    ],
    "defense.audit_log_cleared": [
        "Identify the account that cleared the log and its logon session.",
        "Collect any forwarded/centralised copies of the log for the period before clearing.",
        "Treat as high priority: log clearing usually follows other malicious activity.",
    ],
    "process.suspicious": [
        "Review the full command line, parent process and user context in the evidence.",
        "Decode any encoded PowerShell offline (never execute it) to see what it does.",
        "Check for files or network connections created by the process around the same time.",
        "If malicious, isolate the endpoint using your organisation's approved procedure and preserve memory if possible.",
    ],
    "process.masquerading": [
        "Hash the executable at the reported path and compare against known-good system binaries.",
        "Check how the file arrived (creation time, parent process, download history).",
        "Look for persistence (services, scheduled tasks, run keys) referencing that path.",
    ],
    "network.unexpected_listener": [
        "Identify the owning process and its executable path.",
        "Determine whether recent software installation explains the new port.",
        "Check firewall exposure: is the port reachable from other hosts?",
        "If legitimate, approve the port into the baseline; otherwise stop and investigate the process.",
    ],
    "network.suspicious_connection": [
        "Identify the process holding the connection and its executable path.",
        "Look up the remote address in threat intelligence sources your organisation uses.",
        "Review connection history for how long and how often this destination was contacted.",
    ],
    "fim.change": [
        "Compare old and new hashes; obtain the changed file for review if policy allows.",
        "Correlate the change time with logons, package-manager activity and change tickets.",
        "For credential or sudoers files, review the diff for added accounts or privileges.",
    ],
    "defense.security_service_stopped": [
        "Confirm the service state on the endpoint and who stopped it.",
        "Check for maintenance windows or product changes that explain it.",
        "Restore protection through your normal change process; Sentinel never restarts services itself.",
    ],
    "resource.anomaly": [
        "Identify the top CPU/memory processes on the endpoint at the time of the alert.",
        "Check whether the activity matches scheduled jobs (builds, backups, updates).",
        "Unknown high-CPU processes with outbound connections may indicate cryptomining.",
    ],
    "availability.endpoint_offline": [
        "Check whether the host was intentionally shut down or rebooted.",
        "Verify network reachability and the agent service status on the host.",
        "If the agent was killed unexpectedly, review the last telemetry received for signs of tampering.",
    ],
}

GLOSSARY: dict[str, str] = {
    "mitre att&ck": "A public knowledge base of adversary tactics (the 'why', e.g. Persistence) and techniques (the 'how', e.g. T1136 Create Account) observed in real attacks.",
    "brute force": "Repeatedly guessing credentials until one works (ATT&CK T1110). Password spraying tries a few common passwords across many accounts to avoid lockouts.",
    "password spraying": "Trying one or a few common passwords against many accounts (T1110.003), staying below per-account lockout thresholds.",
    "file integrity monitoring": "Detecting changes to important files by comparing cryptographic hashes (here SHA-256) against a trusted baseline.",
    "fim": "File integrity monitoring: hash-based detection of created, modified and deleted files in protected locations.",
    "sha-256": "A cryptographic hash function producing a 256-bit digest. Any change to a file changes its digest, so equal digests mean identical content.",
    "lolbin": "'Living off the land' binary: a legitimate, signed OS tool (certutil, mshta, rundll32) abused by attackers to avoid dropping their own tools.",
    "c2": "Command and control: the channel an attacker uses to send instructions to compromised hosts.",
    "lateral movement": "Moving from one compromised system to others in the same network.",
    "persistence": "Techniques that keep attacker access across reboots or credential changes (new accounts, services, scheduled tasks).",
    "privilege escalation": "Gaining higher permissions than initially obtained, e.g. from a user to administrator.",
    "false positive": "An alert on benign activity. Handled in Sentinel with scoped suppressions or threshold tuning, never by silently deleting alerts.",
    "deduplication": "Merging repeated detections of the same thing into one alert with an occurrence count, so analysts are not flooded.",
    "correlation": "Linking related alerts (same host, close in time, different stages) into one incident to show the bigger picture.",
    "baseline": "The learned normal state of an endpoint (listening ports, remote peers, processes) used to spot deviations.",
    "ioc": "Indicator of compromise: an observable artefact (hash, IP, domain, file path) associated with malicious activity.",
    "edr": "Endpoint detection and response: agents that record endpoint activity and support detection and response.",
    "siem": "Security information and event management: central collection, correlation and alerting on security logs.",
    "least privilege": "Granting each user or component only the permissions it needs, limiting damage if it is compromised.",
    "rbac": "Role-based access control: permissions are granted to roles, and users get roles.",
    "prompt injection": "Text crafted to make an AI model follow attacker instructions; Sentinel treats event content as untrusted data and limits the assistant to advisory output.",
    "z-score": "How many standard deviations a value is from the mean; used here to flag statistically unusual CPU spikes.",
    "argon2": "A memory-hard password hashing algorithm (winner of the Password Hashing Competition), used here for user passwords.",
    "jwt": "JSON Web Token: a signed token carrying claims (user id, role, expiry) used to authenticate API requests.",
    "mttr": "Mean time to resolve: the average time from incident creation to resolution.",
}
