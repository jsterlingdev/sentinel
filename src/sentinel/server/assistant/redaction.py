"""Redaction of sensitive values before anything leaves the platform.

Identifiers (IPs, emails, usernames, hostnames) are replaced with *consistent* placeholders
such as ``[IP_1]`` so the model can still reason about "the same IP appears in three
alerts". Secrets are replaced with ``[REDACTED_SECRET]`` and never mapped back.
The placeholder map stays on the server and is used to restore identifiers in the answer
shown to the analyst.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("sentinel_key", re.compile(r"\b(sak|sen)_[A-Za-z0-9_-]{20,}\b")),
    ("api_key_prefix", re.compile(r"\b(sk|pk|rk|ghp|gho|xox[abp])[-_][A-Za-z0-9_-]{16,}\b")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)"
            r"(\s*[=:]\s*|\s+)(\"[^\"]*\"|'[^']*'|[^\s,;\"'}]+)"
        ),
    ),
    ("cli_password_flag", re.compile(r"(?i)(\s-p\s*|\s--password[= ]\s*|\s/p:)(\S+)")),
    ("long_hex", re.compile(r"\b[0-9a-fA-F]{48,}\b")),
]
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
_USER_PATH = re.compile(r"(?i)([A-Z]:\\Users\\|/home/|/Users/)([^\\/\s\"']+)")
_USER_FIELD = re.compile(r"(?i)(\"(?:username|user|account|member)\"\s*:\s*\")([^\"]+)(\")")


@dataclass
class Redactor:
    known_hostnames: list[str] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)  # original -> placeholder
    counts: Counter[str] = field(default_factory=Counter)

    def _placeholder(self, kind: str, original: str) -> str:
        if original in self.mapping:
            return self.mapping[original]
        n = sum(1 for p in self.mapping.values() if p.startswith(f"[{kind}_")) + 1
        self.mapping[original] = f"[{kind}_{n}]"
        self.counts[kind.lower()] += 1
        return self.mapping[original]

    def redact(self, text: str) -> str:
        for name, pattern in _SECRET_PATTERNS:

            def _secret(m: re.Match[str], _name: str = name) -> str:
                self.counts["secret"] += 1
                if _name in ("credential_assignment", "cli_password_flag"):
                    return m.group(1) + (m.group(2) if _name == "credential_assignment" else "") + "[REDACTED_SECRET]"
                return "[REDACTED_SECRET]"

            text = pattern.sub(_secret, text)
        text = _EMAIL.sub(lambda m: self._placeholder("EMAIL", m.group(0)), text)
        text = _IPV4.sub(lambda m: self._placeholder("IP", m.group(0)), text)
        text = _IPV6.sub(lambda m: self._placeholder("IP", m.group(0)), text)
        text = _USER_PATH.sub(lambda m: m.group(1) + self._placeholder("USER", m.group(2)), text)
        text = _USER_FIELD.sub(lambda m: m.group(1) + self._placeholder("USER", m.group(2)) + m.group(3), text)
        for host in sorted(set(self.known_hostnames), key=len, reverse=True):
            if host and len(host) >= 3:
                placeholder = self._placeholder("HOST", host)
                text = re.compile(re.escape(host), re.IGNORECASE).sub(placeholder, text)
        return text

    def restore(self, text: str) -> str:
        """Map identifier placeholders back for local display. Secrets are never restored."""
        for original, placeholder in sorted(self.mapping.items(), key=lambda kv: -len(kv[1])):
            text = text.replace(placeholder, original)
        return text
