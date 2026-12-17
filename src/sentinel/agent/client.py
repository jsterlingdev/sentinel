"""HTTP client for enrollment and telemetry upload, with backoff and a bounded spool."""

from __future__ import annotations

import logging
import random
from collections import deque
from dataclasses import dataclass

import httpx

from sentinel import __version__
from sentinel.agent.config import AgentConfig, AgentCredentials
from sentinel.common.schemas import (
    EnrollmentRequest,
    EnrollmentResponse,
    HostInfo,
    IngestResponse,
    TelemetryBatch,
)

log = logging.getLogger(__name__)


class AuthenticationRevokedError(RuntimeError):
    """The server rejected our agent key; retrying will not help."""


class TransientUploadError(RuntimeError):
    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


@dataclass
class Backoff:
    """Exponential backoff with full jitter, capped."""

    base: float = 2.0
    cap: float = 300.0
    attempt: int = 0

    def next_delay(self) -> float:
        self.attempt += 1
        ceiling = min(self.cap, self.base * (2 ** (self.attempt - 1)))
        return random.uniform(ceiling / 2, ceiling)  # noqa: S311 - jitter, not crypto

    def reset(self) -> None:
        self.attempt = 0


def enroll(config: AgentConfig, enrollment_token: str, host: HostInfo) -> AgentCredentials:
    request = EnrollmentRequest(
        enrollment_token=enrollment_token, host=host, agent_version=__version__
    )
    with httpx.Client(
        base_url=config.server_url,
        verify=config.tls_verify(),
        timeout=config.request_timeout_seconds,
    ) as client:
        resp = client.post("/api/v1/agents/enroll", json=request.model_dump(mode="json"))
    if resp.status_code != 201:
        raise RuntimeError(f"enrollment failed: HTTP {resp.status_code} {resp.text[:200]}")
    body = EnrollmentResponse.model_validate(resp.json())
    creds = AgentCredentials(body.agent_id, body.agent_key, config.server_url)
    creds.save(config.credentials_path)
    return creds


class TelemetryUploader:
    def __init__(self, config: AgentConfig, credentials: AgentCredentials) -> None:
        self._config = config
        self._creds = credentials
        self._spool: deque[str] = deque(maxlen=config.max_spooled_batches)
        self._client = httpx.Client(
            base_url=credentials.server_url,
            verify=config.tls_verify(),
            timeout=config.request_timeout_seconds,
            headers={
                "Authorization": f"Bearer {credentials.agent_key}",
                "X-Agent-Id": credentials.agent_id,
                "User-Agent": f"sentinel-agent/{__version__}",
            },
        )

    @property
    def spooled(self) -> int:
        return len(self._spool)

    def close(self) -> None:
        self._client.close()

    def submit(self, batch: TelemetryBatch) -> IngestResponse | None:
        """Queue a batch and try to flush the queue oldest-first.

        Raises TransientUploadError if anything is left in the spool, so the caller can back
        off. Batches older than the spool limit are dropped (oldest first) with a warning.
        """
        if len(self._spool) == self._spool.maxlen:
            log.warning("spool full; dropping oldest telemetry batch")
        self._spool.append(batch.model_dump_json())
        last: IngestResponse | None = None
        while self._spool:
            last = self._send(self._spool[0])
            self._spool.popleft()
        return last

    def _send(self, payload: str) -> IngestResponse:
        try:
            resp = self._client.post(
                "/api/v1/ingest", content=payload, headers={"Content-Type": "application/json"}
            )
        except httpx.TransportError as exc:
            raise TransientUploadError(f"network error: {exc.__class__.__name__}") from exc
        if resp.status_code in (401, 403):
            raise AuthenticationRevokedError(f"server rejected agent credentials ({resp.status_code})")
        if resp.status_code == 429:
            retry_after = float(resp.headers.get("Retry-After", "30"))
            raise TransientUploadError("rate limited", retry_after=retry_after)
        if resp.status_code == 422:
            # The server will never accept this batch; drop it rather than block the queue.
            log.error("server rejected batch as invalid", extra={"detail": resp.text[:500]})
            return IngestResponse.model_validate(
                {"accepted": False, "alerts_created": 0, "alerts_updated": 0,
                 "server_time": "1970-01-01T00:00:00Z"}
            )
        if resp.status_code >= 400:
            raise TransientUploadError(f"server error HTTP {resp.status_code}")
        return IngestResponse.model_validate(resp.json())
