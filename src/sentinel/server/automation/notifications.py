"""Outbound notifications: signed webhooks and SMTP email.

Destinations come only from environment configuration (admin-controlled), never from API
input, which removes the server-side request forgery risk of user-supplied URLs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import smtplib
import ssl
import time
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlparse

import httpx

from sentinel.server.config import Settings


class RetryableError(RuntimeError):
    """Transient failure (network, 5xx); the automation engine retries these."""


class NotificationConfigError(RuntimeError):
    """Permanent misconfiguration; retrying will not help."""


def sign_payload(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def send_webhook(settings: Settings, payload: dict[str, Any]) -> dict[str, Any]:
    url = settings.webhook_url
    if not url:
        raise NotificationConfigError("SENTINEL_WEBHOOK_URL is not configured")
    parsed = urlparse(url)
    if parsed.scheme != "https" and parsed.hostname not in ("localhost", "127.0.0.1"):
        raise NotificationConfigError("webhook URL must use https")
    body = json.dumps(payload, default=str).encode()
    timestamp = str(int(time.time()))
    headers = {"Content-Type": "application/json", "X-Sentinel-Timestamp": timestamp}
    secret = settings.webhook_secret.get_secret_value()
    if secret:
        headers["X-Sentinel-Signature"] = sign_payload(secret, timestamp, body)
    try:
        resp = httpx.post(url, content=body, headers=headers, timeout=10.0)
    except httpx.TransportError as exc:
        raise RetryableError(f"webhook transport error: {exc.__class__.__name__}") from exc
    if resp.status_code >= 500 or resp.status_code == 429:
        raise RetryableError(f"webhook returned HTTP {resp.status_code}")
    if resp.status_code >= 400:
        raise NotificationConfigError(f"webhook rejected payload: HTTP {resp.status_code}")
    return {"channel": "webhook", "status": resp.status_code}


def send_email(settings: Settings, subject: str, body: str, recipients: list[str]) -> dict[str, Any]:
    if not settings.smtp_host or not settings.smtp_from:
        raise NotificationConfigError("SMTP is not configured")
    if not recipients:
        raise NotificationConfigError("no recipients configured (SENTINEL_NOTIFICATION_RECIPIENTS)")
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject[:200]
    msg.set_content(body)
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
            if settings.smtp_starttls:
                smtp.starttls(context=ssl.create_default_context())
            if settings.smtp_username:
                smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError) as exc:
        raise RetryableError(f"SMTP error: {exc.__class__.__name__}") from exc
    except smtplib.SMTPException as exc:
        raise NotificationConfigError(f"SMTP rejected message: {exc.__class__.__name__}") from exc
    return {"channel": "email", "recipients": len(recipients)}


def configured_channels(settings: Settings) -> list[str]:
    channels = []
    if settings.webhook_url:
        channels.append("webhook")
    if settings.smtp_host and settings.smtp_from and settings.notification_recipients:
        channels.append("email")
    return channels
