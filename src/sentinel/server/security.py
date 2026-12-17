"""Password hashing, access tokens, and opaque secret handling.

* User passwords: Argon2id (memory-hard; OWASP's first recommendation).
* Agent keys and enrollment tokens: 256-bit random values. Only their SHA-256 digest is
  stored. A fast hash is appropriate here (unlike passwords) because the inputs are
  high-entropy random strings that cannot be brute-forced.
* Access tokens: short-lived HS256 JWTs carrying user id, role and a ``token_version`` so
  that changing a password or deactivating a user revokes outstanding tokens.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from sentinel.common.timeutil import utcnow
from sentinel.server.models import Role

_hasher = PasswordHasher()  # argon2id, library defaults (time_cost=3, memory=64 MiB)
JWT_ALGORITHM = "HS256"
JWT_AUDIENCE = "sentinel-api"
MIN_PASSWORD_LENGTH = 12

# Used to equalise timing when a username does not exist (prevents user enumeration).
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


class PasswordPolicyError(ValueError):
    pass


def validate_password_strength(password: str, username: str = "") -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if username and username.lower() in password.lower():
        raise PasswordPolicyError("password must not contain the username")
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        raise PasswordPolicyError("password must contain at least three of: lowercase, uppercase, digit, symbol")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def generate_secret(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def digest_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def secrets_match(value: str, expected_digest: str) -> bool:
    return hmac.compare_digest(digest_secret(value), expected_digest)


@dataclass(frozen=True)
class TokenClaims:
    user_id: int
    role: Role
    token_version: int


def create_access_token(*, user_id: int, role: Role, token_version: int, secret: str, minutes: int) -> str:
    now = utcnow()
    payload = {
        "sub": str(user_id),
        "role": role.value,
        "tv": token_version,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=minutes),
        "aud": JWT_AUDIENCE,
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str, secret: str) -> TokenClaims:
    """Raises ``jwt.PyJWTError`` on any invalid/expired/tampered token."""
    payload = jwt.decode(
        token,
        secret,
        algorithms=[JWT_ALGORITHM],  # explicit allow-list: blocks alg=none / alg confusion
        audience=JWT_AUDIENCE,
        options={"require": ["exp", "sub", "aud", "iat"]},
    )
    return TokenClaims(int(payload["sub"]), Role(payload["role"]), int(payload.get("tv", 0)))
