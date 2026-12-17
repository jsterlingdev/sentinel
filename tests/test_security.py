from datetime import timedelta

import jwt
import pytest

from sentinel.common.timeutil import utcnow
from sentinel.server.models import Role
from sentinel.server.ratelimit import SlidingWindowLimiter
from sentinel.server.rbac import Permission, has_permission
from sentinel.server.security import (
    JWT_AUDIENCE,
    PasswordPolicyError,
    create_access_token,
    decode_access_token,
    digest_secret,
    hash_password,
    secrets_match,
    validate_password_strength,
    verify_password,
)

SECRET = "x" * 48


def test_password_hash_roundtrip_and_salting() -> None:
    h1, h2 = hash_password("Correct-Horse-9"), hash_password("Correct-Horse-9")
    assert h1 != h2  # unique salt per hash
    assert h1.startswith("$argon2id$")
    assert verify_password("Correct-Horse-9", h1)
    assert not verify_password("wrong", h1)
    assert not verify_password("anything", None)
    assert not verify_password("anything", "not-a-hash")


@pytest.mark.parametrize("pw", ["short1!A", "alllowercaseletters", "NoDigitsOrSymbolsHere"])
def test_password_policy_rejects_weak(pw: str) -> None:
    with pytest.raises(PasswordPolicyError):
        validate_password_strength(pw)


def test_password_policy_rejects_username() -> None:
    with pytest.raises(PasswordPolicyError):
        validate_password_strength("alice-Secure-123", "alice")


def test_jwt_roundtrip() -> None:
    token = create_access_token(user_id=7, role=Role.ANALYST, token_version=2, secret=SECRET, minutes=5)
    claims = decode_access_token(token, SECRET)
    assert (claims.user_id, claims.role, claims.token_version) == (7, Role.ANALYST, 2)


def test_jwt_rejects_wrong_secret_and_tampering() -> None:
    token = create_access_token(user_id=1, role=Role.VIEWER, token_version=0, secret=SECRET, minutes=5)
    with pytest.raises(jwt.PyJWTError):
        decode_access_token(token, "y" * 48)

    forged = jwt.encode(
        {"sub": "1", "role": "admin", "aud": JWT_AUDIENCE, "exp": utcnow() + timedelta(minutes=5), "iat": utcnow()},
        "attacker-key-attacker-key-attacker",
        algorithm="HS256",
    )
    with pytest.raises(jwt.PyJWTError):
        decode_access_token(forged, SECRET)


def test_jwt_rejects_alg_none_and_expired() -> None:
    unsigned = jwt.encode(
        {"sub": "1", "role": "admin", "aud": JWT_AUDIENCE, "exp": utcnow() + timedelta(minutes=5), "iat": utcnow()},
        key=None,
        algorithm="none",
    )  # type: ignore[arg-type]
    with pytest.raises(jwt.PyJWTError):
        decode_access_token(unsigned, SECRET)
    expired = jwt.encode(
        {
            "sub": "1",
            "role": "admin",
            "aud": JWT_AUDIENCE,
            "exp": utcnow() - timedelta(seconds=1),
            "iat": utcnow() - timedelta(minutes=5),
        },
        SECRET,
        algorithm="HS256",
    )
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(expired, SECRET)


def test_secret_digest_comparison() -> None:
    d = digest_secret("sak_abc")
    assert len(d) == 64
    assert secrets_match("sak_abc", d)
    assert not secrets_match("sak_abd", d)


def test_rbac_matrix() -> None:
    assert has_permission(Role.VIEWER, Permission.READ)
    assert not has_permission(Role.VIEWER, Permission.ALERT_TRIAGE)
    assert has_permission(Role.ANALYST, Permission.INCIDENT_WRITE)
    assert not has_permission(Role.ANALYST, Permission.USER_MANAGE)
    assert not has_permission(Role.ANALYST, Permission.AUTOMATION_APPROVE)
    assert all(has_permission(Role.ADMIN, p) for p in Permission)


def test_sliding_window_limiter() -> None:
    now = [0.0]
    lim = SlidingWindowLimiter(clock=lambda: now[0])
    assert all(lim.hit("k", 3, 10)[0] for _ in range(3))
    allowed, retry = lim.hit("k", 3, 10)
    assert not allowed and 0 < retry <= 10
    now[0] = 10.5
    assert lim.hit("k", 3, 10)[0]
    assert lim.hit("other", 3, 10)[0]  # keys are independent
