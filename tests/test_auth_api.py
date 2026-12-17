from fastapi.testclient import TestClient

from tests.conftest import PASSWORDS, login


def test_login_success_returns_permissions(client: TestClient) -> None:
    resp = client.post("/api/v1/auth/login", json={"username": "analyst", "password": PASSWORDS["analyst"]})
    assert resp.status_code == 200
    body = resp.json()
    assert body["user"]["role"] == "analyst"
    assert "incident:write" in body["permissions"] and "user:manage" not in body["permissions"]
    assert "password_hash" not in body["user"]


def test_login_failure_is_generic(client: TestClient) -> None:
    bad_pw = client.post("/api/v1/auth/login", json={"username": "admin", "password": "nope"})
    no_user = client.post("/api/v1/auth/login", json={"username": "ghost", "password": "nope"})
    assert bad_pw.status_code == no_user.status_code == 401
    assert bad_pw.json()["detail"] == no_user.json()["detail"]


def test_account_lockout_after_threshold(client: TestClient) -> None:
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"username": "viewer", "password": "wrong"})
    # Correct password is now refused while locked.
    resp = client.post("/api/v1/auth/login", json={"username": "viewer", "password": PASSWORDS["viewer"]})
    assert resp.status_code == 401
    audit = client.get("/api/v1/audit?action=auth.lockout", headers=login(client, "admin")).json()
    assert audit["total"] == 1


def test_login_rate_limit(client: TestClient) -> None:
    codes = [client.post("/api/v1/auth/login", json={"username": "x", "password": "y"}).status_code for _ in range(12)]
    assert codes[-1] == 429
    resp = client.post("/api/v1/auth/login", json={"username": "x", "password": "y"})
    assert "Retry-After" in resp.headers


def test_requires_authentication(client: TestClient) -> None:
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/alerts", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_rbac_enforced_on_routes(client: TestClient, viewer_h: dict[str, str], analyst_h: dict[str, str]) -> None:
    assert client.get("/api/v1/alerts", headers=viewer_h).status_code == 200
    assert client.patch("/api/v1/rules/auth.brute_force", json={"enabled": False}, headers=viewer_h).status_code == 403
    assert client.patch("/api/v1/rules/auth.brute_force", json={"enabled": False}, headers=analyst_h).status_code == 403
    assert (
        client.post(
            "/api/v1/users", json={"username": "eve", "password": "Sup3r-Secret!!"}, headers=analyst_h
        ).status_code
        == 403
    )
    assert client.get("/api/v1/audit", headers=analyst_h).status_code == 403
    assert client.post("/api/v1/enrollment-tokens", json={}, headers=analyst_h).status_code == 403


def test_password_change_revokes_existing_tokens(client: TestClient) -> None:
    headers = login(client, "analyst")
    resp = client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={"current_password": PASSWORDS["analyst"], "new_password": "Brand-New-Passw0rd!"},
    )
    assert resp.status_code == 204
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_admin_user_management_and_role_change_revokes(client: TestClient, admin_h: dict[str, str]) -> None:
    weak = client.post("/api/v1/users", json={"username": "newbie", "password": "password1234"}, headers=admin_h)
    assert weak.status_code == 422
    created = client.post(
        "/api/v1/users",
        headers=admin_h,
        json={"username": "newbie", "password": "Str0ng-Passphrase!", "role": "viewer"},
    )
    assert created.status_code == 201
    token = client.post("/api/v1/auth/login", json={"username": "newbie", "password": "Str0ng-Passphrase!"}).json()
    h = {"Authorization": f"Bearer {token['access_token']}"}
    assert client.get("/api/v1/auth/me", headers=h).status_code == 200
    uid = created.json()["id"]
    assert client.patch(f"/api/v1/users/{uid}", json={"role": "analyst"}, headers=admin_h).status_code == 200
    assert client.get("/api/v1/auth/me", headers=h).status_code == 401  # old token revoked


def test_admin_cannot_demote_self(client: TestClient, admin_h: dict[str, str]) -> None:
    me = client.get("/api/v1/auth/me", headers=admin_h).json()["user"]
    assert client.patch(f"/api/v1/users/{me['id']}", json={"role": "viewer"}, headers=admin_h).status_code == 400


def test_security_headers_and_request_id(client: TestClient) -> None:
    resp = client.get("/healthz")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Request-ID"]


def test_validation_errors_do_not_echo_input(client: TestClient) -> None:
    resp = client.post("/api/v1/auth/login", json={"username": "a" * 500, "password": "secret-value-xyz"})
    assert resp.status_code == 422
    assert "secret-value-xyz" not in resp.text
