from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from tests.conftest import login


def test_ws_rejects_missing_or_bad_token(client: TestClient) -> None:
    with client.websocket_connect("/api/v1/ws") as ws:
        ws.send_text('{"token": "not-a-jwt"}')
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 1008


def test_ws_rejects_foreign_origin(client: TestClient) -> None:
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/api/v1/ws", headers={"origin": "https://evil.example"}) as ws,
    ):
        ws.receive_json()


def test_ws_streams_committed_changes(client: TestClient, analyst_h: dict[str, str]) -> None:
    token = login(client, "viewer")["Authorization"].removeprefix("Bearer ")
    with client.websocket_connect("/api/v1/ws") as ws:
        ws.send_json({"token": token})
        assert ws.receive_json()["type"] == "hello"
        resp = client.post("/api/v1/incidents", json={"title": "Live feed test", "severity": "low"}, headers=analyst_h)
        assert resp.status_code == 201
        msg = ws.receive_json()
    assert msg["type"] == "incident.created" and msg["data"]["title"] == "Live feed test"


def test_ws_allows_same_origin(client: TestClient) -> None:
    token = login(client, "viewer")["Authorization"].removeprefix("Bearer ")
    with client.websocket_connect("/api/v1/ws", headers={"origin": "http://testserver"}) as ws:
        ws.send_json({"token": token})
        assert ws.receive_json()["type"] == "hello"
