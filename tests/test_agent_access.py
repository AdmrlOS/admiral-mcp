"""What a connection may do, and refusals of limited connections (mocked transport, synthetic ids)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from admrl_mcp import server

from test_confirmation import FLEET, GuardedAPI, world
from test_ops_tools import ok
from test_w1_tools import install

BENCH = {
    "app": "Agent",
    "access": "bench",
    "fleets": [{"id": FLEET, "name": "Bench"}],
    "expires_at": "2027-03-30T00:00:00Z",
}


@pytest.fixture
def api(monkeypatch) -> GuardedAPI:
    fake = world()
    install(monkeypatch, fake)
    return fake


def call(**kwargs: Any) -> dict[str, Any]:
    return json.loads(server.what_can_i_do(**kwargs))


def test_bench_connection(api):
    api.on("GET", "/iam/me/capabilities", ok({"capabilities": ["devices.view"], "connection": BENCH}))
    out = call()
    assert (out["access"], out["fleets"], out["expires_at"]) == ("bench", BENCH["fleets"], BENCH["expires_at"])
    assert out["permissions"] == {"scope": "organisation", "held": ["devices.view"]}
    assert "connects the app again" in out["more_access"]
    assert all(r.method == "GET" for r in api.seen)


def test_permissions_on_one_fleet(api):
    api.on("GET", "/iam/me/capabilities", ok({"capabilities": ["deploy.assign"], "connection": BENCH}))
    out = call(fleet=FLEET)
    assert out["permissions"]["scope"]["id"] == FLEET
    asked = [r for r in api.seen if r.url.path.endswith("/iam/me/capabilities")]
    assert asked[0].url.params["scope"] == f"flotilla:{FLEET}"


@pytest.mark.parametrize(("hosted", "access"), [(False, "user"), (True, "unknown")])
def test_no_connection_reported(api, monkeypatch, hosted, access):
    client = server.get_client()
    monkeypatch.setattr(server, "get_client", lambda: client)
    monkeypatch.setattr(server, "_hosted_mode", hosted)
    api.on("GET", "/iam/me/capabilities", ok({"capabilities": ["devices.view"]}))
    out = call()
    assert out["access"] == access
    assert "more_access" not in out


def refusal(data: dict[str, Any]) -> dict[str, Any]:
    response = httpx.Response(403, json={"code": 403, "msg": "no", "data": {"error": "agent_access", **data}})
    return json.loads(server._err(server.AdmiralAPIError(403, "no", response.json())))


def test_shared_configuration_refusal_offers_a_copy():
    out = refusal({"reason": "shared_configuration", "fleets": [{"id": "f2", "name": "Production"}], "hidden_fleets": 1})
    assert out["fleets"][0]["name"] == "Production"
    assert out["fleets_you_cannot_view"] == 1
    assert "duplicate_configuration" in out["hint"]


def test_action_refusal_points_to_the_user_not_an_admin():
    out = refusal({"reason": "action_not_allowed"})
    assert "what_can_i_do" in out["hint"]
    assert "organisation admin" not in out["hint"]
