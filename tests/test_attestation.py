"""Boot attestation: the fleet setting on set_fleet_security_policy and get_fleet_policies, the device summary
(attestation, restricted) and the waiver tools. Mocked transport, synthetic ids; the bodies are the ones the API sends,
envelope included.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from test_confirmation import FLEET, GuardedAPI, raw, world
from test_ops_tools import ok
from test_w1_tools import DEV, install

from admrl_mcp import server
from admrl_mcp.resolve import summarise_device

POLICY = f"/fleets/{FLEET}/security-policy"
WAIVER = f"/devices/{DEV}/attestation/waiver"
BOOLS = {"require_tpm": False, "require_secure_boot": False, "require_disk_encryption": False, "require_recovery_key_escrow": False}
COUNTS = {"attested": 5, "waived": 1, "failed": 2, "cannot_verify": 1, "unattestable": 3, "not_asked": 4, "restricted": 0}
PREVIEW_ENABLE = {"direction": "enable", "would_restrict": 2, "attested": 5, "waived": 1, "cannot_verify": 1, "unattestable": 3, "not_asked": 4, "restricted": 0, "devices_total": 16}
PREVIEW_DISABLE = {**PREVIEW_ENABLE, "direction": "disable", "would_restrict": 0, "restricted": 2}
R_422 = '{"success":false,"msg":"this changes what happens to the fleet\'s devices that fail boot attestation: send confirm true to apply it","code":422,"data":{"error_code":"confirmation_required","preview":%s}}'
R_503 = '{"success":false,"msg":"attestation enforce is not enabled on this platform","code":503,"data":{"error_code":"attestation_enforce_disabled"}}'
FUTURE, PAST = "2099-01-01T00:00:00Z", "2020-01-01T00:00:00Z"
VERDICT = {
    "verdict": "failed",
    "reason": "statement_unknown",
    "reason_text": "The boot statement is not the statement of a published release.",
    "release_version": "1.2.3",
    "checked_at": "2026-12-10T01:00:00Z",
    "valid_until": "2026-12-11T01:00:00Z",
    "ek_vendor": "lab",
}


def j(text: str) -> dict[str, Any]:
    return json.loads(text)


@pytest.fixture
def api(monkeypatch) -> GuardedAPI:
    fake = world()
    install(monkeypatch, fake)
    return fake


def writes(api: GuardedAPI) -> list[httpx.Request]:
    return [r for r in api.seen if r.method != "GET"]


def bodies(api: GuardedAPI) -> list[dict[str, Any]]:
    return [json.loads(r.content) for r in writes(api) if r.content]


class Policy:
    """A stored security policy behind the GET and PUT routes: a change to or from enforce applies only with confirm true."""

    def __init__(self, api: GuardedAPI, attestation: str | None = "off", enforce_enabled: bool = True, **bools: bool) -> None:
        self.data: dict[str, Any] = {"fleet_id": FLEET, **BOOLS, **bools, "enforced": False, "devices_total": 16, "devices_noncompliant": 0, "devices_not_reported": 0, "can_manage": True}
        if attestation is not None:
            self.data.update(attestation=attestation, attestation_counts=COUNTS)
        self.enforce_enabled = enforce_enabled
        api.on("GET", POLICY, lambda r: ok(dict(self.data)))
        api.on("PUT", POLICY, self.put)

    def put(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        want = body.get("attestation")
        if want == "enforce" and not self.enforce_enabled:
            return raw(503, R_503)
        current = self.data.get("attestation", "off")
        if want is not None and want != current and "enforce" in (want, current) and body.get("confirm") is not True:
            return raw(422, R_422 % json.dumps(PREVIEW_ENABLE if want == "enforce" else PREVIEW_DISABLE))
        self.data.update({k: v for k, v in body.items() if k != "confirm"})
        return ok(dict(self.data))


# ------------------------------------------------- fleet setting: the tool ---


def test_the_four_booleans_are_sent_as_before_and_attestation_is_not_added(api):
    Policy(api, "report")
    j(server.set_fleet_security_policy("shop", require_tpm=True, confirm=True))
    assert bodies(api) == [{**BOOLS, "require_tpm": True}]  # attestation omitted: the platform keeps it


def test_attestation_alone_is_a_change_and_sends_the_four_booleans_with_it(api):
    store = Policy(api, "off", require_secure_boot=True)
    out = j(server.set_fleet_security_policy("shop", attestation="report"))
    assert out["confirmation_required"] is True and not writes(api)
    assert out["preview"]["before"] == {**BOOLS, "require_secure_boot": True, "attestation": "off"}
    assert out["preview"]["after"] == {**BOOLS, "require_secure_boot": True, "attestation": "report"}
    assert "attestation" not in out["preview"]["devices"]  # nothing to ask the platform: report is information only
    assert out["next"]["arguments"] == {"fleet": FLEET, "attestation": "report", "organization_id": "org-1", "confirm": True}
    done = j(server.set_fleet_security_policy(**out["next"]["arguments"]))
    assert bodies(api) == [{**BOOLS, "require_secure_boot": True, "attestation": "report"}]  # no confirm key: the platform did not ask
    assert store.data["attestation"] == "report"
    assert done["read_back"]["confirmed"] is True and done["after"]["attestation"] == "report"
    assert done["attestation_counts"] == COUNTS and "attestation off → report" in done["summary"]


def test_attestation_and_a_boolean_change_together(api):
    store = Policy(api, "off")
    j(server.set_fleet_security_policy("shop", require_tpm=True, attestation="report", confirm=True))
    assert bodies(api) == [{**BOOLS, "require_tpm": True, "attestation": "report"}]
    assert store.data["attestation"] == "report" and store.data["require_tpm"] is True


def test_enabling_enforce_without_confirm_returns_the_platforms_counts_as_the_result(api):
    store = Policy(api, "report", require_tpm=True)
    out = j(server.set_fleet_security_policy("shop", attestation="enforce", require_secure_boot=True))
    # the preview is the platform's own 422, asked with the stored booleans so nothing else changes
    assert bodies(api) == [{**BOOLS, "require_tpm": True, "attestation": "enforce"}]
    assert store.data["attestation"] == "report" and store.data["require_secure_boot"] is False
    assert "error" not in out and out["confirmation_required"] is True
    assert out["preview"]["devices"]["attestation"] == PREVIEW_ENABLE
    assert out["summary"].startswith("Not done yet: change the security policy of fleet shop: require_secure_boot False → True; attestation report → enforce.")
    assert "2 of 16 devices would be restricted at their next renew" in out["summary"]
    assert any("restricted device keeps running its workloads" in w for w in out["warnings"])
    assert out["instruction"] == "Show this to the user and call again with confirm=true only after they explicitly agree."
    assert out["next"] == {"tool": "set_fleet_security_policy", "arguments": {"fleet": FLEET, "require_secure_boot": True, "attestation": "enforce", "organization_id": "org-1", "confirm": True}}


def test_confirming_enforce_sends_the_platforms_confirm_and_reads_back(api):
    store = Policy(api, "report")
    preview = j(server.set_fleet_security_policy("shop", attestation="enforce"))
    done = j(server.set_fleet_security_policy(**preview["next"]["arguments"]))
    assert bodies(api)[-1] == {**BOOLS, "attestation": "enforce", "confirm": True}
    assert store.data["attestation"] == "enforce"
    assert done["read_back"]["confirmed"] is True and done["before"]["attestation"] == "report" and done["after"]["attestation"] == "enforce"


def test_leaving_enforce_previews_with_the_restricted_count(api):
    store = Policy(api, "enforce")
    out = j(server.set_fleet_security_policy("shop", attestation="report"))
    assert bodies(api) == [{**BOOLS, "attestation": "report"}] and store.data["attestation"] == "enforce"
    assert out["preview"]["devices"]["attestation"] == PREVIEW_DISABLE
    assert "2 restricted devices would get a full credential again at their next renew" in out["summary"]
    j(server.set_fleet_security_policy(**out["next"]["arguments"]))
    assert bodies(api)[-1] == {**BOOLS, "attestation": "report", "confirm": True} and store.data["attestation"] == "report"


@pytest.mark.parametrize("confirm", [False, True])
def test_a_platform_that_has_not_enabled_enforce_says_so_with_its_own_words(api, confirm):
    store = Policy(api, "report", enforce_enabled=False)
    out = j(server.set_fleet_security_policy("shop", attestation="enforce", confirm=confirm))
    assert out["error"] == "attestation enforce is not enabled on this platform. Nothing was changed."
    assert "confirmation_required" not in out and store.data["attestation"] == "report"


def test_a_preview_the_platform_did_not_ask_for_is_not_passed_off_as_unchanged(api):
    Policy(api, "report")
    api.on("PUT", POLICY, ok({}))  # an old platform that applies the PUT at once
    out = j(server.set_fleet_security_policy("shop", attestation="enforce"))
    assert "may already be applied" in out["error"] and "confirmation_required" not in out


def test_a_422_that_is_not_the_confirmation_is_an_error(api):
    Policy(api, "report")
    api.on("PUT", POLICY, raw(422, '{"success":false,"msg":"invalid policy","code":422,"data":{"error_code":"microcontroller"}}'))
    out = j(server.set_fleet_security_policy("shop", attestation="enforce"))
    assert "422" in out["error"] and "confirmation_required" not in out


def test_off_to_report_and_back_never_asks_the_platform_for_a_preview(api):
    Policy(api, "off")
    out = j(server.set_fleet_security_policy("shop", attestation="report"))
    assert out["confirmation_required"] is True and not writes(api)
    Policy(api, "report")
    out = j(server.set_fleet_security_policy("shop", attestation="off"))
    assert out["confirmation_required"] is True and not writes(api) and out["preview"]["after"]["attestation"] == "off"


def test_attestation_input_is_checked_before_any_request(api):
    for bad in ("Enforce", "on", "", "quarantine"):
        out = j(server.set_fleet_security_policy("shop", attestation=bad, confirm=True))
        assert "attestation must be one of off, report or enforce" in out["error"]
    assert api.seen == []


def test_setting_the_current_value_is_a_no_op(api):
    Policy(api, "enforce")
    for confirm in (False, True):
        out = j(server.set_fleet_security_policy("shop", attestation="enforce", confirm=confirm))
        assert out["error"].startswith("No change: shop already has this security policy")
    assert not writes(api)
    assert "attestation" in j(server.set_fleet_security_policy("shop"))["error"]  # nothing to change names it too


def test_a_policy_stored_without_a_setting_reads_as_off_and_a_platform_without_it_refuses(api):
    Policy(api, None)  # no attestation key in the GET: the platform does not have the setting
    out = j(server.set_fleet_security_policy("shop", attestation="report", confirm=True))
    assert out["error"] == "The fleet attestation setting is not available on this platform."
    assert not writes(api)
    # the other flags keep working there, and the body carries no attestation key
    j(server.set_fleet_security_policy("shop", require_tpm=True, confirm=True))
    assert bodies(api) == [{**BOOLS, "require_tpm": True}]


def test_set_attestation_respects_can_manage(api):
    store = Policy(api, "off")
    store.data["can_manage"] = False
    assert "cannot manage" in j(server.set_fleet_security_policy("shop", attestation="report", confirm=True))["error"]
    assert not writes(api)


def test_get_fleet_policies_shows_the_setting_and_the_counts(api):
    Policy(api, "enforce")
    out = j(server.get_fleet_policies("shop"))
    assert out["security"]["attestation"] == "enforce" and out["security"]["attestation_counts"] == COUNTS
    assert "attestation enforce" in out["summary"]
    Policy(api, None)
    out = j(server.get_fleet_policies("shop"))
    assert "attestation" not in out["security"] and "attestation" not in out["summary"]


def test_the_policy_tool_descriptions_name_the_setting():
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    text = tools["set_fleet_security_policy"].description or ""
    assert "attestation" in text and "enforce" in text and "confirm=true" in text
    assert tools["set_fleet_security_policy"].inputSchema["properties"]["attestation"]["default"] is None
    assert "attestation" in (tools["get_fleet_policies"].description or "")


# ------------------------------------------------------- device summary ---


def test_summary_carries_the_attestation_in_the_platforms_words():
    waiver = {"until": FUTURE, "reason": "known firmware update", "by": "user-1"}
    out = summarise_device({"id": DEV, "name": "edge", "attestation": {**VERDICT, "waiver": waiver}})["attestation"]
    assert out == {**VERDICT, "lab_root": True, "waiver": {**waiver, "active": True}}
    assert out["reason_text"] == VERDICT["reason_text"]  # copied, never composed here


def test_summary_marks_an_expired_waiver_and_a_vendor_root():
    out = summarise_device({"attestation": {"verdict": "attested", "ek_vendor": "acme", "waiver": {"until": PAST, "reason": "r", "by": "u"}}})["attestation"]
    assert out["waiver"]["active"] is False and "lab_root" not in out and out["ek_vendor"] == "acme"
    assert "reason_text" not in out  # an attested verdict has no reason


def test_summary_of_a_waiver_on_a_device_never_asked():
    out = summarise_device({"attestation": {"waiver": {"until": FUTURE, "reason": "r", "by": "u"}}})["attestation"]
    assert out == {"waiver": {"until": FUTURE, "reason": "r", "by": "u", "active": True}}


def test_summary_carries_restricted():
    row = {"restricted": {"reason": "attestation", "reason_text": "x", "since": "2026-12-10T02:00:00Z"}}
    assert summarise_device(row)["restricted"] == row["restricted"]


@pytest.mark.parametrize("row", [{}, {"attestation": None}, {"attestation": {}}, {"attestation": "failed"}, {"attestation": [1]}, {"restricted": None}, {"restricted": {}}, {"restricted": "yes"}])
def test_summary_leaves_both_out_when_there_is_nothing(row):
    out = summarise_device(row)
    assert "attestation" not in out and "restricted" not in out


def test_summary_survives_odd_values():
    out = summarise_device({"attestation": {"verdict": 7, "reason": ["x"], "checked_at": None, "waiver": {"until": "soon", "reason": 3, "by": "u"}}, "restricted": {"since": 5}})
    assert out["attestation"] == {"waiver": {"until": "soon", "by": "u"}}  # no active flag for a time that does not parse
    assert "restricted" not in out
    naive = summarise_device({"attestation": {"waiver": {"until": "2099-01-01T00:00:00"}}})["attestation"]["waiver"]
    assert "active" not in naive


def test_get_device_shows_attestation_and_restricted(api):
    detail = {"id": DEV, "name": "dan-qemu-3", "fleet": {"id": FLEET, "name": "shop"}, "attestation": {**VERDICT, "waiver": {"until": FUTURE, "reason": "r", "by": "u"}}, "restricted": {"reason": "attestation", "since": "2026-12-10T02:00:00Z"}}
    api.on("GET", f"/devices/{DEV}", ok(detail))
    out = j(server.get_device("dan-qemu-3"))
    assert out["device"]["attestation"]["verdict"] == "failed" and out["device"]["attestation"]["waiver"]["active"] is True
    assert out["device"]["restricted"] == {"reason": "attestation", "since": "2026-12-10T02:00:00Z"}
    assert out["detail"]["attestation"]["reason_text"] == VERDICT["reason_text"]


# --------------------------------------------------------------- waiver ---


class Device:
    """One device row behind GET and the waiver routes."""

    def __init__(self, api: GuardedAPI, waiver: dict[str, str] | None = None, status: int = 200) -> None:
        self.row: dict[str, Any] = {"id": DEV, "name": "dan-qemu-3", "fleet": {"id": FLEET, "name": "shop"}, "attestation": dict(VERDICT)}
        self.status = status
        if waiver:
            self.row["attestation"]["waiver"] = waiver
        api.on("GET", f"/devices/{DEV}", lambda r: ok(self.row))
        api.on("POST", WAIVER, self.post)
        api.on("DELETE", WAIVER, self.delete)

    def post(self, request: httpx.Request) -> httpx.Response:
        if self.status != 200:
            return httpx.Response(self.status, json={"success": False, "msg": f"refused {self.status}", "code": self.status})
        body = json.loads(request.content)
        waiver = {"until": FUTURE, "reason": body["reason"], "by": "user-1"}
        self.row["attestation"]["waiver"] = waiver
        return ok({"device_id": DEV, "waiver": waiver})

    def delete(self, request: httpx.Request) -> httpx.Response:
        self.row["attestation"].pop("waiver", None)
        return ok(None)


def test_waive_without_confirm_only_reads_and_shows_what_it_would_do(api):
    Device(api)
    out = j(server.waive_device_attestation("dan-qemu-3", "known firmware update", minutes=30))
    assert out["confirmation_required"] is True and not writes(api)
    assert out["summary"].startswith("Not done yet: waive boot attestation of dan-qemu-3 for 30 minutes, reason: known firmware update.")
    assert out["preview"]["attestation"]["verdict"] == "failed" and out["preview"]["device"]["id"] == DEV
    assert out["irreversible"] is False and any("audited" in w for w in out["warnings"])
    assert out["next"] == {"tool": "waive_device_attestation", "arguments": {"device": DEV, "reason": "known firmware update", "minutes": 30, "organization_id": "org-1", "confirm": True}}


def test_waive_confirmed_posts_the_reason_and_minutes_and_reads_back(api):
    store = Device(api)
    out = j(server.waive_device_attestation("dan-qemu-3", "  known firmware update  ", confirm=True))
    post = [r for r in writes(api)][0]
    assert (post.method, post.url.path) == ("POST", f"/v1{WAIVER}")
    assert json.loads(post.content) == {"reason": "known firmware update", "minutes": 60}
    assert len(writes(api)) == 1
    assert out["read_back"]["confirmed"] is True and out["waiver"] == store.row["attestation"]["waiver"]
    assert out["attestation"]["waiver"]["active"] is True and f"waived until {FUTURE}." in out["summary"]
    assert out["next"][0]["tool"] == "end_device_attestation_waiver"


def test_waive_says_when_the_read_back_does_not_show_it(api):
    store = Device(api)
    api.on("GET", f"/devices/{DEV}", lambda r: ok({**store.row, "attestation": dict(VERDICT)}))  # the platform shows no waiver
    out = j(server.waive_device_attestation("dan-qemu-3", "r", confirm=True))
    assert out["read_back"]["confirmed"] is False and "NOT confirmed by read-back" in out["summary"]


def test_waive_needs_a_reason_and_whole_minutes_before_any_request(api):
    Device(api)
    for reason in ("", "   "):
        assert "reason is required" in j(server.waive_device_attestation("dan-qemu-3", reason, confirm=True))["error"]
    for minutes in (1.5, "60", True):
        assert "minutes must be a whole number" in j(server.waive_device_attestation("dan-qemu-3", "r", minutes=minutes, confirm=True))["error"]  # type: ignore[arg-type]
    assert api.seen == []


@pytest.mark.parametrize("status, flag", [(400, None), (403, "permission_denied"), (404, None), (503, None)])
def test_waive_surfaces_the_platforms_refusal(api, status, flag):
    store = Device(api, status=status)
    out = j(server.waive_device_attestation("dan-qemu-3", "r", minutes=99999, confirm=True))
    assert f"{status}: refused {status}" in out["error"]
    assert (flag is None) or out[flag] is True
    assert "waiver" not in store.row["attestation"]


def test_waive_is_destructive_and_says_what_it_does():
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    waive, end = tools["waive_device_attestation"], tools["end_device_attestation_waiver"]
    text = (waive.description or "").lower()
    assert waive.annotations.destructiveHint is True and list(waive.inputSchema["properties"])[-1] == "confirm"
    assert waive.inputSchema["properties"]["minutes"]["default"] == 60 and waive.inputSchema["required"] == ["device", "reason"]
    for needle in ("treat the device as attested", "audit", "time-boxed", "explicitly asks", "restricted", "statement_refused", "1440"):
        assert needle in text, needle
    assert end.annotations.destructiveHint is False and list(end.inputSchema["properties"]) == ["device", "organization_id"]
    assert "audit" in (end.description or "").lower()


def test_end_deletes_the_waiver_and_reads_back(api):
    Device(api, waiver={"until": FUTURE, "reason": "r", "by": "u"})
    out = j(server.end_device_attestation_waiver("dan-qemu-3"))
    assert [(r.method, r.url.path) for r in writes(api)] == [("DELETE", f"/v1{WAIVER}")]
    assert out["read_back"]["confirmed"] is True and out["ended"] == {"until": FUTURE, "reason": "r", "by": "u", "active": True}
    assert out["attestation"]["verdict"] == "failed" and "waiver" not in out["attestation"]  # the verdict stays
    assert out["summary"] == "dan-qemu-3: attestation waiver ended."


def test_end_without_a_waiver_changes_nothing(api):
    Device(api)
    out = j(server.end_device_attestation_waiver("dan-qemu-3"))
    assert out["error"] == "No change: dan-qemu-3 has no attestation waiver." and not writes(api)


def test_end_says_when_the_waiver_is_still_there(api):
    store = Device(api, waiver={"until": FUTURE, "reason": "r", "by": "u"})
    store.delete = lambda request: ok(None)  # type: ignore[method-assign]
    api.on("DELETE", WAIVER, store.delete)
    out = j(server.end_device_attestation_waiver("dan-qemu-3"))
    assert out["read_back"]["confirmed"] is False and "NOT confirmed by read-back" in out["summary"]
